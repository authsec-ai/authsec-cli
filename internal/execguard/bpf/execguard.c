// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// authsec-cli exec guard: the programs an enforced agent may start.
//
// exec_check (LSM bprm_check_security) runs on every exec on the machine,
// but acts only for a process in a cgroup listed in `agents` (an agent the
// daemon enforces; its children inherit the group). The file being executed
// is identified by its device, inode number and generation, never by its
// path, so a symbolic link, a copy or a rename cannot borrow an allowed
// program's place, and an inode number reused after a delete does not
// inherit the old file's permission. In rehearse mode a refusal is only
// reported; in enforce mode the exec fails with EPERM.
//
// The kernel calls the hook once per step of an exec: for a script, once
// for the script and once for its interpreter, so both must be allowed.
//
// learn_open (LSM file_open) tells the daemon how the kernel identifies a
// file: the daemon attaches it only while it opens its allowed programs
// (from one OS thread, named in `learner`), and it records the identity of
// the first file that thread opens (on overlayfs the backing file is opened
// after it, and an exec sees the outer file).

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define TASK_COMM_LEN 16
#define PATH_LEN 256

#define MODE_REHEARSE 1
#define MODE_ENFORCE 2

// Minimal kernel types; CO-RE relocates the field offsets.
struct super_block {
	__u32 s_dev;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	__u32 i_generation;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct linux_binprm {
	struct file *file;
	const char *filename;
} __attribute__((preserve_access_index));

struct task_struct {
	int tgid;
	struct task_struct *real_parent;
} __attribute__((preserve_access_index));

struct ident {
	__u32 dev; // kernel dev_t: major << 20 | minor
	__u32 gen;
	__u64 ino;
};

struct agent {
	__u32 slot; // the policy's allowlist
	__u32 mode; // MODE_REHEARSE | MODE_ENFORCE
};

struct prog_key {
	__u32 slot;
	__u32 gen;
	__u32 dev;
	__u32 pad;
	__u64 ino;
};

struct refusal {
	__u64 cgroup;
	__u32 slot;
	__u32 mode;
	__u32 pid;  // tgid, in the reporter's PID namespace (0: not in it)
	__u32 ppid; // the kernel's number, only when reporting in the kernel's
	struct ident id;
	char comm[TASK_COMM_LEN];
	char path[PATH_LEN]; // as the caller named it
};

// agents: cgroup id -> the allowlist and mode that apply in it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct agent);
} agents SEC(".maps");

// allowed: (allowlist, file identity) -> 1.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct prog_key);
	__type(value, __u8);
} allowed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); // 1 MiB
} refusals SEC(".maps");

// learner: the thread whose opens are recorded (tid 0: none), named in its
// own PID namespace, which may not be the kernel's (a daemon in a container).
struct learner_id {
	__u64 ns_dev;
	__u64 ns_ino;
	__u32 tid;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct learner_id);
} learner SEC(".maps");

// learned: the identity of the first file the learner opened; ino 0 until
// then. User space clears it before each open.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ident);
} learned SEC(".maps");

// reporter: the daemon's PID namespace; refusals name processes as it sees
// them (it may run in a container). ns_ino 0: the kernel's own numbers.
struct pidns {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pidns);
} reporter SEC(".maps");

// lost counts refusals not reported because the ring buffer was full.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

static __always_inline void identify(struct file *f, struct ident *id)
{
	id->dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
	id->gen = BPF_CORE_READ(f, f_inode, i_generation);
	id->ino = BPF_CORE_READ(f, f_inode, i_ino);
}

SEC("lsm/bprm_check_security")
int exec_check(unsigned long long *ctx)
{
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
	int ret = (int)ctx[1];
	if (ret)
		return ret; // already refused
	__u64 cg = bpf_get_current_cgroup_id();
	struct agent *a = bpf_map_lookup_elem(&agents, &cg);
	if (!a)
		return 0;
	struct ident id = {};
	identify(BPF_CORE_READ(bprm, file), &id);
	struct prog_key k = {.slot = a->slot, .gen = id.gen, .dev = id.dev, .ino = id.ino};
	if (bpf_map_lookup_elem(&allowed, &k))
		return 0;

	struct refusal *e = bpf_ringbuf_reserve(&refusals, sizeof(*e), 0);
	if (e) {
		struct task_struct *task = (struct task_struct *)bpf_get_current_task();
		e->cgroup = cg;
		e->slot = a->slot;
		e->mode = a->mode;
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->ppid = BPF_CORE_READ(task, real_parent, tgid);
		__u32 zero = 0;
		struct pidns *ns = bpf_map_lookup_elem(&reporter, &zero);
		if (ns && ns->ino) {
			struct bpf_pidns_info info = {};
			e->ppid = 0; // the parent is only known by the kernel's number
			e->pid = bpf_get_ns_current_pid_tgid(ns->dev, ns->ino, &info, sizeof(info)) ? 0 : info.tgid;
		}
		e->id = id;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_probe_read_kernel_str(e->path, sizeof(e->path), BPF_CORE_READ(bprm, filename));
		bpf_ringbuf_submit(e, 0);
	} else {
		__u32 zero = 0;
		__u64 *n = bpf_map_lookup_elem(&lost, &zero);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
	return a->mode == MODE_ENFORCE ? -EPERM : 0;
}

SEC("lsm/file_open")
int learn_open(unsigned long long *ctx)
{
	struct file *f = (struct file *)ctx[0];
	int ret = (int)ctx[1];
	__u32 zero = 0;
	struct learner_id *l = bpf_map_lookup_elem(&learner, &zero);
	if (!l || !l->tid)
		return ret;
	struct bpf_pidns_info ns = {};
	if (bpf_get_ns_current_pid_tgid(l->ns_dev, l->ns_ino, &ns, sizeof(ns)) || ns.pid != l->tid)
		return ret;
	struct ident *slot = bpf_map_lookup_elem(&learned, &zero);
	if (slot && slot->ino == 0)
		identify(f, slot);
	return ret;
}
