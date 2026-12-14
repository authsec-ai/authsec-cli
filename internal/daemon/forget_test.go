package daemon

import (
	"net"
	"testing"
	"time"

	"github.com/authsec-ai/authsec-cli/internal/sensor"
)

// DNS answers and LLM addresses learnt at run time are forgotten, so the
// daemon's tables do not grow with every address ever looked up; the
// addresses resolved at start stay.
func TestMonitorForgetsOldAddresses(t *testing.T) {
	h := newHarness(t)
	const seed = "160.79.104.10" // api.anthropic.com, resolved at start
	h.m.HandleDNS(sensor.DNSAnswer{Name: "api.github.com", IPs: []net.IP{net.ParseIP("140.82.112.6")}, TTL: time.Minute})
	h.m.HandleDNS(sensor.DNSAnswer{Name: "api.openai.com", IPs: []net.IP{net.ParseIP("162.159.140.245")}, TTL: time.Minute})
	h.m.HandleDNS(sensor.DNSAnswer{Name: "api.anthropic.com", IPs: []net.IP{net.ParseIP(seed)}, TTL: time.Minute})
	h.m.LearnLLM("104.18.33.45", "api.openai.com")

	// Past the DNS answers' life: they are gone, the LLM addresses stay
	// (agents hold their connections open for hours).
	h.now = h.now.Add(2 * time.Hour)
	h.m.Reconcile(h.snap, false)
	if len(h.m.dns) != 0 {
		t.Errorf("expired DNS answers kept: %v", h.m.dns)
	}
	for _, ip := range []string{"162.159.140.245", "104.18.33.45", seed} {
		if _, ok := h.m.llm[ip]; !ok {
			t.Errorf("LLM address %s forgotten after 2h", ip)
		}
	}

	// Re-resolving keeps an address; one not seen again for a day goes.
	h.now = h.now.Add(20 * time.Hour)
	h.m.LearnLLM("104.18.33.45", "api.openai.com")
	h.now = h.now.Add(3 * time.Hour)
	h.m.Reconcile(h.snap, false)
	if _, ok := h.m.llm["162.159.140.245"]; ok {
		t.Error("LLM address from a day-old DNS answer kept")
	}
	if h.m.llm["104.18.33.45"] != "api.openai.com" {
		t.Error("re-resolved LLM address forgotten")
	}
	if h.m.llm[seed] != "api.anthropic.com" {
		t.Errorf("address resolved at start forgotten: %q", h.m.llm[seed])
	}
	if _, ok := h.m.llmExp[seed]; ok {
		t.Error("the start address still carries a DNS expiry")
	}
}
