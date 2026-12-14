package daemon

import (
	"net"
	"testing"

	"github.com/authsec-ai/authsec-cli/internal/events"
	"github.com/authsec-ai/authsec-cli/internal/proc"
	"github.com/authsec-ai/authsec-cli/internal/sensor"
)

// A desktop service calling Google Tasks is not an agent because Gemini is
// served from the same addresses (Evolution was reported as an unknown
// agent). A followed agent's Gemini traffic is still named and marked LLM.
func TestSharedFrontEndTrafficIsNotAnAgent(t *testing.T) {
	h := newHarness(t)
	h.m.Seed(h.snap)
	google := net.ParseIP("142.250.183.10")
	h.m.HandleDNS(sensor.DNSAnswer{Name: "generativelanguage.googleapis.com", IPs: []net.IP{google}})
	if _, ok := h.m.llm[google.String()]; ok {
		t.Fatal("a shared Google front end was learnt as an LLM address")
	}
	h.add(50, 1, "evolution-sourc", "/usr/libexec/evolution-source-registry", "evolution-source-registry")
	h.snap.Conns = append(h.snap.Conns, proc.Conn{PID: 50, RemoteIP: google, RemotePort: 443})
	h.m.Handle(sensor.Event{Type: sensor.Connect, PID: 50, DstIP: google, DstPort: 443})
	h.m.Reconcile(h.snap, false)
	for _, r := range h.of(events.AgentStarted) {
		if r.PID == 50 {
			t.Fatalf("Google API traffic made an agent: %+v", r.Agent)
		}
	}

	// The followed agent's connection there is still named from DNS.
	h.m.Handle(sensor.Event{Type: sensor.Connect, PID: 10, DstIP: google, DstPort: 443})
	n := h.of(events.Network)
	if len(n) != 1 || n[0].Dst.Host != "generativelanguage.googleapis.com" || !n[0].Dst.LLM {
		t.Errorf("network = %+v", n)
	}
}
