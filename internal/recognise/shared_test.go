package recognise

import (
	"context"
	"testing"
)

// Google serves every googleapis.com API from the same addresses, so the
// addresses of Gemini's hosts are not taken as LLM addresses; other LLM
// hosts' still are.
func TestSharedFrontEndsAreNotLLMAddresses(t *testing.T) {
	for host, want := range map[string]bool{
		"generativelanguage.googleapis.com": true, "us-central1-aiplatform.googleapis.com": true,
		"www.googleapis.com.": true, "TASKS.googleapis.com": true,
		"api.openai.com": false, "chatgpt.com": false, "googleapis.com.evil.net": false,
	} {
		if SharedAddresses(host) != want {
			t.Errorf("SharedAddresses(%s) = %v", host, !want)
		}
	}
	const google = "142.250.183.10" // answers for Gemini, Tasks, Drive alike
	m := ResolveLLMHosts(context.Background(), func(_ context.Context, h string) ([]string, error) {
		if SharedAddresses(h) {
			return []string{google}, nil
		}
		if h == "api.openai.com" {
			return []string{"162.159.140.245"}, nil
		}
		return nil, nil
	})
	if _, ok := m[google]; ok {
		t.Errorf("a shared Google front end is an LLM address: %v", m)
	}
	if m["162.159.140.245"] != "api.openai.com" {
		t.Errorf("a dedicated LLM address was dropped: %v", m)
	}
}
