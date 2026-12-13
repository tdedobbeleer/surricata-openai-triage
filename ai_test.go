package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func resetCooldown(t *testing.T) {
	t.Helper()
	cooldownMu.Lock()
	apiCooldownUntil = time.Time{}
	cooldownMu.Unlock()

	contextMu.Lock()
	contextPath = filepath.Join(t.TempDir(), "network_context.md")
	contextMu.Unlock()
}

func TestAnalyzeRetriesTransient503ThenSucceeds(t *testing.T) {
	resetCooldown(t)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(ChatResponse{Error: &APIError{Message: "model loading"}})
			return
		}
		verdictJSON, _ := json.Marshal(Verdict{IsRealThreat: false, Severity: "LOW", Title: "ok"})
		json.NewEncoder(w).Encode(ChatResponse{Choices: []Choice{{Message: ChatMessage{Role: "assistant", Content: string(verdictJSON)}}}})
	}))
	defer srv.Close()

	client := &AIClient{BaseURL: srv.URL, Models: []string{"m1"}, HTTPClient: &http.Client{Timeout: 5 * time.Second}}
	verdict, model := client.Analyze(&AIPayload{})
	if verdict == nil || model != "m1" {
		t.Fatalf("expected verdict from m1, got verdict=%v model=%q calls=%d", verdict, model, calls)
	}
}

func TestAnalyzeHonorsOverallTimeoutAgainstHangingServer(t *testing.T) {
	resetCooldown(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	client := &AIClient{BaseURL: srv.URL, Models: []string{"m1"}, HTTPClient: &http.Client{Timeout: 1 * time.Second}}
	start := time.Now()
	verdict, _ := client.Analyze(&AIPayload{})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Analyze took %v against hanging server, want bounded by timeout", elapsed)
	}
	if verdict != nil {
		t.Fatalf("expected nil verdict on timeout, got %v", verdict)
	}
}
