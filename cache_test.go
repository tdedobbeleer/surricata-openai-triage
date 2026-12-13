package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRecordBenignDecisionDoesNotDeadlock(t *testing.T) {
	cacheMu.Lock()
	benignCache = nil
	cacheLoaded = false
	cachePath = filepath.Join(t.TempDir(), "benign_cache.json")
	cacheMu.Unlock()

	InitCache(cachePath)

	cfg := &Config{HomePrefix: "192.168."}
	evt := &AlertEvent{
		SrcIP:    "192.168.0.2",
		DestIP:   "20.202.140.211",
		DestPort: 3478,
		Alert:    &AlertInfo{SignatureID: 1, Signature: "ET INFO Session Traversal Utilities for NAT (STUN Binding Request)", Severity: 3},
	}
	verdict := &Verdict{IsRealThreat: false, Severity: "LOW", Title: "STUN"}

	done := make(chan struct{})
	go func() {
		defer close(done)
		RecordBenignDecision(cfg, evt, verdict)
	}()

	select {
	case <-done:
		// ok
	case <-time.After(5 * time.Second):
		t.Fatal("RecordBenignDecision deadlocked (did not return within 5s)")
	}

	if !IsCachedBenign(cfg, evt) {
		t.Fatal("expected benign decision to be cached")
	}
}
