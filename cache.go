package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	benignCache map[string]BenignCacheEntry
	cachePath   string
	cacheMu     sync.RWMutex
	cacheLoaded bool
	saveMu      sync.Mutex
)

func InitCache(path string) {
	cachePath = path
	loadCache()
}

func loadCache() {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	loadCacheLocked()
}

func loadCacheLocked() {
	if cacheLoaded {
		return
	}

	data, err := os.ReadFile(cachePath)
	if err != nil {
		benignCache = make(map[string]BenignCacheEntry)
		cacheLoaded = true
		return
	}

	if err := json.Unmarshal(data, &benignCache); err != nil {
		Logf("Error parsing cache file: %v", err)
		benignCache = make(map[string]BenignCacheEntry)
	} else {
		Logf("Loaded %d cached benign rules from %s", len(benignCache), cachePath)
	}
	cacheLoaded = true
}

func saveCache() {
	saveMu.Lock()
	defer saveMu.Unlock()

	cacheMu.RLock()
	cache := make(map[string]BenignCacheEntry, len(benignCache))
	for k, v := range benignCache {
		cache[k] = v
	}
	cacheMu.RUnlock()

	dir := filepath.Dir(cachePath)
	if dir != "" {
		os.MkdirAll(dir, 0755)
	}

	tmpPath := cachePath + ".tmp"
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		Logf("Error marshaling cache: %v", err)
		return
	}

	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		Logf("Error writing cache temp file: %v", err)
		return
	}

	if err := os.Rename(tmpPath, cachePath); err != nil {
		Logf("Error replacing cache file: %v", err)
	}
}

func MakeBenignKey(cfg *Config, evt *AlertEvent) string {
	sigID := "0"
	if evt.Alert != nil {
		sigID = intToString(evt.Alert.SignatureID)
	}
	src := evt.SrcIP
	dest := evt.DestIP
	dport := "any"
	if dest != "" && len(dest) >= len(cfg.HomePrefix) && dest[:len(cfg.HomePrefix)] == cfg.HomePrefix {
		dport = intToString(evt.DestPort)
	}
	return sigID + "|" + src + "|" + dest + "|" + dport
}

func IsCachedBenign(cfg *Config, evt *AlertEvent) bool {
	loadCache()

	key := MakeBenignKey(cfg, evt)

	cacheMu.RLock()
	entry, ok := benignCache[key]
	if !ok {
		cacheMu.RUnlock()
		return false
	}

	expired := float64(time.Now().Unix())-entry.Timestamp > cfg.BenignTTL.Seconds()
	contextExpired := false
	if !expired {
		contextMu.RLock()
		contextMtime := float64(cachedContextMtime.Unix())
		contextMu.RUnlock()
		contextExpired = contextMtime > 0 && entry.ContextMtime < contextMtime
	}
	cacheMu.RUnlock()

	if expired || contextExpired {
		cacheMu.Lock()
		delete(benignCache, key)
		cacheMu.Unlock()
		saveCache()
		return false
	}

	return true
}

func RecordBenignDecision(cfg *Config, evt *AlertEvent, verdict *Verdict) {
	loadCache()

	key := MakeBenignKey(cfg, evt)
	signature := "N/A"
	if evt.Alert != nil {
		signature = evt.Alert.Signature
	}

	contextMu.RLock()
	contextMtime := float64(cachedContextMtime.Unix())
	contextMu.RUnlock()

	cacheMu.Lock()
	if benignCache == nil {
		benignCache = make(map[string]BenignCacheEntry)
	}
	benignCache[key] = BenignCacheEntry{
		Timestamp:    float64(time.Now().Unix()),
		ContextMtime: contextMtime,
		Signature:    signature,
		Title:        verdict.Title,
	}
	cacheMu.Unlock()

	saveCache()
}
