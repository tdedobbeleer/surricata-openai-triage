package main

import (
	"os"
	"strings"
	"sync"
	"time"
)

type TriageEngine struct {
	Config       *Config
	AIClient     *AIClient
	Discord      *DiscordClient
	seenAlerts   map[string]time.Time
	seenMu       sync.Mutex
	dedupSeconds int
}

func NewTriageEngine(cfg *Config, aiClient *AIClient, discord *DiscordClient) *TriageEngine {
	return &TriageEngine{
		Config:       cfg,
		AIClient:     aiClient,
		Discord:      discord,
		seenAlerts:   make(map[string]time.Time),
		dedupSeconds: cfg.DedupSeconds,
	}
}

func (e *TriageEngine) ProcessEvent(evt *AlertEvent) {
	if evt.EventType == "dns" || evt.EventType == "http" || evt.EventType == "tls" {
		AddContextEvent(evt)
		return
	}

	if evt.EventType != "alert" {
		return
	}

	e.Config.IncrementStat("alerts_total")

	if e.isNoisy(evt) {
		e.Config.IncrementStat("skipped_noisy")
		Logf("SKIP noisy: sig='%s' src=%s dst=%s", evt.GetSignature(), evt.GetSrcIP(), evt.GetDestIP())
		return
	}

	GetSystemPrompt()

	if IsCachedBenign(e.Config, evt) {
		e.Config.IncrementStat("skipped_cached")
		Logf("SKIP cached: sig='%s' src=%s dst=%s", evt.GetSignature(), evt.GetSrcIP(), evt.GetDestIP())
		return
	}

	key := e.makeDedupKey(evt)
	now := time.Now()
	e.seenMu.Lock()
	lastSeen, exists := e.seenAlerts[key]
	if exists && now.Sub(lastSeen) < time.Duration(e.dedupSeconds)*time.Second {
		e.seenMu.Unlock()
		e.Config.IncrementStat("skipped_dedup")
		Logf("SKIP dedup: sig='%s' src=%s dst=%s (last seen %v ago)", evt.GetSignature(), evt.GetSrcIP(), evt.GetDestIP(), now.Sub(lastSeen))
		return
	}
	e.seenAlerts[key] = now
	e.seenMu.Unlock()

	sig := evt.GetSignature()
	flow := evt.GetFlowString()

	Logf("TRIAGING alert -> flow=(%s) sig='%s'", flow, sig)
	startTS := time.Now()

	verdict, usedModel := e.analyzeWithAI(evt)
	if verdict == nil {
		return
	}

	elapsed := time.Since(startTS)
	e.Config.IncrementStat("triaged")

	isThreat := verdict.IsRealThreat
	severity := verdict.Severity
	title := verdict.Title
	explanation := verdict.Explanation
	notify := isThreat && (severity == "MEDIUM" || severity == "HIGH" || severity == "CRITICAL")

	if !isThreat {
		RecordBenignDecision(e.Config, evt, verdict)
	}

	Logf("DECISION [%s] (%.1fs) threat=%v severity=%s notify=%v cached=%v | flow=(%s) sig='%s' | title='%s' | reason='%s'",
		usedModel, elapsed.Seconds(), isThreat, severity, notify, !isThreat, flow, sig, title, explanation)

	if notify && e.Discord != nil {
		if err := e.Discord.SendAlert(evt, verdict); err != nil {
			Logf("Failed to send Discord alert: %v", err)
		}
	}

	// Handle IP ban if AI recommends it
	if verdict.BanIP != "" {
		e.banIP(verdict.BanIP)
	}
}

func (e *TriageEngine) isNoisy(evt *AlertEvent) bool {
	sig := evt.GetSignature()
	sev := evt.GetSeverity()

	for _, prefix := range e.Config.NoisePrefixes {
		if len(sig) >= len(prefix) && sig[:len(prefix)] == prefix {
			return true
		}
	}

	srcIP := evt.GetSrcIP()
	if sev >= 3 && (len(srcIP) < len(e.Config.HomePrefix) || srcIP[:len(e.Config.HomePrefix)] != e.Config.HomePrefix) {
		return true
	}

	return false
}

func (e *TriageEngine) makeDedupKey(evt *AlertEvent) string {
	sigID := "0"
	if evt.Alert != nil {
		sigID = intToString(evt.Alert.SignatureID)
	}
	return sigID + "|" + evt.SrcIP + "|" + evt.DestIP
}

func (e *TriageEngine) analyzeWithAI(evt *AlertEvent) (*Verdict, string) {
	compactAlert := CompactAlert{
		SignatureID: evt.GetSignatureID(),
		Signature:   evt.GetSignature(),
		Category:    "",
		Severity:    evt.GetSeverity(),
	}
	if evt.Alert != nil {
		compactAlert.Category = evt.Alert.Category
	}

	recentContext := GetRecentContext(evt.SrcIP, evt.DestIP)

	payload := AIPayload{
		Alert:               compactAlert,
		SrcIP:               evt.SrcIP,
		SrcPort:             evt.SrcPort,
		DestIP:              evt.DestIP,
		DestPort:            evt.DestPort,
		Proto:               evt.Proto,
		RecentRelatedEvents: recentContext,
	}

	return e.AIClient.Analyze(&payload)
}

func (e *TriageEngine) banIP(ip string) {
	// Read existing bans to avoid duplicates
	existing := make(map[string]bool)
	data, err := os.ReadFile(e.Config.BanIpPath)
	if err == nil {
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" {
				existing[line] = true
			}
		}
	}

	if existing[ip] {
		Logf("IP %s already in ban list", ip)
		return
	}

	// Append to ban file
	f, err := os.OpenFile(e.Config.BanIpPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		Logf("Failed to open ban file: %v", err)
		return
	}
	defer f.Close()

	if _, err := f.WriteString(ip + "\n"); err != nil {
		Logf("Failed to write ban IP: %v", err)
		return
	}

	Logf("Banned IP added to blocklist: %s", ip)
}