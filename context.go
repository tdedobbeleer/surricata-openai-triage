package main

import (
	"os"
	"strings"
	"sync"
	"time"
)

const BaseSystemPrompt = `You are a home-network SOC analyst triaging Suricata IDS alerts from a residential router.
Use the network inventory below to distinguish expected homelab/service behavior from real threats.
Ignore routine internet scanning/bots hitting a closed WAN port unless there is evidence of an internal host replying, outbound C2/malware traffic, credential theft, or lateral movement.

{network_context}

CRITICAL BAN RULES:
- Only set "ban_ip" for EXTERNAL source IPs attacking your network (incoming threats)
- NEVER ban internal IPs (your devices: 192.168.x.x, 10.x.x.x, 172.16-31.x.x)
- NEVER ban destination IPs (outbound traffic from your network)
- Only ban when: external IP -> internal IP with clear malicious intent (exploit, brute force, C2, malware)
- Empty string for ban_ip in all other cases

Respond strictly in JSON matching this schema:
{
  "is_real_threat": boolean,
  "severity": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "title": "short summary",
  "explanation": "2-sentence plain-English explanation naming the specific device/service involved",
  "action": "concrete next step for a home user",
  "ban_ip": "external source IP to block if this warrants an immediate firewall ban (empty string if not needed)"
}`

var (
	ipContext     = make(map[string][]ContextEvent)
	ipContextMu   sync.RWMutex
	maxContextPerIP = 15
	
	cachedSystemPrompt string
	cachedContextMtime time.Time
	contextPath        string
	contextMu          sync.RWMutex
)

func InitContext(path string) {
	contextPath = path
	getSystemPrompt()
}

func getSystemPrompt() string {
	contextMu.RLock()
	if cachedSystemPrompt != "" && !cachedContextMtime.IsZero() {
		info, err := os.Stat(contextPath)
		if err == nil && info.ModTime().Equal(cachedContextMtime) {
			prompt := cachedSystemPrompt
			contextMu.RUnlock()
			return prompt
		}
	}
	contextMu.RUnlock()

	contextMu.Lock()
	defer contextMu.Unlock()

	info, err := os.Stat(contextPath)
	if err != nil {
		if cachedSystemPrompt == "" {
			Logf("Warning: %s not found; running without custom network context.", contextPath)
			cachedSystemPrompt = BaseSystemPrompt
			networkContext := "### Home Network Inventory\nNo external inventory file provided."
			cachedSystemPrompt = formatPrompt(networkContext)
			cachedContextMtime = time.Time{}
		}
		return cachedSystemPrompt
	}

	if cachedSystemPrompt != "" && info.ModTime().Equal(cachedContextMtime) {
		return cachedSystemPrompt
	}

	content, err := os.ReadFile(contextPath)
	if err != nil {
		Logf("Error reading context file: %v", err)
		if cachedSystemPrompt == "" {
			cachedSystemPrompt = BaseSystemPrompt
			networkContext := "### Home Network Inventory\nNo external inventory file provided."
			cachedSystemPrompt = formatPrompt(networkContext)
		}
		return cachedSystemPrompt
	}

	networkContext := string(content)
	cachedSystemPrompt = formatPrompt(networkContext)
	cachedContextMtime = info.ModTime()
	Logf("Loaded network context from %s", contextPath)
	return cachedSystemPrompt
}

func formatPrompt(networkContext string) string {
	return strings.Replace(BaseSystemPrompt, "{network_context}", networkContext, 1)
}

func GetSystemPrompt() string {
	return getSystemPrompt()
}

func AddContextEvent(evt *AlertEvent) {
	if evt.EventType != "dns" && evt.EventType != "http" && evt.EventType != "tls" {
		return
	}

	summary := ContextEvent{
		EventType: evt.EventType,
		Timestamp: evt.Timestamp,
		SrcIP:     evt.SrcIP,
		DestIP:    evt.DestIP,
	}

	switch evt.EventType {
	case "dns":
		if evt.DNS != nil {
			summary.DNS = evt.DNS
		}
	case "http":
		if evt.HTTP != nil {
			summary.HTTP = evt.HTTP
		}
	case "tls":
		if evt.TLS != nil {
			summary.TLS = evt.TLS
		}
	}

	ipContextMu.Lock()
	defer ipContextMu.Unlock()

	for _, ip := range []string{evt.SrcIP, evt.DestIP} {
		if ip == "" {
			continue
		}
		events := ipContext[ip]
		events = append(events, summary)
		if len(events) > maxContextPerIP {
			events = events[len(events)-maxContextPerIP:]
		}
		ipContext[ip] = events
	}
}

func GetRecentContext(srcIP, destIP string) []CompactContext {
	ipContextMu.RLock()
	defer ipContextMu.RUnlock()

	var allEvents []ContextEvent
	if events, ok := ipContext[srcIP]; ok {
		allEvents = append(allEvents, events...)
	}
	if events, ok := ipContext[destIP]; ok {
		allEvents = append(allEvents, events...)
	}

	if len(allEvents) == 0 {
		return nil
	}

	start := 0
	if len(allEvents) > 3 {
		start = len(allEvents) - 3
	}
	recent := allEvents[start:]

	var compact []CompactContext
	for _, c := range recent {
		item := CompactContext{
			Type: c.EventType,
			Src:  c.SrcIP,
			Dest: c.DestIP,
		}
		if c.DNS != nil {
			item.Query = c.DNS.RRName
		} else if c.HTTP != nil {
			item.Host = c.HTTP.Hostname
			item.URL = c.HTTP.URL
		} else if c.TLS != nil {
			item.SNI = c.TLS.SNI
		}
		compact = append(compact, item)
	}

	return compact
}