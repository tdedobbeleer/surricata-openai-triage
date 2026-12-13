package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	EVEPath          string
	ContextPath      string
	CachePath        string
	BenignTTL        time.Duration
	Models           []string
	BaseURL          string
	APIKey           string
	DiscordWebhook   string
	HomePrefix       string
	DedupSeconds     int
	NoisePrefixes    []string
	Stats            *Stats
	BanIpPath        string
}

func LoadConfig() *Config {
	defaultModels := []string{"gemma3:1b", "qwen3:1.7b"}

	envModel := strings.TrimSpace(os.Getenv("AI_MODEL"))
	envBackups := strings.Split(os.Getenv("AI_BACKUP_MODELS"), ",")
	var backupModels []string
	for _, m := range envBackups {
		m = strings.TrimSpace(m)
		if m != "" {
			backupModels = append(backupModels, m)
		}
	}
	if len(backupModels) == 0 {
		backupModels = defaultModels
	}

	var models []string
	seen := make(map[string]bool)
	if envModel != "" {
		models = append(models, envModel)
		seen[envModel] = true
	}
	for _, m := range backupModels {
		if !seen[m] {
			models = append(models, m)
			seen[m] = true
		}
	}

	benignTTLStr := os.Getenv("BENIGN_TTL_SECONDS")
	benignTTL := 604800 * time.Second
	if benignTTLStr != "" {
		if seconds, err := strconv.Atoi(benignTTLStr); err == nil {
			benignTTL = time.Duration(seconds) * time.Second
		}
	}

	return &Config{
		BanIpPath:		strings.TrimSpace(getEnvOrDefault("BANIP_TXT_PATH", "/app/data/banip.txt")),
		EVEPath:        strings.TrimSpace(getEnvOrDefault("EVE_LOG_PATH", "/var/log/suricata/eve.json")),
		ContextPath:    getEnvOrDefault("NETWORK_CONTEXT_PATH", "/app/data/network_context.md"),
		CachePath:      getEnvOrDefault("BENIGN_CACHE_PATH", "/app/data/benign_cache.json"),
		BenignTTL:      benignTTL,
		Models:         models,
		BaseURL:        strings.TrimSpace(getEnvOrDefault("AI_BASE_URL", "http://ollama:11434/v1")),
		APIKey:         strings.TrimSpace(getEnvOrDefault("AI_API_KEY", "ollama")),
		DiscordWebhook: os.Getenv("DISCORD_WEBHOOK_URL"),
		HomePrefix:     getEnvOrDefault("HOME_NET_PREFIX", "192.168."),
		DedupSeconds:   900,
		NoisePrefixes: []string{
			"SURICATA STREAM",
			"SURICATA UDPv4",
			"SURICATA TCPv4",
			"SURICATA Applayer",
			"ET DROP",
			"ET SCAN",
			"ET P2P",
			"GPL ICMP_INFO",
		},
		Stats: &Stats{},
	}
}

func (c *Config) IncrementStat(field string) {
	if c.Stats == nil {
		return
	}
	switch field {
	case "alerts_total":
		c.Stats.AlertsTotal++
	case "skipped_noisy":
		c.Stats.SkippedNoisy++
	case "skipped_cached":
		c.Stats.SkippedCached++
	case "skipped_dedup":
		c.Stats.SkippedDedup++
	case "triaged":
		c.Stats.Triaged++
	}
}

func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}