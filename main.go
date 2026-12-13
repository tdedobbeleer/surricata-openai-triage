package main

import (
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var cfg *Config

func serveBanIpFile(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, cfg.BanIpPath)
}

func main() {
	cfg = LoadConfig()

	if cfg.DiscordWebhook == "" {
		Log("Error: DISCORD_WEBHOOK_URL environment variable is required")
		os.Exit(1)
	}

	InitContext(cfg.ContextPath)
	InitCache(cfg.CachePath)

	aiClient := NewAIClient(cfg)
	discord := NewDiscordClient(cfg.DiscordWebhook)
	triageEngine := NewTriageEngine(cfg, aiClient, discord)
	tailer := NewSuricataTailer(cfg.EVEPath)

	if err := tailer.Start(); err != nil {
		Logf("Failed to start tailer: %v", err)
		os.Exit(1)
	}
	defer tailer.Close()

	Logf("Starting Suricata AI triage (endpoint: %s | models: %v)", cfg.BaseURL, cfg.Models)

	// Start HTTP server for banip feed in background
	go func() {
		http.HandleFunc("/", serveBanIpFile)
		Log("BanIP feed listening on http://localhost:8080")
		if err := http.ListenAndServe(":8080", nil); err != nil {
			Logf("HTTP server error: %v", err)
		}
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		Log("Shutting down...")
		os.Exit(0)
	}()

	// Start reading events
	for {
		evt, err := tailer.ReadEvent()
		if err != nil {
			Logf("Error reading event: %v", err)
			time.Sleep(1 * time.Second)
			continue
		}

		if evt != nil {
			triageEngine.ProcessEvent(evt)
		}

		tailer.LogStats()
	}
}