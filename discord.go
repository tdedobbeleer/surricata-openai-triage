package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"time"
)

type DiscordClient struct {
	WebhookURL string
	HTTPClient *http.Client
}

func NewDiscordClient(webhookURL string) *DiscordClient {
	return &DiscordClient{
		WebhookURL: webhookURL,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (c *DiscordClient) SendAlert(evt *AlertEvent, verdict *Verdict) error {
	color := 0x3498DB
	switch verdict.Severity {
	case "CRITICAL":
		color = 0xED4245
	case "HIGH":
		color = 0xE67E22
	case "MEDIUM":
		color = 0xF1C40F
	}

	srcPort := "0"
	if evt.SrcPort > 0 {
		srcPort = intToString(evt.SrcPort)
	}
	destPort := "0"
	if evt.DestPort > 0 {
		destPort = intToString(evt.DestPort)
	}

	description := verdict.Explanation
	if verdict.BanIP != "" {
		description += "\n\n**IP " + verdict.BanIP + " added to BanIP Blocklist.**"
	}

	embed := DiscordEmbed{
		Title:       "[" + verdict.Severity + "] " + verdict.Title,
		Description: description,
		Color:       color,
		Fields: []DiscordEmbedField{
			{
				Name:   "Source -> Dest",
				Value:  "`" + evt.SrcIP + ":" + srcPort + "` -> `" + evt.DestIP + ":" + destPort + "`",
				Inline: false,
			},
			{
				Name:   "Suricata Signature",
				Value:  evt.GetSignature(),
				Inline: false,
			},
			{
				Name:   "Recommended Action",
				Value:  verdict.Action,
				Inline: false,
			},
		},
	}

	payload := DiscordPayload{
		Embeds: []DiscordEmbed{embed},
	}

	jsonData, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", c.WebhookURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}