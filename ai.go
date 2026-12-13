package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

type AIClient struct {
	BaseURL    string
	APIKey     string
	Models     []string
	HTTPClient *http.Client
}

type ChatRequest struct {
	Model          string          `json:"model"`
	Messages       []ChatMessage   `json:"messages"`
	ResponseFormat *ResponseFormat `json:"response_format,omitempty"`
	Temperature    float64         `json:"temperature"`
}

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ResponseFormat struct {
	Type string `json:"type"`
}

type ChatResponse struct {
	Choices []Choice  `json:"choices"`
	Error   *APIError `json:"error,omitempty"`
}

type Choice struct {
	Message ChatMessage `json:"message"`
}

type APIError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code"`
}

var (
	apiCooldownUntil time.Time
	lastCooldownLog  time.Time
	cooldownMu       sync.Mutex
)

func NewAIClient(cfg *Config) *AIClient {
	return &AIClient{
		BaseURL: cfg.BaseURL,
		APIKey:  cfg.APIKey,
		Models:  cfg.Models,
		HTTPClient: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

func (c *AIClient) Analyze(payload *AIPayload) (*Verdict, string) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		Logf("Error marshaling AI payload: %v", err)
		return nil, ""
	}

	systemPrompt := GetSystemPrompt()

	cooldownMu.Lock()
	now := time.Now()
	if now.Before(apiCooldownUntil) {
		if now.Sub(lastCooldownLog) >= 10*time.Second {
			Logf("AI backend in cooldown for %.0fs...", apiCooldownUntil.Sub(now).Seconds())
			lastCooldownLog = now
		}
		cooldownMu.Unlock()
		return nil, ""
	}
	cooldownMu.Unlock()

	var lastError error
	sawTransientError := false

	perRequestTimeout := 120 * time.Second
	if c.HTTPClient != nil && c.HTTPClient.Timeout > 0 {
		perRequestTimeout = c.HTTPClient.Timeout
	}
	overallTimeout := perRequestTimeout * time.Duration(max(len(c.Models), 1))
	ctx, cancel := context.WithTimeout(context.Background(), overallTimeout)
	defer cancel()

modelsLoop:
	for _, modelName := range c.Models {
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				break modelsLoop
			}
			Logf("[%s] requesting triage (attempt %d/2, per-request timeout %s)...", modelName, attempt+1, perRequestTimeout)
			verdict, err := c.callModel(ctx, modelName, systemPrompt, string(payloadJSON))
			if err == nil {
				return verdict, modelName
			}

			lastError = err

			var apiErr *APIErrorResponse
			isTransient := errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500)
			if isTransient {
				sawTransientError = true
				waitTime := time.Duration(1<<attempt)*time.Second + time.Duration(rand.Float64()*1000+500)*time.Millisecond
				Logf("[%s] HTTP error (attempt %d/2): %v. Retrying in %.1fs...", modelName, attempt+1, err, waitTime.Seconds())
				select {
				case <-time.After(waitTime):
				case <-ctx.Done():
					break modelsLoop
				}
				continue
			}

			Logf("[%s] Non-retryable error: %v. Skipping...", modelName, err)
			break
		}
	}

	cooldownMu.Lock()
	if sawTransientError {
		apiCooldownUntil = time.Now().Add(30 * time.Second)
		Logf("All local/fallback models unavailable; entering 30s cooldown. Last error: %v", lastError)
	} else {
		Logf("All fallback models failed with non-retryable errors. Last error: %v", lastError)
	}
	cooldownMu.Unlock()

	return nil, ""
}

func (c *AIClient) callModel(ctx context.Context, modelName, systemPrompt, userPrompt string) (*Verdict, error) {
	reqBody := ChatRequest{
		Model: modelName,
		Messages: []ChatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt},
		},
		ResponseFormat: &ResponseFormat{Type: "json_object"},
		Temperature:    0.1,
	}

	jsonData, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/chat/completions", bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		var errResp ChatResponse
		msg := strings.TrimSpace(string(body))
		if json.Unmarshal(body, &errResp) == nil && errResp.Error != nil && errResp.Error.Message != "" {
			msg = errResp.Error.Message
		}
		if msg == "" {
			msg = resp.Status
		}
		return nil, &APIErrorResponse{StatusCode: resp.StatusCode, Message: msg}
	}

	var chatResp ChatResponse
	if err := json.Unmarshal(body, &chatResp); err != nil {
		return nil, err
	}

	if chatResp.Error != nil {
		return nil, &APIErrorResponse{StatusCode: resp.StatusCode, Message: chatResp.Error.Message}
	}

	if len(chatResp.Choices) == 0 {
		return nil, &APIErrorResponse{StatusCode: resp.StatusCode, Message: "no choices in response"}
	}

	var verdict Verdict
	if err := json.Unmarshal([]byte(chatResp.Choices[0].Message.Content), &verdict); err != nil {
		return nil, err
	}

	return &verdict, nil
}

type APIErrorResponse struct {
	StatusCode int
	Message    string
}

func (e *APIErrorResponse) Error() string {
	return fmt.Sprintf("API error %d: %s", e.StatusCode, e.Message)
}
