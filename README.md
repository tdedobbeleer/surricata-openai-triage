# Suricata AI Triage - Go Version

A Go triage tool that uses AI models to analyze alerts.

## Project Structure

```
suricata-triage/
├── main.go          # Entry point
├── config.go        # Configuration loading from environment variables
├── models.go        # Data structures and types
├── logger.go        # Logging utilities
├── context.go       # Network context and system prompt management
├── cache.go         # Benign alert caching
├── ai.go            # AI client with fallback model support
├── discord.go       # Discord webhook notifications
├── suricata.go      # Suricata EVE log tailing
├── triage.go        # Core triage logic
├── go.mod           # Go module definition
```

## Environment Variables

| Variable               | Description                      | Default                      |
| ---------------------- | -------------------------------- | ---------------------------- |
| `EVE_PATH`             | Path to Suricata eve.json        | `/var/log/suricata/eve.json` |
| `NETWORK_CONTEXT_PATH` | Path to network context markdown | `/app/network_context.md`    |
| `BENIGN_CACHE_PATH`    | Path to benign cache JSON        | `/app/benign_cache.json`     |
| `BENIGN_TTL_SECONDS`   | Cache TTL in seconds             | `604800` (7 days)            |
| `AI_MODEL`             | Primary AI model                 | (none)                       |
| `AI_BACKUP_MODELS`     | Comma-separated fallback models  | `gemma3:1b,qwen3:1.7b`       |
| `AI_BASE_URL`          | AI API base URL                  | `http://ollama:11434/v1`     |
| `AI_API_KEY`           | AI API key                       | `ollama`                     |
| `DISCORD_WEBHOOK_URL`  | Discord webhook URL              | **required**                 |
| `HOME_NET_PREFIX`      | Home network CIDR prefix         | `192.168.`                   |

## Building

```bash
go build -o suricata-triage
```

## Running

```bash
# Set required environment variables
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."

# Optional: customize other settings
export AI_MODEL="gemma3:1b"
export AI_BASE_URL="http://localhost:11434/v1"

# Run
./suricata-triage
```

## Features

- **Multi-model fallback**: Tries primary model, then falls back to backup models
- **Intelligent caching**: Caches benign decisions with TTL and context invalidation
- **Noise filtering**: Skips known noisy signatures and external low-severity alerts
- **Deduplication**: Prevents repeated alerts within configurable window
- **Context awareness**: Maintains recent DNS/HTTP/TLS events per IP for AI context
- **Discord notifications**: Sends rich embeds for real threats
- **Log rotation handling**: Detects and handles log file rotation/truncation
- **Statistics**: Periodic heartbeat logging of processing stats

## Architecture

The code is organized into separate files by responsibility:

1. **config.go** - Loads all configuration from environment variables
2. **models.go** - All data structures (AlertEvent, Verdict, etc.)
3. **logger.go** - Thread-safe logging with timestamps
4. **context.go** - Manages network context file and system prompt caching
5. **cache.go** - Benign alert cache with TTL and context mtime invalidation
6. **ai.go** - HTTP client for AI API with retry logic and model fallback
7. **discord.go** - Discord webhook client for notifications
8. **suricata.go** - Tails the EVE JSON log file with rotation detection
9. **triage.go** - Core alert processing pipeline
10. **main.go** - Wires everything together and runs the main loop
