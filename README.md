# Suricata AI Triage

Automatically triage Suricata IDS alerts with AI (Groq, OpenAI, or any OpenAI-compatible API), cache benign results to avoid re-analysis, and optionally ban malicious external IPs.

---

## Quick Start

```bash
# 1. Clone and enter the directory
cd surricata-openai-triage

# 2. Create required directories
mkdir -p config rules logs evebox/data triage

# 3. Generate network inventory (see below) and place at triage/network_context.md
touch triage/network_context.md

# 4. Create a placeholder banip.txt
touch triage/banip.txt

# 5. Edit docker-compose.yml with your Discord webhook and API keys

# 6. Start everything
docker compose up -d

# 7. View logs
docker compose logs -f suricata-ai-triage
```

Access the ban IP feed at: `http://localhost:8081/`

---

## Full Stack (docker compose)

Save the following as `docker-compose.yml` in your project root and run `docker compose up -d`:

```yaml
services:
  suricata:
    image: jasonish/suricata:latest
    container_name: suricata
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
      - SYS_NICE
    volumes:
      - ./config:/etc/suricata
      - ./rules:/var/lib/suricata/rules
      - ./logs:/var/log/suricata
    command: -i eno1
    restart: unless-stopped

  evebox:
    image: jasonish/evebox:latest
    container_name: evebox
    volumes:
      - ./logs:/var/log/suricata:ro
      - ./evebox/data:/var/lib/evebox
    command: >
      evebox server -D /var/lib/evebox
      --no-tls
      --datastore sqlite
      --input /var/log/suricata/eve.json
      --host 0.0.0.0 --port 5636
    restart: unless-stopped
    networks:
      - default

  suricata-ai-triage:
    image: tdedobbeleer/suricata-triage:latest
    container_name: suricata-ai-triage
    restart: unless-stopped
    volumes:
      - ./logs:/var/log/suricata:ro
      - ./triage:/app/data
    depends_on:
      - suricata
    ports:
      - 8081:8080
    environment:
      - TZ=Europe/Brussels
      - BANIP_TXT_PATH=/app/data/banip.txt
      - NETWORK_CONTEXT_PATH=/app/data/network_context.md
      - BENIGN_CACHE_PATH=/app/data/benign_cache.json
      - AI_API_KEY=dumy #Set your API key here
      - AI_BASE_URL=https://api.groq.com/openai/v1 #Groq or different openAI api
      - AI_MODEL=openai/gpt-oss-120b #Primary Model
      - AI_BACKUP_MODELS=openai/gpt-oss-20b,qwen/qwen3.8-27b #Backup model
      - DISCORD_WEBHOOK_URL=dummy #Full webhook URL
      - HOME_NET_PREFIX=192.168.

networks:
  default:
    external: false
```

This runs:

| Service              | Image                          | Purpose                                                      |
| -------------------- | ------------------------------ | ------------------------------------------------------------ |
| `suricata`           | `jasonish/suricata`            | IDS with rules from `./rules`, customize yourself if needed. |
| `evebox`             | `jasonish/evebox`              | Web UI for searching eve.json. Optional.                     |
| `suricata-ai-triage` | `tdedobbeleer/suricata-triage` | AI triage + ban IP feed                                      |

### Prerequisites

- Docker + Docker Compose v2
- Network interface name (e.g., `eno1`, `eth0`, `br0`) - adjust in compose
- Discord webhook URL
- AI API key (Groq, OpenAI, or compatible)

### Directory layout

```
project/
├── config/              # Suricata config
│   ├── suricata.yaml
│   └── ...
├── rules/               # Suricata rules
│   ├── suricata.rules
│   └── ...
├── logs/                # Suricata eve.json (mounted into triage)
├── evebox/
│   └── data/            # EveBox SQLite datastore
└── triage/
    ├── network_context.md   # Your network inventory
    ├── benign_cache.json    # Auto-generated (7-day cache)
    └── banip.txt            # Auto-generated blocklist (served on :8081)
```

---

## Environment Variables

### Suricata AI Triage

| Variable               | Default                        | Description                                           |
| ---------------------- | ------------------------------ | ----------------------------------------------------- |
| `TZ`                   | (system)                       | Timezone for log timestamps (e.g., `Europe/Brussels`) |
| `BANIP_TXT_PATH`       | `/app/data/banip.txt`          | Path to ban IP output file                            |
| `EVE_LOG_PATH`         | `/var/log/suricata/eve.json`   | Path to Suricata eve.json log                         |
| `NETWORK_CONTEXT_PATH` | `/app/data/network_context.md` | Path to network inventory markdown                    |
| `BENIGN_CACHE_PATH`    | `/app/data/benign_cache.json`  | Path to benign alert cache                            |
| `BENIGN_TTL_SECONDS`   | `604800` (7 days)              | How long benign results stay cached                   |
| `HOME_NET_PREFIX`      | `192.168.`                     | Your home network IP prefix                           |
| `AI_BASE_URL`          | `http://ollama:11434/v1`       | OpenAI-compatible API base URL                        |
| `AI_API_KEY`           | `ollama`                       | API key for AI backend                                |
| `AI_MODEL`             | (none)                         | Primary model (e.g., `openai/gpt-oss-120b`)           |
| `AI_BACKUP_MODELS`     | `gemma3:1b,qwen3:1.7b`         | Comma-separated fallback models                       |
| `DISCORD_WEBHOOK_URL`  | (required)                     | Discord webhook for threat alerts                     |

### Network Context

Place your inventory at `triage/network_context.md`. Example:

```markdown
# Home Network Inventory

## Routers & Gateways

- 192.168.1.1 - ASUS RT-AX86U router (trusted)
- 192.168.1.254 - Pi-hole DNS

## Internal Hosts

- 192.168.1.10 - NAS (Synology DS920+) - runs SSH from 192.168.1.20
- 192.168.1.20 - Home server (Docker) - runs services on 443, 8080
- 192.168.1.30 - IoT: Smart TV - only uses internet, no inbound
- 192.168.1.31 - IoT: NAS backup - only receives from NAS

## Known Services

- 192.168.1.10:5000 - Synology DSM (expected admin access)
- 192.168.1.20:8080 - Web UI for monitoring (expected)

## Critical ban rules

- What should be ignored?
- What should certainly be caught, when do you want to ban an ip, ... ?
```

## This context is passed to the AI so it knows what's expected vs. suspicious.

## AI Backend

Supports any OpenAI-compatible API. Examples:

### Groq (free tier)

```yaml
AI_BASE_URL=https://api.groq.com/openai/v1
AI_API_KEY=gsk_your_api_key
AI_MODEL=openai/gpt-oss-120b
AI_BACKUP_MODELS=openai/gpt-oss-20b,qwen/qwen3.8-27b
```

### OpenAI

```yaml
AI_BASE_URL=https://api.openai.com/v1
AI_API_KEY=sk-your_openai_key
AI_MODEL=gpt-4o-mini
```

### Local Ollama

```yaml
AI_BASE_URL=http://ollama:11434/v1
AI_API_KEY=ollama
AI_MODEL=gemma3:1b
AI_BACKUP_MODELS=qwen3:1.7b
```

The triager tries `AI_MODEL`, then falls back through `AI_BACKUP_MODELS` in order. If all fail, it enters a 30-second cooldown.

---

## Ban IP Logic

Banned IPs are appended to `BANIP_TXT_PATH` (one per line), served at `/banip` on port 8080. Wire your firewall/router to fetch this feed for automatic blocking. I use BanIP on OpenWRT and add this to the feeds.

**Example ban feed URL:** `http://your-router:8081/banip` (or wherever your router can fetch it)

---

## How It Works

1. **Tails** `/var/log/suricata/eve.json` (survives log rotation)
2. **Filters** noisy alerts (ET SCAN, ET DROP, external low-severity)
3. **Checks cache** - previously-benign alerts (same sig+src+dst) skip AI
4. **Deduplicates** - same alert within 15 min is skipped
5. **Sends to AI** with recent context (DNS/HTTP/TLS events for involved IPs)
6. **AI returns** verdict: threat bool, severity, explanation, action, optional ban_ip
7. **Notifies Discord** for MEDIUM/HIGH/CRITICAL threats
8. **Records** benign results in cache (with context mtime invalidation)

Log output example:

```
[2026-12-24 15:13:42] TRIAGING alert -> flow=(1.2.3.4:5678 -> 192.168.1.1:80) sig='ET EXPLOIT ...'
[2026-12-24 15:13:43] DECISION [openai/gpt-oss-120b] (1.2s) threat=true severity=HIGH notify=true cached=false | flow=... | title='...' | reason='...'
[2026-12-24 15:13:43] Banned IP added to blocklist: 1.2.3.4
```

Skip reasons also log:

```
[2026-12-24 15:14:00] SKIP noisy: sig='ET SCAN ...' src=... dst=...
[2026-12-24 15:14:00] SKIP cached: sig='...' src=... dst=...
[2026-12-24 15:14:00] SKIP dedup: sig='...' src=... dst=... (last seen 5m ago)
```

---

## Setup Checklist

- [ ] Docker + Compose installed
- [ ] Discord webhook created (Server Settings → Integrations → Webhooks)
- [ ] AI API key obtained
- [ ] `network_context.md` written with your inventory
- [ ] `rules/` populated with `.rules` files (Suricata/Snort format)
- [ ] `config/suricata.yaml` updated for your interface
- [ ] Port 8081 free
- [ ] Firewall allows :8081 only from trusted sources (it serves ban IPs)

---

## Troubleshooting

**No alerts triaged**

```bash
docker compose logs suricata-ai-triage
```

Look for `HEARTBEAT` stats every 30s. If `alerts=0`, check Suricata is logging to eve.json:

```bash
docker compose exec suricata tail -f /var/log/suricata/eve.json
```

**All alerts skipped**

- `SKIP noisy` → too aggressive; check signature patterns
- `SKIP cached` → clear cache: `docker compose exec suricata-ai-triage rm /app/data/benign_cache.json`
- `SKIP dedup` → wait 15 min or it's the same alert

**Ban IPs not appearing**

- Check `BANIP_TXT_PATH` volume mount
- AI may have returned empty `ban_ip` (correct if not external threat)
- Verify with `curl http://localhost:8081/`

**AI errors / model not found**

- Check `AI_MODEL` format for your provider
- Try `AI_BACKUP_MODELS` with models your provider supports
- Check API key / base URL

**Timezone wrong in logs**

- Set `TZ` in compose (e.g., `Europe/Brussels`)
- Requires tzdata in the container (included in Dockerfile)

---

## Licence / Attribution

Mainly built with the help of AI. Docker images built via CircleCI on `main` branch pushes.
