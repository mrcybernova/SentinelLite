# SentinelLite — Lightweight SIEM / Log Ingestion & Alerting Platform

SentinelLite is a full-stack, zero-bloat **Security Information and Event Management (SIEM)** platform built with **TypeScript, Fastify, SQLite (`better-sqlite3`), and a real-time web dashboard**.

It lets you ingest structured security logs (SSH/auth, Nginx/API access, app audit events), normalize them into a common schema, evaluate **detection-as-code rules** (single-event matches + sliding-window thresholds), raise deduplicated alerts, and trigger webhook notifications—all locally in one clean repo.

---

## Architecture Overview

```text
Log Producers (Apps / SSH / Nginx / curl)
          │  POST /api/ingest (Bearer API key)
          ▼
┌────────────────────────────────────────────────────────┐
│ Fastify API Server (src/server.ts)                     │
│  1. Authenticate collector via SHA-256 hashed API key  │
│  2. Normalize fields (timestamp, source, eventType,    │
│     severity, srcIp, actor, action, status, message)   │
│  3. Persist normalized event in SQLite (WAL mode)      │
│  4. Run Detection Engine (src/engine.ts)               │
│     • Single-event rules (e.g. privilege escalation)   │
│     • Threshold rules (e.g. 5 failed logins / 60s)     │
│     • Cooldown deduplication (avoids alert storms)     │
│  5. Optional webhook dispatch on new alert             │
└────────────────────────────────────────────────────────┘
          │
          ▼
Dashboard UI (src/public/index.html)
  • Overview metrics (events, open alerts, criticals)
  • Searchable/filterable Event Explorer
  • Alert Triage queue (acknowledge / resolve / false_positive)
  • Active Detection Rules viewer
```

---

## Project Structure

```text
sentinel-lite-siem/
├── README.md
├── SECURITY.md
├── package.json
├── tsconfig.json
├── .env.example
├── rules/
│   └── default-rules.json     # Editable detection-as-code rules
├── src/
│   ├── server.ts              # Fastify API, auth, headers, webhook sender
│   ├── db.ts                  # SQLite schema, indexes, event & alert queries
│   ├── normalizer.ts          # Safe field normalization & coercion
│   ├── engine.ts              # Single-event + sliding-window detection engine
│   ├── seed.ts                # Demo data generator (simulates attacks)
│   └── public/
│       └── index.html         # Dark-mode SOC triage dashboard (XSS-safe DOM)
└── test/
    └── siem.test.mjs          # Automated ingestion, detection, dedup & triage tests
```

---

## Quick Start

### Prerequisites
* Node.js 20+ (uses built-in `node:test` and `fetch`)

### 1. Install & Configure
```bash
cp .env.example .env
npm install
npm run build
```

### 2. Start the Server
```bash
npm run dev
```
Open `http://localhost:3001` to view the SOC dashboard.

### 3. Seed Realistic Security Events & Alerts
In a second terminal:
```bash
npm run seed
```
This injects sample `ssh`, `nginx`, and `app-auth` events—including a brute-force login burst, a `sudo` privilege escalation, and an SQLi probe—so your dashboard immediately lights up with alerts.

### 4. Run Automated Tests
```bash
npm test
```

---

## Sending Logs via API

All ingestion requests require `Authorization: Bearer <INGEST_API_KEY>` (default in `.env.example`: `dev-ingest-key-change-me`).

### Single Event
```bash
curl -X POST http://localhost:3001/api/ingest \
  -H "Authorization: Bearer dev-ingest-key-change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "app-auth",
    "eventType": "login_failed",
    "severity": "medium",
    "srcIp": "203.0.113.42",
    "actor": "alice@example.com",
    "status": "failure",
    "message": "Invalid password attempt"
  }'
```

### Batch Ingestion
```bash
curl -X POST http://localhost:3001/api/ingest \
  -H "Authorization: Bearer dev-ingest-key-change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "events": [
      { "source": "ssh", "eventType": "login_failed", "srcIp": "198.51.100.7", "actor": "root" },
      { "source": "ssh", "eventType": "login_failed", "srcIp": "198.51.100.7", "actor": "root" }
    ]
  }'
```

---

## Detection Rules (`rules/default-rules.json`)

SentinelLite supports two rule types out of the box:

1. **`match` (single-event):** Fires immediately when an incoming event satisfies all `match` key-value conditions (e.g., `eventType: "privilege_escalation"` or `messageContains: "UNION SELECT"`).
2. **`threshold` (sliding-window):** Counts matching events grouped by `groupBy` (e.g., `srcIp` or `actor`) within `windowSeconds`. Fires once the count reaches `threshold`, then suppresses duplicate alerts for `cooldownSeconds`.

Example rule:
```json
{
  "id": "ssh-bruteforce",
  "name": "Brute Force Login Attempt",
  "description": "5 or more failed logins from the same source IP within 60 seconds",
  "severity": "high",
  "enabled": true,
  "type": "threshold",
  "match": {
    "eventType": "login_failed"
  },
  "groupBy": "srcIp",
  "threshold": 5,
  "windowSeconds": 60,
  "cooldownSeconds": 120
}
```

---

## API Reference

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/ingest` | Bearer API Key | Ingest 1 or up to 500 events per request |
| `GET` | `/api/stats` | Public (demo) | Dashboard counters (events, open alerts, severities) |
| `GET` | `/api/events` | Public (demo) | Filter by `q`, `source`, `severity`, `eventType`, `limit` |
| `GET` | `/api/alerts` | Public (demo) | List alerts filtered by `status` or `severity` |
| `PATCH` | `/api/alerts/:id` | Public (demo) | Triage alert (`open`, `acknowledged`, `resolved`, `false_positive`) |
| `GET` | `/api/rules` | Public (demo) | Inspect active detection rules |
| `GET` | `/health` | Public | Health check |

---

## Security Hygiene & Production Notes

* **Timing-safe API key verification:** `INGEST_API_KEY` is hashed with SHA-256 and compared via `crypto.timingSafeEqual`.
* **XSS-safe dashboard:** All untrusted log strings (`message`, `actor`, `srcIp`) are rendered with `textContent`—never `innerHTML`—to prevent stored XSS from malicious log payloads (a classic SIEM vulnerability!).
* **SQL injection proof:** All queries use parameterized prepared statements in `better-sqlite3`.
* **Scaling path:** Swap SQLite for PostgreSQL/TimescaleDB or ClickHouse, put Redis/Kafka in front of `/api/ingest`, and add RBAC auth to the dashboard routes before exposing it on the public internet.
