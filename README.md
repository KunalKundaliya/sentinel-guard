# SHADOWWATCH

[![PHP](https://img.shields.io/badge/PHP-8.3%2B-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](compose.yaml)

**SHADOWWATCH** is a self-hosted application security operations platform for collecting security telemetry, evaluating behavioral rules, scoring risk, and coordinating incident response in real time.

## Highlights

- Live security event and threat-alert stream with PostgreSQL `LISTEN/NOTIFY` and SSE
- Batch and single-event ingestion with API-key authentication and HMAC-SHA256 signatures
- Configurable detection rules, risk profiles, alerts, and response policies
- Central review queue with case notes, reversible account actions, and audit trails
- Role-based access control for administrators, analysts, and viewers
- Application and API-key lifecycle management
- Retention tooling, background worker, SDK examples, and Docker deployment
- Responsive five-chapter operator dashboard with live charts and 3D visualization

## Dashboard Chapters

| Chapter | Operational focus |
|---|---|
| 01 Watchtower | System posture and real-time command overview |
| 02 Signals | Event exploration and detection activity |
| 03 Hunt | Threat alerts and user-risk investigation |
| 04 Investigation | Case timeline, notes, evidence, and response actions |
| 05 Response | Applications, credentials, rules, and response policies |

## Architecture

```mermaid
flowchart LR
    SDK[PHP / JavaScript SDK] -->|HTTPS + API key + HMAC| GW[PHP API Gateway]
    APP[Monitored Applications] -->|REST ingestion| GW
    GW --> VAL[Event Validation]
    VAL --> DB[(PostgreSQL)]
    DB --> PIPE[Event Pipeline]
    PIPE --> RULE[Rule Evaluator]
    RULE --> RISK[Risk Scoring]
    RISK --> DB
    DB -->|LISTEN / NOTIFY| SSE[SSE Publisher]
    SSE --> UI[Operator Dashboard]
    WORKER[Background Worker] -->|Pending events| PIPE
    OPERATOR[Admin / Analyst / Viewer] -->|Session + RBAC| GW
```

```text
shadowwatch/
├── bin/                     # Migration, seed, worker, and retention commands
├── config/                  # Environment, database, application, and routes
├── database/migrations/     # Ordered PostgreSQL schema migrations
├── public/                  # Front controller and browser assets
├── sdks/                    # PHP and JavaScript client SDKs
├── src/
│   ├── Auth/                # Password hashing, sessions, and RBAC
│   ├── Controllers/         # Web, REST, and SSE endpoints
│   ├── Core/                # Router, container, database, requests, responses
│   ├── Middleware/          # Security headers, auth, HMAC, and rate limits
│   ├── Models/              # PostgreSQL domain models
│   └── Services/            # Ingestion, pipeline, rules, risk, review, and SSE
├── storage/                 # Runtime logs and sessions
├── tests/                   # Backend smoke and integration tests
└── views/                   # Server-rendered dashboard templates
```

## Quick Start

### Docker Compose

```bash
cp .env.example .env
```

Set a strong `DB_PASSWORD` and `APP_KEY`, then run:

```bash
docker compose up --build -d
docker compose exec app php bin/seed.php
```

Open `http://localhost:8080`.

### Local PHP

Requirements: PHP 8.3+, `pdo_pgsql`, PostgreSQL 16, and Composer dependencies.

```bash
cp .env.example .env
php bin/migrate.php
php bin/seed.php
php -S 127.0.0.1:8080 -t public public/index.php
```

In another terminal, start asynchronous event processing:

```bash
php bin/worker.php
```

## Default Accounts

The seed command creates the following local accounts. Change their passwords before exposing SHADOWWATCH outside a trusted environment.

| Role | Login |
|---|---|
| Admin | `admin@shadowwatch.local` |
| Analyst | `analyst@shadowwatch.local` |
| Viewer | `viewer@shadowwatch.local` |

## Key Operations

### Migrate

```bash
php bin/migrate.php
```

### Seed

```bash
php bin/seed.php
```

### Run the worker

```bash
php bin/worker.php
```

### Enforce retention

```bash
php bin/retention.php --dry-run
php bin/retention.php
```

Set `EVENT_RETENTION_DAYS` and `EVENT_RETENTION_BATCH_SIZE` in `.env`.

## API Overview

### Public health check

```http
GET /api/v1/health
```

### Ingest an event

```http
POST /api/v1/events
Authorization: Bearer <api_key>
X-ShadowWatch-Timestamp: <unix_timestamp>
X-ShadowWatch-Signature: <hmac_sha256>
Content-Type: application/json
```

The SDKs in `sdks/php` and `sdks/js` provide request signing and integration examples.

### Operator APIs

Session-authenticated operators can access dashboard metrics, events, alerts, review queues, rules, risk profiles, applications, and response policies under the permissions enforced by the RBAC middleware.

## Security Model

- Argon2id/Bcrypt password hashing support
- Session and role middleware on operator routes
- API-key authentication with HMAC-SHA256 signed ingestion
- Timestamp validation and per-application rate limiting
- Security response headers and HTTP-only, SameSite session cookies
- Audit logging for sensitive administrative and response operations
- API credentials are shown once and stored as hashes

Run SHADOWWATCH behind HTTPS in production. Restrict database and internal worker access, rotate application secrets, and review the retention policy regularly.

## Testing

```bash
php tests/smoke_test.php
php sdks/php/tests/integration_test.php
php sdks/python/tests/test_integration.py
```

Additional syntax checks:

```bash
php -l public/index.php
php -l bin/migrate.php
node --check public/assets/js/app.js
node --check public/assets/js/sse-client.js
node --check public/assets/js/scene3d.js
```

## Production Checklist

- Set `APP_ENV=production`, `APP_DEBUG=false`, and `APP_URL` to the public HTTPS origin
- Generate a unique 64-character `APP_KEY`
- Use a strong database password and restricted database account
- Set `SESSION_SECURE=true` behind HTTPS
- Schedule `php bin/retention.php` regularly
- Keep PostgreSQL backups and test restoration
- Run the PHP and worker processes under separate supervisor/systemd/Docker services
- Add reverse-proxy TLS, logging, monitoring, and container resource limits

## Contributing

Contributions are welcome. Open an issue before large architectural changes and include focused tests for behavior, security, or API changes.

## License

SHADOWWATCH is released under the [MIT License](LICENSE).
