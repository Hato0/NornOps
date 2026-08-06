<div align="center">

# NornOps

### Normalize, enrich, and score indicators of compromise — then track investigations as cases.

A multi-tenant SaaS workbench for SOC analysts. Paste raw indicators (IPs, domains, URLs, hashes, emails), get a unified verdict aggregated across leading threat-intelligence sources, and organize your findings into cases.

<br/>

![Status](https://img.shields.io/badge/status-MVP-blue)
![License](https://img.shields.io/badge/license-Proprietary-lightgrey)
![Python](https://img.shields.io/badge/python-3.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

</div>

---

## ✨ Features

- **🔎 Multi-source IOC enrichment** — one request fans out to VirusTotal, AbuseIPDB, ANY.RUN, GreyNoise, AlienVault OTX, ThreatFox, and URLhaus, then merges results into a single, scored verdict.
- **🧮 Normalization & scoring** — indicators are canonicalized (defanging, casing, encoding) and scored into a `clean` / `suspicious` / `malicious` label with a confidence signal.
- **⚡ Redis caching** — enrichment responses are cached (with separate TTLs for hits and misses) to stay fast and respect provider rate limits.
- **🧰 Case management** — group findings into cases with title, description, tags, status (open/closed), creator, and timestamps. Full CRUD, scoped per organization.
- **🌐 Community sharing** — publish indicators to a cross-org feed from Search/Detail, browse tips, and import them into your organization.
- **🏢 Multi-tenant** — users belong to organizations; all data is isolated per org.
- **🔐 JWT auth** — register, log in, and access org-scoped resources with bearer tokens.
- **🩺 Graceful degradation** — a slow or failing provider never breaks the response; each source reports its own status.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    U["👤 Analyst"] --> FE["Next.js Frontend<br/>(App Router · Tailwind)"]
    FE -->|"REST + JWT"| API["FastAPI Backend"]
    API --> DB[("PostgreSQL")]
    API --> CACHE[("Redis")]
    API --> ORCH["Enrichment Orchestrator"]
    ORCH --> VT["VirusTotal"]
    ORCH --> AB["AbuseIPDB"]
    ORCH --> AR["ANY.RUN"]
    ORCH --> GN["GreyNoise"]
    ORCH --> OTX["AlienVault OTX"]
    ORCH --> TF["ThreatFox"]
    ORCH --> UH["URLhaus"]
```

| Layer | Technology |
| --- | --- |
| **Frontend** | Next.js 15 (App Router) · React 19 · TypeScript · Tailwind CSS v4 |
| **Backend** | FastAPI · Pydantic v2 · SQLAlchemy 2.0 · Alembic |
| **Data** | PostgreSQL 16 · Redis 7 |
| **Auth** | OAuth2 password flow · JWT bearer tokens |
| **Infra** | Docker Compose |

---

## 🚀 Quick start (Docker)

The fastest way to run the whole stack locally:

```bash
cp .env.example .env        # set a strong JWT_SECRET and any provider API keys
docker network create dokploy-network 2>$null; # ignore error if it already exists (Windows)
# macOS/Linux: docker network create dokploy-network || true
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

| Service | URL |
| --- | --- |
| Frontend | http://localhost:3000 |
| API docs (Swagger) | http://localhost:8000/docs |
| Health check | http://localhost:8000/health |

> 💡 Provider API keys are optional. Any source without a configured key is simply skipped — the rest still run.

### Dokploy / production

1. Ensure DNS for `YOUR_DOMAIN` points at your Dokploy server **before** adding the domain (Let's Encrypt).
2. In Dokploy → your Compose app → **Domains**:
   - Domain: `YOUR_DOMAIN`
   - Service name: `frontend`
   - Port: `3000`
3. Environment (important — do **not** leave localhost values):
   - `CORS_ORIGINS=https://YOUR_DOMAIN`
   - `NEXT_PUBLIC_API_URL=` (empty — same-origin; Next proxies API calls)
   - `INTERNAL_API_URL=http://backend:8000`
4. **Redeploy** after any domain change (compose Traefik labels only apply on redeploy).
5. Local note: compose joins external `dokploy-network`. Create it once if needed:
   `docker network create dokploy-network`

---

## 🧑‍💻 Local development

<details>
<summary><strong>Backend</strong> (FastAPI)</summary>

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS/Linux
pip install -r requirements.txt

cp .env.example .env            # edit values (set a strong JWT_SECRET)
alembic upgrade head            # apply migrations
uvicorn app.main:app --reload
```

Run the test suite:

```bash
.venv\Scripts\python.exe -m pytest tests -q
```

</details>

<details>
<summary><strong>Frontend</strong> (Next.js)</summary>

```bash
cd frontend
npm install
npm run dev        # http://localhost:3000
npm run build      # production build + type-check
```

Set `NEXT_PUBLIC_API_URL` to point at the backend (defaults to `http://localhost:8000`).

</details>

---

## 📡 API overview

Interactive documentation is available at `/docs` (Swagger UI) and `/redoc`.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` | Liveness probe |
| `POST` | `/auth/register` | Create a user + organization |
| `POST` | `/auth/login` | OAuth2 password login → JWT |
| `GET` | `/auth/me` | Current user + memberships |
| `GET` | `/orgs/{org_id}` | Organization details |
| `GET` | `/orgs/{org_id}/members` | List organization members |
| `POST` | `/v1/ioc/enrich` | Normalize, enrich & score indicators |
| `POST` | `/orgs/{org_id}/cases` | Create a case |
| `GET` | `/orgs/{org_id}/cases` | List cases |
| `GET` | `/orgs/{org_id}/cases/{id}` | Retrieve a case |
| `PATCH` | `/orgs/{org_id}/cases/{id}` | Update a case |
| `DELETE` | `/orgs/{org_id}/cases/{id}` | Delete a case |

---

## ⚙️ Configuration

Configuration is driven by environment variables (see [`.env.example`](.env.example)). Key settings:

| Variable | Description | Default |
| --- | --- | --- |
| `JWT_SECRET` | Signing key for JWTs (**required**) | — |
| `DATABASE_URL` | PostgreSQL connection string | — |
| `REDIS_URL` | Redis connection string | `redis://redis:6379/0` |
| `CORS_ORIGINS` | Allowed frontend origins | `http://localhost:3000` |
| `VIRUSTOTAL_API_KEY` | VirusTotal key (optional) | — |
| `ABUSEIPDB_API_KEY` | AbuseIPDB key (optional) | — |
| `ANYRUN_API_KEY` | ANY.RUN key (optional) | — |
| `GREYNOISE_API_KEY` | GreyNoise key (optional) | — |
| `OTX_API_KEY` | AlienVault OTX key (optional) | — |
| `THREATFOX_API_KEY` | abuse.ch ThreatFox Auth-Key (optional) | — |
| `URLHAUS_API_KEY` | abuse.ch URLhaus Auth-Key (recommended) | — |
| `URLHAUS_ENABLED` | Register URLhaus without a key | `true` |
| `WINGET_PKGS_PATH` | Local microsoft/winget-pkgs checkout for path KB | — |
| `ENRICHMENT_TIMEOUT_SECONDS` | Overall enrichment budget | `15` |
| `CACHE_ENABLED` | Toggle Redis caching | `true` |
| `CACHE_TTL_SECONDS` | Cache TTL for hits | `3600` |
| `CACHE_TTL_NOT_FOUND_SECONDS` | Cache TTL for misses | `300` |

Path Encyclopedia seeds system binaries plus a curated software catalog (`backend/app/data/software_kb.json`: AnyDesk, Teams, Excel, Cursor, browsers, …). Refresh with:

```bash
python scripts/update_kb.py --only software
# Optional: import InstallationMetadata from a local winget-pkgs checkout
# WINGET_PKGS_PATH=/path/to/winget-pkgs python scripts/update_kb.py --only winget
```

---

## 📁 Project structure

```
.
├── docker-compose.yml
├── backend/                 # FastAPI application
│   ├── app/
│   │   ├── enrichment/      # provider clients, orchestrator, scoring, verdict
│   │   ├── routers/         # auth, orgs, ioc, cases, health
│   │   ├── models.py        # SQLAlchemy models
│   │   └── schemas.py       # Pydantic schemas
│   ├── alembic/             # database migrations
│   └── tests/               # pytest suite
└── frontend/                # Next.js application
    └── src/
        ├── app/(app)/       # authenticated pages (iocs, cases, dashboard…)
        ├── components/       # UI building blocks
        └── lib/              # API client, auth context, helpers
```

---

## 🗺️ Roadmap

- [x] Link enriched indicators directly to cases from the IOC search view
- [x] Case notes & activity history
- [x] Community indicator sharing
- [ ] Additional enrichment sources

---
[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://buymeacoffee.com/hato0)

<div align="center">
<sub>Built for SOC analysts — keep it simple, keep it fast.</sub>
</div>
