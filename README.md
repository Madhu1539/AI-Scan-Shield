# AI Scam Shield

**Check before you trust.**

AI Scam Shield helps users assess suspicious SMS messages, WhatsApp forwards, emails, fake offers, and website URLs across **English, Hindi, and Hinglish**. It combines deterministic scam rules, grounded LLM reasoning, and safe URL reputation checks to explain *why* content appears risky and provide calm, actionable guidance—both before clicking and after an interaction.

> [!NOTE]
> Risk scores are **risk indicators**, not calibrated probabilities or guarantees. A **Low risk indicators** assessment never verifies that a sender or website is genuine. Always inspect the reported checks and limitations, and see [docs/evaluation_report.md](docs/evaluation_report.md) for engineering validation limits.

---

## Key Features

- **Multi-Mode Scam Analyzer (`/`)**: Analyze **Text / Message**, **Email Text**, or **Website URL** without requiring an account. Guest scans are ephemeral (zero database storage, rate-limited).
- **India-Focused & Multilingual Detection**: Covers UPI/QR scams, KYC/account-suspension phishing, digital arrest extortion, fake job/prize lures, and social engineering across English, Hindi, and Hinglish.
- **Deterministic + AI Hybrid Scoring (`s1.1`)**:
  - Correlation-group signal deduplication across rules and AI.
  - Hard floors (`F1`–`F5`, `M1`) and a multi-group critical gate prevent prompt injections from suppressing obvious scam cues or weak cues from over-escalating verdicts.
  - Missing/unavailable checks (`unavailable` / `failed`) produce `partial` or `unable_to_assess` outcomes—never a false "safe" verdict.
- **SSRF-Safe URL Inspection**: Never opens or scrapes target pages. Performs lexical/homoglyph/IDN checks, query-stripped reputation lookups (**Google Safe Browsing** + **URLhaus**), and best-effort non-core **RDAP** domain-age checks with redirect SSRF validation.
- **Incident Recovery & Awareness (`/prevention`)**: Interactive *"Already acted?"* guidance by scenario plus India Cyber Crime Helpline (**1930**), **cybercrime.gov.in**, and **Chakshu (`sancharsaathi.gov.in`)** resources.
- **Private Accounts & Controls (`/auth`, `/dashboard`, `/insights`, `/history`, `/settings`)**: Optional Supabase Auth accounts with email-verification gating, redacted scan history search/filter/deletion, retention settings, and account deletion.

---

## Security & Privacy Architecture

- **XSS & Safe Rendering**: ESLint enforces `react/no-danger`; untrusted message snippets render as plain text nodes and extracted URLs are defanged (`hxxp://` / `hxxps://`) without clickable external `<a>` tags.
- **HttpOnly BFF Sessions & CSRF**: Supabase client sessions use `persistSession: false` (never saved to `localStorage`), exchanging tokens into backend-issued `HttpOnly; SameSite=Lax` cookies (`scam_shield_access`) paired with double-submit `X-CSRF-Token` validation (`scam_shield_csrf`) on mutating routes.
- **Strict JWT & Startup Validation**: Backend validates RS256/JWKS signatures, `iss`, `exp`, `sub`, `aud`, and `amr` authentication timestamps, enforces a 64 KiB pre-parse ASGI body limit, escapes SQL `LIKE` wildcards, and blocks wildcard `*` CORS or weak `CONTENT_HMAC_SECRET` values in production.
- **Database Isolation (RLS)**: Supabase PostgreSQL schema ([backend/migrations/001_init.sql](backend/migrations/001_init.sql)) enforces Row-Level Security on all user tables plus `audit_events` and `deletion_ledger`.

---

## Repository Structure

```text
├── backend/
│   ├── app/
│   │   ├── api/routes/         # FastAPI endpoints (analyze, auth_profile, scans, dashboard, awareness)
│   │   ├── core/               # Config validation, JWT/cookie auth + CSRF, ASGI body cap & CSP middleware
│   │   ├── db/                 # Async SQLAlchemy models & session management (SQLite / Postgres pooler)
│   │   ├── schemas/            # Pydantic v2 request/response contracts
│   │   └── services/           # Rules, Gemini AI client, scorer s1.1, URL parser/reputation, privacy/rate-limit
│   ├── eval/                   # Engineering rule evaluation dataset & runner (run_eval.py)
│   ├── migrations/             # Supabase Postgres DDL & RLS policies (001_init.sql)
│   ├── scripts/                # OpenAPI exporter & daily retention cleanup (cleanup_retention.py)
│   └── tests/                  # Pytest unit, integration, QA & AppSec regression suites
├── frontend/
│   ├── src/
│   │   ├── components/         # Layout, ErrorBoundary, ResultPanel, IncidentGuidance, RiskBadge
│   │   ├── context/            # Cookie-BFF AuthContext with session/error state
│   │   ├── lib/                # Fetch API client (credentials + X-CSRF-Token) & Supabase client
│   │   ├── pages/              # Route-lazy Analyzer, Auth, Dashboard, Insights, History, Prevention, Settings
│   │   └── test/               # Vitest + React Testing Library suite
│   └── vercel.json             # Same-origin /api/* rewrite to Render + SPA fallback + CSP/HSTS headers
├── contracts/openapi.json      # OpenAPI 3.x schema exported from FastAPI
├── docs/                       # Evaluation report, provider checklist, threat model & deployment notes
├── render.yaml                 # Render Web Service blueprint for FastAPI backend
└── .env.example                # Backend environment variable template
```

---

## Quick Start (Local Development)

### 1. Backend (`FastAPI`)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item ..\.env.example .env
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

- Guest scanning works immediately out of the box with local SQLite (`DATABASE_URL=sqlite+aiosqlite:///./scam_shield.db`); unconfigured external keys cleanly degrade those checks to `unavailable`.
- For Supabase Auth & Postgres, apply [backend/migrations/001_init.sql](backend/migrations/001_init.sql) in Supabase SQL Editor and set `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and your Session Pooler `DATABASE_URL` in `backend/.env`.

### 2. Frontend (`React + Vite`)

```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://127.0.0.1:8000` (see [frontend/vite.config.ts](frontend/vite.config.ts)).

---

## Verification & Tests

### Backend
```powershell
backend\.venv\Scripts\ruff.exe check backend\app backend\tests backend\scripts
backend\.venv\Scripts\pytest.exe -c backend\pyproject.toml backend\tests -v
backend\.venv\Scripts\python.exe backend\eval\run_eval.py
```

### Frontend
```powershell
npm --prefix frontend run lint
npm --prefix frontend run build
npm --prefix frontend test
```

### OpenAPI Sync
```powershell
backend\.venv\Scripts\python.exe backend\scripts\export_openapi.py
```

---

## Deployment (Render + Vercel)

See [docs/deployment-and-rollback.md](docs/deployment-and-rollback.md) for pre-launch security gates and rollback steps:

1. **Backend on Render ([render.yaml](render.yaml)):**
   - **Root Directory:** `backend` | **Build:** `pip install -r requirements.txt` | **Start:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1` | **Health Check:** `/api/health`
   - Set `APP_ENV=production`, strong `CONTENT_HMAC_SECRET` (32+ chars), Supabase `DATABASE_URL` / `SUPABASE_URL` / `SUPABASE_ANON_KEY`, provider keys, and `CORS_ALLOW_ORIGINS=https://<your-vercel-domain>.vercel.app`.
2. **Frontend on Vercel ([frontend/vercel.json](frontend/vercel.json)):**
   - Update the `/api/:path*` rewrite destination in `frontend/vercel.json` to your Render service URL so cookie-authenticated requests stay same-origin.
   - **Root Directory:** `frontend` | **Build:** `npm run build` | **Output:** `dist`
   - Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` only (leave `VITE_API_BASE_URL` unset so `/api/*` routes through the Vercel proxy).
3. **Supabase Auth Redirects & Retention Cron:**
   - Update **Site URL** and **Redirect URLs** in Supabase Auth settings to your Vercel URL (`https://<your-vercel-domain>.vercel.app/**`).
   - Schedule daily execution of `python backend/scripts/cleanup_retention.py` against your production DB.
