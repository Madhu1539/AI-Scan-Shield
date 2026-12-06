# Deployment, Hardening & Rollback Guide

## 1. Deployment Topology (§13)
- **Frontend**: Vercel / static CDN serving `frontend/dist` with strict CSP headers (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`).
- **Backend**: Render / Fly.io / Cloud Run running `uvicorn app.main:app` behind HTTPS.
- **Database & Auth**: Supabase PostgreSQL (apply `backend/migrations/001_init.sql` including Row-Level Security policies) + Supabase Auth.

## 2. Pre-Public-Launch Security Gates (§6.1.1 & §20.1)
1. **HttpOnly Cookie Session (Public-Launch Gate)**: Move Supabase client session from browser-readable storage to a backend-for-frontend (BFF) `HttpOnly; Secure; SameSite=Lax` cookie session with CSRF protection on mutating endpoints.
2. **Secrets Management**: Store `GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`, `CONTENT_HMAC_SECRET`, and `DATABASE_URL` in the host's secret manager. Never expose them in `VITE_*` frontend variables.
3. **Provider Verification**: Re-verify Gemini zero-retention/no-training tier, Web Risk vs Safe Browsing commercial license, URLhaus terms, and DPDPA 2023 privacy disclosures in `docs/providers.md`.
4. **Daily Retention Cleanup**: Schedule `cleanup_expired_scans` (`app/services/scan_store.py`) daily to delete rows past `expires_at` and record IDs in `deletion_ledger`.

## 3. Rollback Procedure
1. **Application Rollback**: Re-deploy the previous immutable container image / Vercel deployment tag; verify `/api/health` returns `200 ok`.
2. **Feature-Flag Degradation**:
   - Disable Gemini AI by clearing `GEMINI_API_KEY` (pipeline safely falls back to deterministic rules + `partial` status).
   - Keep `ENABLE_ISOLATED_FETCH=false` unless all §7.3.2 SSRF tests pass in the isolated fetch worker.
3. **Database Restore**: After any PITR restore, replay `deletion_ledger` IDs to purge scans and accounts deleted after the backup snapshot timestamp (§11).
