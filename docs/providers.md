# Provider Verification Record (§20.1)

Record each external provider verification before production launch and re-verify at each release.

| Provider | Status | Plan / Tier | Data Shared | Retention / Terms Notes | Decision | Last Verified |
|---|---|---|---|---|---|---|
| Google Gemini API (`google-genai`) | Configured via backend env (`GEMINI_API_KEY`) | Configurable (Free / Pay-as-you-go) | Delimited suspicious text/email snippet | Must use paid/no-training tier in production; safety-blocked responses map to `unavailable`/`failed`, never Low | Backend-only structured output (`AIModelOutput`), `temperature=0` | 2026-12-06 |
| Google Safe Browsing / Web Risk | Configured via backend env (`SAFE_BROWSING_API_KEY`) | Safe Browsing Lookup API (non-commercial) / Web Risk (commercial) | Normalized URL (query/fragment stripped by default) | Verify commercial license (Web Risk) before commercial launch; attribute per terms | Optional core reputation provider; unavailable does not imply safe | 2026-12-06 |
| URLhaus (abuse.ch) | Configured via backend env (`URLHAUS_AUTH_KEY`) | Free / Auth-Key API | Normalized URL or host | Respect rate limits and attribution; commercial redistribution terms to be confirmed | Secondary independent reputation provider | 2026-12-06 |
| RDAP (IANA Bootstrap / Registry RDAP) | Public HTTP JSON | Public / unauthenticated | Domain name (registrable domain) | Best-effort non-core check; TLD coverage varies (`.in`, `.co.in`, `.xyz`); redacted/unavailable age never counts as risk | Best-effort `domain_age` check only | 2026-12-06 |
| Supabase (Auth + PostgreSQL) | Configured via env | Free / Pro | Auth email, profile metadata, redacted scan previews | Confirm PITR backup window and deletion-ledger procedure; DPDP Act 2023 compliance review required before launch | Auth via Supabase SDK + JWKS verification in FastAPI | 2026-12-06 |

## DPDPA 2023 Pre-Launch Checklist
- [ ] Confirm privacy notice explicitly discloses LLM and URL reputation third-party processing.
- [ ] Confirm retention period (default 90 days) and backup rotation window in privacy policy.
- [ ] Review cross-border transfer obligations with qualified counsel before public launch.
