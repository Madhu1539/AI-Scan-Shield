import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin

import httpx

from app.core.config import Settings
from app.schemas.analysis import ProviderResult
from app.schemas.common import CheckStatus
from app.services.scorer import (
    DomainAgeOutcome,
    ReputationOutcome,
    aggregate_provider_results,
)
from app.services.url_parser import (
    ParsedSafeURL,
    validate_and_parse_url,
    validate_dns_resolution_is_public,
)

logger = logging.getLogger("scam_shield.reputation")

# Hostname-only reputation cache (no user linkage, §13.1) with bounded size
_REPUTATION_CACHE: dict[str, tuple[float, ReputationOutcome]] = {}
_REPUTATION_CACHE_TTL = 300.0
_REPUTATION_CACHE_MAX_SIZE = 2048


def _cache_reputation(key: str, outcome: ReputationOutcome, now_mono: float) -> None:
    if len(_REPUTATION_CACHE) >= _REPUTATION_CACHE_MAX_SIZE:
        expired = [k for k, (exp, _) in _REPUTATION_CACHE.items() if exp <= now_mono]
        for k in expired:
            _REPUTATION_CACHE.pop(k, None)
        while len(_REPUTATION_CACHE) >= _REPUTATION_CACHE_MAX_SIZE:
            _REPUTATION_CACHE.pop(next(iter(_REPUTATION_CACHE)), None)
    _REPUTATION_CACHE[key] = (now_mono + _REPUTATION_CACHE_TTL, outcome)


async def _query_safe_browsing(
    client: httpx.AsyncClient,
    url_to_check: str,
    api_key: str,
) -> ProviderResult:
    # Pass API key via X-Goog-Api-Key header so it never appears in URL/INFO logs
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    headers = {"X-Goog-Api-Key": api_key}
    payload = {
        "client": {"clientId": "ai-scam-shield", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url_to_check}],
        },
    }
    resp = await client.post(endpoint, json=payload, headers=headers)
    resp.raise_for_status()
    data = resp.json()
    now = datetime.now(UTC)
    matches = data.get("matches", [])
    if not matches:
        return ProviderResult(
            provider="google_safe_browsing",
            verdict_raw="no_match",
            match_level="none",
            confidence="high",
            threat_type=None,
            review_url="https://transparencyreport.google.com/safe-browsing/search",
            checked_at=now,
        )
    first = matches[0]
    threat_type = str(first.get("threatType", "SOCIAL_ENGINEERING"))
    return ProviderResult(
        provider="google_safe_browsing",
        verdict_raw="listed_threat",
        match_level="exact_url",
        confidence="high",
        threat_type=threat_type,
        review_url="https://safebrowsing.google.com/safebrowsing/report_error/",
        checked_at=now,
    )


async def _query_urlhaus(
    client: httpx.AsyncClient,
    url_to_check: str,
    auth_key: str,
) -> ProviderResult:
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
    headers = {"Auth-Key": auth_key}
    resp = await client.post(endpoint, data={"url": url_to_check}, headers=headers)
    resp.raise_for_status()
    data = resp.json()
    now = datetime.now(UTC)
    q_status = data.get("query_status")
    if q_status == "ok":
        threat = str(data.get("threat") or "malware_download")
        return ProviderResult(
            provider="urlhaus",
            verdict_raw="listed_threat",
            match_level="exact_url",
            confidence="high",
            threat_type=threat,
            review_url="https://urlhaus.abuse.ch/browse/",
            checked_at=now,
        )
    return ProviderResult(
        provider="urlhaus",
        verdict_raw="no_match",
        match_level="none",
        confidence="high",
        threat_type=None,
        review_url="https://urlhaus.abuse.ch/browse/",
        checked_at=now,
    )


async def check_url_reputation(
    parsed_url: ParsedSafeURL,
    settings: Settings,
    http_client: httpx.AsyncClient | None = None,
) -> ReputationOutcome:
    """Query configured URL reputation providers using query-stripped URL (§7.3.1, §7.5.5)."""
    target = parsed_url.stripped_url
    now_mono = time.monotonic()
    cached = _REPUTATION_CACHE.get(target)
    if cached and cached[0] > now_mono:
        return cached[1]

    tasks: list[tuple[str, Any]] = []
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=settings.reputation_timeout_seconds)

    try:
        if settings.safe_browsing_api_key:
            tasks.append(
                (
                    "google_safe_browsing",
                    _query_safe_browsing(client, target, settings.safe_browsing_api_key),
                )
            )
        if settings.urlhaus_auth_key:
            tasks.append(
                (
                    "urlhaus",
                    _query_urlhaus(client, target, settings.urlhaus_auth_key),
                )
            )

        if not tasks:
            return ReputationOutcome(
                status=CheckStatus.UNAVAILABLE,
                verdict=None,
                error_code="not_configured",
            )

        results_raw = await asyncio.gather(
            *(coro for _, coro in tasks),
            return_exceptions=True,
        )

        valid_results: list[ProviderResult] = []
        unavailable: list[str] = []
        saw_invalid_response = False

        for (provider_name, _), res in zip(tasks, results_raw, strict=True):
            if isinstance(res, BaseException):
                if isinstance(res, (ValueError, KeyError, TypeError)):
                    saw_invalid_response = True
                unavailable.append(provider_name)
                logger.warning("reputation_provider_error", extra={"provider": provider_name})
            else:
                valid_results.append(res)

        if not valid_results:
            return ReputationOutcome(
                status=CheckStatus.FAILED if saw_invalid_response else CheckStatus.UNAVAILABLE,
                verdict=None,
                unavailable_providers=unavailable,
                error_code="invalid_response" if saw_invalid_response else "provider_unavailable",
            )

        agg = aggregate_provider_results(parsed_url.ascii_host, valid_results)
        outcome = ReputationOutcome(
            status=CheckStatus.COMPLETED,
            verdict=agg.verdict,
            provider_results=valid_results,
            unavailable_providers=unavailable,
        )
        _cache_reputation(target, outcome, now_mono)
        return outcome
    finally:
        if owns_client:
            await client.aclose()


async def check_domain_age(
    parsed_url: ParsedSafeURL,
    settings: Settings,
    http_client: httpx.AsyncClient | None = None,
) -> DomainAgeOutcome:
    """Best-effort non-core RDAP domain age lookup (§7.3.1 rule 7)."""
    if parsed_url.is_ip_literal:
        return DomainAgeOutcome(
            status=CheckStatus.NOT_APPLICABLE,
            domain_age_days=None,
            error_code=None,
        )

    rdap_url = f"https://rdap.org/domain/{parsed_url.registrable_domain}"
    owns_client = http_client is None
    timeout = httpx.Timeout(settings.rdap_timeout_seconds, connect=2.0)
    # Disable automatic redirects and validate every redirect hop against SSRF rules (SEC-006)
    client = http_client or httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
    )
    try:
        current_url = rdap_url
        resp: httpx.Response | None = None
        for _ in range(4):
            resp = await asyncio.wait_for(
                client.get(
                    current_url,
                    headers={"Accept": "application/rdap+json, application/json"},
                ),
                timeout=settings.rdap_timeout_seconds,
            )
            if resp.status_code in {301, 302, 303, 307, 308}:
                loc = resp.headers.get("Location")
                if not loc:
                    break
                next_url = urljoin(current_url, loc)
                parsed_next = validate_and_parse_url(next_url)
                if not parsed_next.is_ip_literal:
                    await asyncio.to_thread(validate_dns_resolution_is_public, parsed_next.ascii_host)
                current_url = parsed_next.normalized_url
                continue
            break

        if resp is None or resp.status_code != 200:
            code = f"rdap_http_{resp.status_code}" if resp is not None else "rdap_unavailable"
            return DomainAgeOutcome(
                status=CheckStatus.UNAVAILABLE,
                error_code=code,
            )
        data = resp.json()
        events = data.get("events", [])
        reg_date_str: str | None = None
        for ev in events:
            if isinstance(ev, dict) and ev.get("eventAction") == "registration":
                reg_date_str = ev.get("eventDate")
                break

        if not reg_date_str:
            return DomainAgeOutcome(
                status=CheckStatus.UNAVAILABLE,
                error_code="rdap_creation_date_missing",
            )

        normalized_dt = reg_date_str.replace("Z", "+00:00")
        created_dt = datetime.fromisoformat(normalized_dt)
        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(tzinfo=UTC)
        age_days = max(0, (datetime.now(UTC) - created_dt).days)

        registrar: str | None = None
        for ent in data.get("entities", []):
            if isinstance(ent, dict) and "registrar" in ent.get("roles", []):
                vcard = ent.get("vcardArray", [])
                if len(vcard) == 2 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                            registrar = str(prop[3])
                            break
                if registrar:
                    break

        return DomainAgeOutcome(
            status=CheckStatus.COMPLETED,
            domain_age_days=age_days,
            registrar=registrar,
        )
    except Exception:
        return DomainAgeOutcome(
            status=CheckStatus.UNAVAILABLE,
            error_code="rdap_unavailable",
        )
    finally:
        if owns_client:
            await client.aclose()
