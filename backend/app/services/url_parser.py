import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit

from app.core.errors import AppError
from app.schemas.common import CorrelationGroup, ErrorCode

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "buff.ly",
    "s.id",
    "v.gd",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "loan",
    "buzz",
    "work",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "icu",
    "vip",
    "sbs",
    "cam",
    "rest",
    "zip",
    "mov",
}

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "bank.sbi", "sbicard.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcsec.com"},
    "icici": {"icicibank.com", "icicidirect.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com", "kotaksecurities.com"},
    "pnb": {"pnbindia.in"},
    "rbi": {"rbi.org.in"},
    "npci": {"npci.org.in", "bhimupi.org.in"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "google": {"google.com", "google.co.in", "pay.google.com", "accounts.google.com"},
    "amazon": {"amazon.in", "amazon.com", "amzn.in", "amzn.to"},
    "flipkart": {"flipkart.com"},
    "indiapost": {"indiapost.gov.in"},
    "bluedart": {"bluedart.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "irctc": {"irctc.co.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "telegram": {"telegram.org", "t.me"},
}

BRAND_KEYWORDS = list(OFFICIAL_BRAND_DOMAINS.keys()) + ["aadhaar", "aadhar", "bhim", "gpay"]

# Common homoglyph & Cyrillic/Greek confusable replacements for typosquat detection
HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    # Cyrillic confusables
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0455": "s",  # ѕ
    "\u0458": "j",  # ј
    "\u0501": "d",  # ԁ
    "\u0261": "g",  # ɡ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u0442": "t",  # т
    # Greek confusables
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03bd": "v",  # ν
})

URL_EXTRACT_REGEX = re.compile(
    r"(?i)\bhttps?://[^\s<>\"'`\])},;]+",
)


@dataclass(frozen=True)
class ParsedSafeURL:
    original_url: str
    normalized_url: str
    stripped_url: str
    scheme: str
    host: str
    ascii_host: str
    registrable_domain: str
    port: int | None
    has_userinfo: bool
    is_ip_literal: bool
    has_non_ascii_idn: bool


@dataclass(frozen=True)
class LexicalSignal:
    signal_id: str
    group: CorrelationGroup
    weight: int
    evidence_snippet: str
    explanation: str


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal, hex, octal, or short-form IPv4 literals (spec §7.3.2)."""
    # Strip trailing dot if any
    candidate = host.rstrip(".")
    if not candidate:
        return None

    # Pure integer decimal (e.g., 2130706433) or single hex (0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]+", candidate) or re.fullmatch(r"\d+", candidate):
        try:
            val = int(candidate, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None

    # Dotted forms with octal/hex/short parts (e.g., 0177.0.0.1, 127.1, 0x7f.0.0.1)
    parts = candidate.split(".")
    if 2 <= len(parts) <= 4 and all(
        re.fullmatch(r"(0x[0-9a-fA-F]+|0[0-7]*|\d+)", p) for p in parts
    ):
        try:
            nums: list[int] = []
            for p in parts:
                if p.lower().startswith("0x"):
                    nums.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0"):
                    nums.append(int(p, 8))
                else:
                    nums.append(int(p, 10))
        except ValueError:
            return None
        if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
            val = (nums[0] << 24) | nums[1]
            return ipaddress.IPv4Address(val)
        if (
            len(nums) == 3
            and 0 <= nums[0] <= 255
            and 0 <= nums[1] <= 255
            and 0 <= nums[2] <= 0xFFFF
        ):
            val = (nums[0] << 24) | (nums[1] << 16) | nums[2]
            return ipaddress.IPv4Address(val)
        if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
    return None


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    clean = host.strip("[]")
    # Remove IPv6 zone ID if present
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(clean)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        return _parse_obfuscated_ipv4(clean)


def is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is loopback, private, link-local, CGNAT, reserved, or unspecified."""
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        # CGNAT 100.64.0.0/10
        if ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_forbidden_ip(ip_obj.ipv4_mapped)
    return False


def _validate_host_string(raw_host: str) -> tuple[str, str, bool, bool]:
    """Validate and normalize host to punycode ASCII; block private/reserved hosts."""
    if not raw_host:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "Enter a valid http:// or https:// URL.")

    # Reject backslashes or whitespace in host
    if "\\" in raw_host or any(ch.isspace() for ch in raw_host):
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "URL hostname contains invalid characters.")

    lowered = unicodedata.normalize("NFKC", raw_host).strip().lower().rstrip(".")
    if not lowered:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "Enter a valid http:// or https:// URL.")

    if (
        lowered in BLOCKED_HOSTNAMES
        or lowered.endswith(".localhost")
        or lowered.endswith(".internal")
        or lowered.endswith(".local")
    ):
        raise AppError(
            422,
            ErrorCode.VALIDATION_ERROR,
            "Private, loopback, or internal network addresses cannot be scanned.",
        )

    ip_obj = parse_ip_literal(lowered)
    if ip_obj is not None:
        if is_forbidden_ip(ip_obj):
            raise AppError(
                422,
                ErrorCode.VALIDATION_ERROR,
                "Private, loopback, or reserved IP addresses cannot be scanned.",
            )
        return lowered, str(ip_obj), True, False

    has_non_ascii = any(ord(c) > 127 for c in raw_host) or "xn--" in lowered
    try:
        ascii_host = lowered.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise AppError(
            422,
            ErrorCode.VALIDATION_ERROR,
            "URL hostname could not be parsed safely.",
        ) from exc

    if not re.fullmatch(r"[a-z0-9.-]+", ascii_host) or ".." in ascii_host or "." not in ascii_host:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "Enter a valid http:// or https:// URL.")

    return lowered, ascii_host, False, has_non_ascii


def validate_and_parse_url(raw_url: str) -> ParsedSafeURL:
    """Validate URL per §7.3 & §7.3.2 without making any network requests."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "Enter a valid http:// or https:// URL.")

    # Reject backslash parser confusion before urlsplit
    authority_prefix = cleaned.split("://", 1)[1] if "://" in cleaned else cleaned
    authority_part = authority_prefix.split("/", 1)[0]
    if "\\" in authority_part:
        raise AppError(
            422,
            ErrorCode.VALIDATION_ERROR,
            "URL authority contains invalid backslash characters.",
        )

    parsed: SplitResult = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise AppError(
            422,
            ErrorCode.VALIDATION_ERROR,
            "Enter a valid http:// or https:// URL.",
        )

    # Check port explicitly from netloc
    try:
        port = parsed.port
    except ValueError as exc:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "URL port is invalid.") from exc

    if port is not None and port not in ALLOWED_PORTS:
        raise AppError(
            422,
            ErrorCode.VALIDATION_ERROR,
            f"Port {port} is not allowed. Only standard web ports (80, 443) are permitted.",
        )

    has_userinfo = parsed.username is not None or parsed.password is not None
    raw_host = parsed.hostname or ""
    host, ascii_host, is_ip_literal, has_non_ascii_idn = _validate_host_string(raw_host)

    # Compute registrable domain (handles common 2-level ccSLDs like .co.in, .co.uk, .com.au)
    registrable_domain = ascii_host
    if not is_ip_literal:
        labels = ascii_host.split(".")
        if (
            len(labels) >= 3
            and labels[-1] in {"in", "uk", "au", "nz", "jp", "za"}
            and labels[-2] in {"co", "org", "gov", "ac", "net", "com", "edu", "ind"}
        ):
            registrable_domain = ".".join(labels[-3:])
        elif len(labels) >= 2:
            registrable_domain = ".".join(labels[-2:])

    netloc_clean = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    if port is not None:
        netloc_clean = f"{netloc_clean}:{port}"

    normalized_url = urlunsplit(
        (scheme, netloc_clean, parsed.path or "/", parsed.query, parsed.fragment)
    )
    stripped_url = urlunsplit((scheme, netloc_clean, parsed.path or "/", "", ""))

    return ParsedSafeURL(
        original_url=cleaned,
        normalized_url=normalized_url,
        stripped_url=stripped_url,
        scheme=scheme,
        host=host,
        ascii_host=ascii_host,
        registrable_domain=registrable_domain,
        port=port,
        has_userinfo=has_userinfo,
        is_ip_literal=is_ip_literal,
        has_non_ascii_idn=has_non_ascii_idn,
    )


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _is_official_domain(registrable_domain: str, brand: str) -> bool:
    official_set = OFFICIAL_BRAND_DOMAINS.get(brand, set())
    return registrable_domain in official_set


def _detect_lookalike(parsed: ParsedSafeURL) -> str | None:
    if parsed.is_ip_literal:
        return None
    # Check if host is genuinely an official domain for any known brand
    for domains in OFFICIAL_BRAND_DOMAINS.values():
        if parsed.registrable_domain in domains:
            return None

    # Normalize Unicode confusables on the raw Unicode host BEFORE punycode, plus ASCII host
    candidates_to_check = [
        parsed.host.translate(HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w"),
        parsed.ascii_host.translate(HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w"),
    ]
    for host_normalized in candidates_to_check:
        labels = [
            lbl
            for lbl in host_normalized.split(".")
            if lbl and lbl not in {"www", "com", "in", "co", "org", "net", "xyz", "top", "online", "site"}
        ]

        for brand in BRAND_KEYWORDS:
            if _is_official_domain(parsed.registrable_domain, brand):
                continue
            # Brand token embedded in subdomain or domain (e.g., sbi-kyc-update.xyz, hdfc.verify-login.com)
            if brand in host_normalized:
                return f"Host '{parsed.ascii_host}' references '{brand}' on an unverified domain '{parsed.registrable_domain}'"
            # Close edit distance typosquat for brands length >= 4
            if len(brand) >= 4:
                for lbl in labels:
                    if abs(len(lbl) - len(brand)) <= 2 and _levenshtein(lbl, brand) == 1:
                        return f"Host label '{lbl}' closely resembles brand '{brand}'"
    return None


def analyze_url_lexical(parsed: ParsedSafeURL) -> list[LexicalSignal]:
    """Run local lexical checks (§7.3, §7.4) with zero network access."""
    signals: list[LexicalSignal] = []

    lookalike_reason = _detect_lookalike(parsed)
    if lookalike_reason:
        signals.append(
            LexicalSignal(
                signal_id="lookalike_host",
                group=CorrelationGroup.URL_BRAND_IMPERSONATION,
                weight=30,
                evidence_snippet=parsed.ascii_host,
                explanation=f"{lookalike_reason}.",
            )
        )

    if parsed.is_ip_literal:
        signals.append(
            LexicalSignal(
                signal_id="ip_literal_host",
                group=CorrelationGroup.URL_OBFUSCATION,
                weight=15,
                evidence_snippet=parsed.ascii_host,
                explanation="URL uses a raw IP address instead of a standard domain name.",
            )
        )

    if parsed.has_userinfo:
        signals.append(
            LexicalSignal(
                signal_id="userinfo_trick",
                group=CorrelationGroup.URL_OBFUSCATION,
                weight=15,
                evidence_snippet=parsed.original_url[:80],
                explanation=(
                    f"URL uses '@' userinfo syntax which can disguise the real destination host ({parsed.ascii_host})."
                ),
            )
        )

    if parsed.ascii_host in SHORTENER_DOMAINS or parsed.registrable_domain in SHORTENER_DOMAINS:
        signals.append(
            LexicalSignal(
                signal_id="shortener",
                group=CorrelationGroup.URL_SHORTENER,
                weight=10,
                evidence_snippet=parsed.ascii_host,
                explanation="URL uses a link shortener that hides the final destination.",
            )
        )

    tld = parsed.ascii_host.rsplit(".", 1)[-1] if not parsed.is_ip_literal and "." in parsed.ascii_host else ""
    if tld in SUSPICIOUS_TLDS:
        signals.append(
            LexicalSignal(
                signal_id="suspicious_tld",
                group=CorrelationGroup.URL_TLD,
                weight=10,
                evidence_snippet=f".{tld}",
                explanation=f"Domain uses the '.{tld}' top-level domain, which is frequently seen in disposable scam links.",
            )
        )

    return signals


def extract_urls_from_text(text: str, max_urls: int = 5) -> list[str]:
    """Extract up to max_urls http/https URLs from text without fetching them."""
    found: list[str] = []
    seen: set[str] = set()
    for match in URL_EXTRACT_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?)'\"")
        if cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
        if len(found) >= max_urls:
            break
    return found


def validate_dns_resolution_is_public(host: str) -> list[str]:
    """Resolve hostname and verify all A/AAAA records are public (for P1 fetch guard §7.3.2)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "Hostname could not be resolved.") from exc

    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        ip_obj = parse_ip_literal(addr)
        if ip_obj is None or is_forbidden_ip(ip_obj):
            raise AppError(
                422,
                ErrorCode.VALIDATION_ERROR,
                "Hostname resolved to a private or reserved IP address and was blocked.",
            )
        ips.append(str(ip_obj))
    if not ips:
        raise AppError(422, ErrorCode.VALIDATION_ERROR, "Hostname did not resolve to any IP address.")
    return list(dict.fromkeys(ips))
