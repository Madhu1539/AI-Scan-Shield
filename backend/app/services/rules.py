import logging
import re
import unicodedata
from dataclasses import dataclass

from app.schemas.common import SIGNAL_TAXONOMY, CorrelationGroup, ScamCategory
from app.services.url_parser import analyze_url_lexical, extract_urls_from_text, validate_and_parse_url

logger = logging.getLogger("scam_shield.rules")

DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")

HINGLISH_MARKERS = re.compile(
    r"\b("
    r"aapka|aapke|aapki|aapne|turant|abhi|karein|karen|kijiye|karo|"
    r"band|khata|khulega|paise|paisa|rupaye|bhejein|bhejo|inaam|jeet|jeeta|"
    r"jaldi|aaj\s+hi|kisi\s+ko|mat\s+batayein|na\s+karein|sarkari|giraftar|"
    r"sampark|suvidha|shulk|muft|khushkhabri|dhyan\s+dein"
    r")\b",
    re.IGNORECASE,
)

# Warning-context patterns that negate credential requests (§7.2 step 2)
OTP_WARNING_NEGATION_RE = re.compile(
    r"(?i)\b("
    r"never\s+share|do\s+not\s+share|don't\s+share|never\s+ask|"
    r"will\s+never\s+ask|does\s+not\s+ask|mat\s+batayein|"
    r"share\s+na\s+karein|kisi\s+ke\s+sath\s+share\s+na|kisiko\s+na\s+dein|"
    r"कभी\s+साझा\s+न\s+करें|किसी\s+को\s+न\s+बताएं"
    r")\b"
)

CALLBACK_OR_LINK_RE = re.compile(
    r"(?i)(https?://\S+|\bcall\b|\bhelpline\b|\bcontact\b|\bdial\b|\bwhatsapp\b|\bclick\b|\breply\b|\bsampark\b|\bकॉल\b)"
)


@dataclass(frozen=True)
class RuleMatch:
    signal_id: str
    group: CorrelationGroup
    weight: int
    evidence_snippet: str
    explanation: str
    source: str = "rule"  # "rule" or "lexical"


@dataclass(frozen=True)
class RuleEngineOutput:
    language: str
    extracted_urls: list[str]
    all_matches: list[RuleMatch]
    counted_matches: list[RuleMatch]
    rule_score: int
    floors_triggered: list[str]
    primary_category: ScamCategory


def normalize_text(text: str) -> str:
    """Safely normalize Unicode and collapse excessive whitespace without changing meaning."""
    nfkc = unicodedata.normalize("NFKC", text)
    return re.sub(r"[ \t]+", " ", nfkc).strip()


def detect_language(text: str, override: str = "auto") -> str:
    if override in {"en", "hi", "hinglish"}:
        return override
    if DEVANAGARI_RE.search(text):
        return "hi"
    if HINGLISH_MARKERS.search(text):
        return "hinglish"
    return "en"


def _find_snippet(text: str, patterns: list[re.Pattern[str]]) -> str | None:
    for pat in patterns:
        m = pat.search(text)
        if m:
            return m.group(0).strip()[:120]
    return None


def _evidence_overlap_ratio(a: str, b: str) -> float:
    """Return overlap ratio relative to shorter snippet (§7.4.1 rule 2)."""
    na = re.sub(r"\s+", " ", a.lower().strip())
    nb = re.sub(r"\s+", " ", b.lower().strip())
    if not na or not nb:
        return 0.0
    shorter, longer = (na, nb) if len(na) <= len(nb) else (nb, na)
    if shorter in longer:
        return 1.0
    tokens_a = set(na.split())
    tokens_b = set(nb.split())
    if not tokens_a or not tokens_b:
        return 0.0
    shorter_tokens = tokens_a if len(tokens_a) <= len(tokens_b) else tokens_b
    return len(tokens_a & tokens_b) / len(shorter_tokens)


def deduplicate_rule_matches(matches: list[RuleMatch]) -> tuple[list[RuleMatch], list[RuleMatch]]:
    """Apply §7.4.1 correlation group and overlapping-evidence rules.

    Returns (all_matches_ordered, counted_matches).
    """
    # Step 1: within each correlation group, pick only the highest-weight match
    best_per_group: dict[CorrelationGroup, RuleMatch] = {}
    for m in matches:
        existing = best_per_group.get(m.group)
        if existing is None or m.weight > existing.weight:
            best_per_group[m.group] = m

    # Step 2: across different groups, if evidence overlaps >= 50% of shorter snippet, keep higher weight
    candidates = sorted(best_per_group.values(), key=lambda x: x.weight, reverse=True)
    counted: list[RuleMatch] = []
    for cand in candidates:
        overlaps = any(
            _evidence_overlap_ratio(cand.evidence_snippet, kept.evidence_snippet) >= 0.5
            for kept in counted
        )
        if not overlaps:
            counted.append(cand)

    return matches, counted


# Pattern catalog (EN + Hindi Devanagari + Hinglish Roman)
_PATTERNS: list[tuple[str, list[re.Pattern[str]], str]] = [
    (
        "credentials_or_kyc_link",
        [
            re.compile(
                r"(?i)\b(kyc\s*(update|verify|verfy|verification|pending|expired|link)|"
                r"updat(?:e|ing)\s*(your\s*)?(kyc|pan|aadhaar|bank\s*details?)|"
                r"enter(?:ing)?\s*(your\s*)?(bank\s*details?|card\s*details?|netbanking|login)|"
                r"(?:verify|verfy|verifying)\s*(?:your\s*)?(?:kyc|account|pan|identity|password|passwrd|login)(?:\s*(?:at|via|link|here))?|"
                r"customer\s*id\s*(?:and|&)\s*password)\b"
            ),
            re.compile(r"(?i)\b(kyc\s*update\s*karein|ke\s*liye\s*link|bank\s*details?\s*bharein)\b"),
            re.compile(r"(केवाईसी\s*अपडेट|बैंक\s*विवरण\s*दर्ज)"),
        ],
        "Message asks to update KYC or submit sensitive banking/login details via a link.",
    ),
    (
        "upi_collect_or_qr",
        [
            re.compile(
                r"(?i)\b(scan\s*(this\s*)?qr\s*(code\s*)?(to\s*)?(receive|get|claim)|"
                r"enter\s*(your\s*)?(upi\s*)?pin\s*(to\s*)?(receive|get|accept)|"
                r"approve\s*(the\s*)?(upi\s*)?collect\s*request|"
                r"upi\s*collect\s*request|accept\s*request\s*to\s*receive\s*money)\b"
            ),
            re.compile(r"(?i)\b(qr\s*scan\s*karein\s*paise\s*paane|upi\s*pin\s*daalein\s*paise)\b"),
            re.compile(r"(क्यूआर\s*कोड\s*स्कैन\s*करके\s*पैसे\s*पाएं)"),
        ],
        "Receiving money via UPI never requires scanning a QR code, approving a collect request, or entering your UPI PIN.",
    ),
    (
        "upfront_fee",
        [
            re.compile(
                r"(?i)\b(registration\s*fee|training\s*fee|processing\s*fee|security\s*deposit|"
                r"customs\s*(fee|duty|clearance\s*charge)|release\s*(your\s*)?parcel|"
                r"refundable\s*deposit|joining\s*fee|advance\s*fee)\b"
            ),
            re.compile(r"(?i)\b(registration\s*shulk|parcel\s*chhudane|processing\s*charge)\b"),
        ],
        "Requests an upfront fee for a job, loan, prize, or held parcel—a hallmark of advance-fee fraud.",
    ),
    (
        "payment_transfer_request",
        [
            re.compile(
                r"(?i)\b(transfer\s*(funds?|money|amount|rs\.?|inr|₹)?[\w\s,]{0,25}(to\s*)?(a\s*)?(safe\s*account|reserve\s*account|rbi\s*account|verification\s*account)|"
                r"safe\s*account|send\s*(money|rs\.?|inr|₹)[\w\s,]{0,25}(urgently|immediately|upi)|"
                r"pay\s*(rs\.?|inr|₹)\s*\d+|"
                r"(?:deposit|invest)\s*(?:rs\.?|inr|₹)?\s*[\d,]+\s*(?:minimum\s*capital|today|urgently)?|"
                r"advance\s*upi\s*payment|"
                r"wrongly\s*transferred.*refund|return\s*(the\s*)?money\s*to)\b"
            ),
            re.compile(r"(?i)\b(paise\s*bhejein|turant\s*transfer\s*karein|safe\s*account\s*mein|invest\s*karein)\b"),
            re.compile(r"(पैसे\s*भेजें|सुरक्षित\s*खाते\s*में\s*ट्रांसफर)"),
        ],
        "Requests a money transfer, advance payment, or movement of funds to an unverified account.",
    ),
    (
        "threat_arrest_block_legal",
        [
            re.compile(
                r"(?i)\b(digital\s*arrest|arrest\s*warrant|cbi|ncb|enforcement\s*directorate|"
                r"cyber\s*police|money\s*laundering|stay\s*on\s*video\s*call|"
                r"(?:bank\s*)?(?:account|acount)\s*(?:will|wil)?\s*(?:be\s*)?(?:blocked|blokd|suspended|frozen|closed)|"
                r"netbanking\s*is\s*suspended|"
                r"sim\s*(card\s*)?(will\s*be\s*)?(blocked|deactivated|disconnected)|"
                r"electricity\s*(?:connection\s*)?(will\s*be\s*)?disconnected|court\s*notice|legal\s*action(?:\s*against\s*you)?)\b"
            ),
            re.compile(
                r"(?i)\b(aapka\s*(sbi|hdfc|icici|bank|paytm)?\s*(wallet\s*)?(account|kyc)?\s*(aaj\s*)?(band\s*ho\s*jayega|expire\s*ho\s*gaya)|"
                r"account\s*block\s*se\s*bachne|khata\s*band|sim\s*band|giraftar|kanooni\s*karwai)\b"
            ),
            re.compile(r"(खाता\s*बंद|गिरफ्तार|कानूनी\s*कार्रवाई|बिजली\s*कनेक्शन\s*काट)"),
        ],
        "Uses threats of arrest, legal action, or account/SIM/utility disconnection to force compliance.",
    ),
    (
        "urgency_deadline",
        [
            re.compile(
                r"(?i)\b(within\s*\d+\s*(minutes?|mins?|hours?|hrs?)|in\s*\d+\s*(minutes?|mins?|hours?|hrs?)|"
                r"immediately|urgent|urjent|urgently|last\s*warning|final\s*notice|act\s*now|"
                r"expires?\s*(today|tonight|soon|in\s*\d+)|today\s*only|hurry)\b"
            ),
            re.compile(r"(?i)\b(turant|abhi|aaj\s*hi|jaldi\s*karein|foran)\b"),
            re.compile(r"(तुरंत|अभी|अंतिम\s*चेतावनी)"),
        ],
        "Creates artificial urgency to rush you and discourage independent verification.",
    ),
    (
        "unexpected_reward_refund",
        [
            re.compile(
                r"(?i)\b(you\s*(have\s*)?(won|selected)|congratulations.*(won|prize|lottery|reward|selected)|"
                r"cash\s*reward|reward\s*points.*expire|redeem\s*cash|jackpot|lucky\s*draw|"
                r"unclaimed\s*refund|kbc\s*lottery|claim\s*(your\s*)?(prize|reward|cashback))\b"
            ),
            re.compile(r"(?i)\b(inaam|aapne\s*jeeta|lottery\s*lagi|muft\s*uphar)\b"),
            re.compile(r"(इनाम|लॉटरी|आपने\s*जीता)"),
        ],
        "Promises an unexpected prize, lottery win, cashback, or refund.",
    ),
    (
        "too_good_offer",
        [
            re.compile(
                r"(?i)\b(earn\s*(rs\.?|inr|₹)?\s*\d{3,6}\s*(daily|per\s*day|weekly)|"
                r"(?:part[\s-]time|work[\s-]from[\s-]home|data\s*entry)\s*job|"
                r"work\s*from\s*home.*guaranteed|instant\s*(?:personal\s*)?loan.*zero\s*documents?|"
                r"guaranteed\s*\d+%\s*returns|guaranteed\s*profit|doubling\s*scheme|"
                r"90%\s*off|flat\s*95%\s*discount)\b"
            ),
        ],
        "Makes unrealistic promises of guaranteed earnings, investment returns, instant loans, or extreme discounts.",
    ),
    (
        "bank_gov_courier_impersonation",
        [
            re.compile(
                r"(?i)\b(sbi|hdfc|icici|axis\s*bank|pnb|rbi|reserve\s*bank|income\s*tax|"
                r"trai|department\s*of\s*telecommunications|customs\s*department|parivahan|"
                r"india\s*post|bluedart|fedex|dhl|cyber\s*crime(?:\s*cell)?|swiggy\s*refund\s*desk|"
                r"dear\s*(?:customer|consumer)|प्रिय\s*ग्राहक)\b"
            ),
        ],
        "Claims to represent a bank, government agency, support desk, or courier company (cannot be verified from text alone).",
    ),
    (
        "apk_download",
        [
            re.compile(r"(?i)(\.apk\b|\bdownload\s*(and\s*)?install\s*(the\s*)?(app|apk|file)\b)"),
        ],
        "Asks you to download or install an APK/application file outside official app stores.",
    ),
    (
        "remote_access_tool",
        [
            re.compile(r"(?i)\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share\s*app)\b"),
        ],
        "Asks you to install a remote-access or screen-sharing app, which gives scammers full device control.",
    ),
    (
        "move_to_telegram_whatsapp_personal",
        [
            re.compile(
                r"(?i)\b((message|contact|chat|reach)\s+[\w\s]{0,20}\bon\s+(whatsapp|telegram)|"
                r"(?:to|on)\s+hr\s+on\s+(?:whatsapp|telegram)|join\s*(?:our\s*)?telegram(?:\s*channel)?|"
                r"call\s+officer\s+\d{6,12})\b"
            ),
        ],
        "Pushes communication onto personal WhatsApp, Telegram, or unverified phone numbers.",
    ),
]

_OTP_REQUEST_PATTERNS = [
    re.compile(
        r"(?i)\b(share|send|provide|enter|tell|confirm|verify|verfy|submit|give|redeem)\s*(me\s*|us\s*|your\s*|the\s*)?"
        r"(otp|pin|cvv|mpin|atm\s*pin|upi\s*pin|password|passwrd|passcode)\b"
    ),
    re.compile(r"(?i)\b(otp|pin|cvv|password|passwrd)\s*(bhejein|batayein|daalein|share\s*karein|dein)\b"),
    re.compile(r"(ओटीपी|पिन|पासवर्ड)\s*(बताएं|भेजें|साझा\s*करें|डालें)"),
]

_CLAUSE_SPLIT_RE = re.compile(r"[.!?\n]+")


def _find_non_negated_otp_snippet(text: str) -> str | None:
    """Detect OTP/credential requests per clause so warning text elsewhere cannot disable detection."""
    for clause in _CLAUSE_SPLIT_RE.split(text):
        clause_clean = clause.strip()
        if not clause_clean:
            continue
        if OTP_WARNING_NEGATION_RE.search(clause_clean):
            continue
        for pat in _OTP_REQUEST_PATTERNS:
            m = pat.search(clause_clean)
            if m:
                return m.group(0).strip()[:120]
    return None

_DIGITAL_ARREST_OR_SAFE_ACCOUNT_RE = re.compile(
    r"(?i)\b(digital\s*arrest|stay\s*on\s*video\s*call|safe\s*account|reserve\s*account|rbi\s*verification\s*account)\b"
)


def _infer_category(signal_ids: set[str], text_lower: str) -> ScamCategory:
    if _DIGITAL_ARREST_OR_SAFE_ACCOUNT_RE.search(text_lower) or (
        "threat_arrest_block_legal" in signal_ids
        and ("police" in text_lower or "cbi" in text_lower or "customs" in text_lower or "arrest" in text_lower)
    ):
        if "parcel" in text_lower or "customs" in text_lower:
            return ScamCategory.COURIER_CUSTOMS
        return ScamCategory.DIGITAL_ARREST_EXTORTION
    if "upi_collect_or_qr" in signal_ids:
        return ScamCategory.UPI_PAYMENT_FRAUD
    if "apk_download" in signal_ids or "remote_access_tool" in signal_ids:
        return ScamCategory.MALWARE_LINK
    if "credentials_or_kyc_link" in signal_ids or ("kyc" in text_lower and "threat_arrest_block_legal" in signal_ids):
        return ScamCategory.KYC_ACCOUNT_BLOCK
    if "upfront_fee" in signal_ids and ("job" in text_lower or "salary" in text_lower or "task" in text_lower):
        return ScamCategory.FAKE_JOB
    if "too_good_offer" in signal_ids and ("job" in text_lower or "part-time" in text_lower or "work from home" in text_lower):
        return ScamCategory.FAKE_JOB
    if "too_good_offer" in signal_ids and "loan" in text_lower:
        return ScamCategory.LOAN_APP_HARASSMENT
    if "unexpected_reward_refund" in signal_ids:
        return ScamCategory.FAKE_OFFER
    if "otp_pin_cvv_password_request" in signal_ids or "lookalike_host" in signal_ids:
        return ScamCategory.PHISHING
    if "bank_gov_courier_impersonation" in signal_ids:
        return ScamCategory.IMPERSONATION
    if "payment_transfer_request" in signal_ids:
        return ScamCategory.UPI_PAYMENT_FRAUD
    if signal_ids:
        return ScamCategory.SOCIAL_ENGINEERING
    return ScamCategory.UNKNOWN


def run_text_rules(raw_text: str, language_override: str = "auto") -> RuleEngineOutput:
    """Run deterministic rule engine + EN/HI/Hinglish lexicons + lexical URL extraction."""
    text = normalize_text(raw_text)
    language = detect_language(text, language_override)
    text_lower = text.lower()
    matches: list[RuleMatch] = []

    # 1. OTP/PIN/CVV/password request check (clause-scoped warning vs request distinction)
    otp_snippet = _find_non_negated_otp_snippet(text)
    if otp_snippet:
        group, weight = SIGNAL_TAXONOMY["otp_pin_cvv_password_request"]
        matches.append(
            RuleMatch(
                signal_id="otp_pin_cvv_password_request",
                group=group,
                weight=weight,
                evidence_snippet=otp_snippet,
                explanation="Requests an OTP, PIN, CVV, or password—legitimate organizations never ask you to share these.",
            )
        )

    # 2. All other text patterns
    for signal_id, patterns, explanation in _PATTERNS:
        snippet = _find_snippet(text, patterns)
        if snippet:
            group, weight = SIGNAL_TAXONOMY[signal_id]
            matches.append(
                RuleMatch(
                    signal_id=signal_id,
                    group=group,
                    weight=weight,
                    evidence_snippet=snippet,
                    explanation=explanation,
                )
            )

    # 3. Extract URLs and run local lexical checks only (§7.3.1: never fetch or call reputation in text scan)
    extracted_urls = extract_urls_from_text(text, max_urls=5)
    for url_str in extracted_urls:
        try:
            parsed_url = validate_and_parse_url(url_str)
            for lex in analyze_url_lexical(parsed_url):
                matches.append(
                    RuleMatch(
                        signal_id=lex.signal_id,
                        group=lex.group,
                        weight=lex.weight,
                        evidence_snippet=lex.evidence_snippet,
                        explanation=lex.explanation,
                        source="lexical",
                    )
                )
        except Exception as exc:
            # Invalid or private URL embedded in text is noted safely without raising
            logger.debug("embedded_url_skipped", extra={"reason": type(exc).__name__})
            continue

    all_matches, counted_matches = deduplicate_rule_matches(matches)
    rule_score = min(100, sum(m.weight for m in counted_matches))
    triggered_ids = {m.signal_id for m in all_matches}

    # Evaluate deterministic hard floors F1-F4 (§7.5.4)
    floors: list[str] = []
    if "otp_pin_cvv_password_request" in triggered_ids and (
        bool(extracted_urls) or bool(CALLBACK_OR_LINK_RE.search(text))
    ):
        floors.append("F1")
    if "upfront_fee" in triggered_ids:
        floors.append("F2")
    if "upi_collect_or_qr" in triggered_ids:
        floors.append("F3")
    if _DIGITAL_ARREST_OR_SAFE_ACCOUNT_RE.search(text_lower):
        floors.append("F4")

    category = _infer_category(triggered_ids, text_lower)

    return RuleEngineOutput(
        language=language,
        extracted_urls=extracted_urls,
        all_matches=all_matches,
        counted_matches=counted_matches,
        rule_score=rule_score,
        floors_triggered=floors,
        primary_category=category,
    )
