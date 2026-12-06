from enum import StrEnum


class ScanType(StrEnum):
    TEXT = "text"
    EMAIL = "email"
    URL = "url"
    IMAGE = "image"


class OverallStatus(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    UNABLE_TO_ASSESS = "unable_to_assess"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNABLE_TO_ASSESS = "unable_to_assess"


class CheckStatus(StrEnum):
    COMPLETED = "completed"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    NOT_APPLICABLE = "not_applicable"


class ScamCategory(StrEnum):
    PHISHING = "phishing"
    IMPERSONATION = "impersonation"
    FAKE_JOB = "fake_job"
    FAKE_OFFER = "fake_offer"
    SHOPPING_FRAUD = "shopping_fraud"
    UPI_PAYMENT_FRAUD = "upi_payment_fraud"
    KYC_ACCOUNT_BLOCK = "kyc_account_block"
    DIGITAL_ARREST_EXTORTION = "digital_arrest_extortion"
    LOAN_APP_HARASSMENT = "loan_app_harassment"
    COURIER_CUSTOMS = "courier_customs"
    MALWARE_LINK = "malware_link"
    SOCIAL_ENGINEERING = "social_engineering"
    OTHER = "other"
    UNKNOWN = "unknown"


class CorrelationGroup(StrEnum):
    SECRET_REQUEST = "secret_request"  # noqa: S105
    MONEY_DEMAND = "money_demand"
    COERCION_PRESSURE = "coercion_pressure"
    LURE = "lure"
    IMPERSONATION = "impersonation"
    MALICIOUS_INSTALL = "malicious_install"
    URL_BRAND_IMPERSONATION = "url_brand_impersonation"
    URL_OBFUSCATION = "url_obfuscation"
    PROVIDER_REPUTATION = "provider_reputation"
    CHANNEL_SHIFT = "channel_shift"
    URL_SHORTENER = "url_shortener"
    URL_TLD = "url_tld"
    DOMAIN_AGE = "domain_age"
    OTHER_WEAK = "other_weak"


QUALIFYING_GROUPS: frozenset[CorrelationGroup] = frozenset(
    {
        CorrelationGroup.SECRET_REQUEST,
        CorrelationGroup.MONEY_DEMAND,
        CorrelationGroup.COERCION_PRESSURE,
        CorrelationGroup.LURE,
        CorrelationGroup.IMPERSONATION,
        CorrelationGroup.MALICIOUS_INSTALL,
        CorrelationGroup.URL_BRAND_IMPERSONATION,
        CorrelationGroup.URL_OBFUSCATION,
        CorrelationGroup.PROVIDER_REPUTATION,
    }
)

# Signal ID -> (CorrelationGroup, rule_weight) per spec §7.4 & §7.4.1
SIGNAL_TAXONOMY: dict[str, tuple[CorrelationGroup, int]] = {
    "otp_pin_cvv_password_request": (CorrelationGroup.SECRET_REQUEST, 40),
    "credentials_or_kyc_link": (CorrelationGroup.SECRET_REQUEST, 25),
    "payment_transfer_request": (CorrelationGroup.MONEY_DEMAND, 30),
    "upfront_fee": (CorrelationGroup.MONEY_DEMAND, 30),
    "upi_collect_or_qr": (CorrelationGroup.MONEY_DEMAND, 30),
    "threat_arrest_block_legal": (CorrelationGroup.COERCION_PRESSURE, 25),
    "urgency_deadline": (CorrelationGroup.COERCION_PRESSURE, 15),
    "unexpected_reward_refund": (CorrelationGroup.LURE, 20),
    "too_good_offer": (CorrelationGroup.LURE, 20),
    "bank_gov_courier_impersonation": (CorrelationGroup.IMPERSONATION, 20),
    "authority_claim": (CorrelationGroup.IMPERSONATION, 20),
    "apk_download": (CorrelationGroup.MALICIOUS_INSTALL, 30),
    "remote_access_tool": (CorrelationGroup.MALICIOUS_INSTALL, 30),
    "lookalike_host": (CorrelationGroup.URL_BRAND_IMPERSONATION, 30),
    "ip_literal_host": (CorrelationGroup.URL_OBFUSCATION, 15),
    "userinfo_trick": (CorrelationGroup.URL_OBFUSCATION, 15),
    "provider_suspicious": (CorrelationGroup.PROVIDER_REPUTATION, 25),
    "move_to_telegram_whatsapp_personal": (CorrelationGroup.CHANNEL_SHIFT, 10),
    "shortener": (CorrelationGroup.URL_SHORTENER, 10),
    "suspicious_tld": (CorrelationGroup.URL_TLD, 10),
    "domain_age_lt_30d": (CorrelationGroup.DOMAIN_AGE, 15),
    "domain_age_lt_7d": (CorrelationGroup.DOMAIN_AGE, 20),
    "other_weak": (CorrelationGroup.OTHER_WEAK, 5),
}


class ErrorCode(StrEnum):
    UNAUTHENTICATED = "unauthenticated"
    EMAIL_NOT_VERIFIED = "email_not_verified"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
    VALIDATION_ERROR = "validation_error"
    RATE_LIMITED = "rate_limited"
    INTERNAL_ERROR = "internal_error"
    ANALYSIS_FAILED = "analysis_failed"
    SERVICE_UNAVAILABLE = "service_unavailable"
