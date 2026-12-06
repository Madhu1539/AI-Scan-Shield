from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import (
    CheckStatus,
    CorrelationGroup,
    ErrorCode,
    OverallStatus,
    RiskLevel,
    ScamCategory,
    ScanType,
)


class ErrorDetail(BaseModel):
    field: str
    issue: str


class ErrorBody(BaseModel):
    code: ErrorCode
    message: str
    request_id: str
    details: list[ErrorDetail] | None = None
    retry_after_seconds: int | None = None


class ErrorEnvelope(BaseModel):
    """Canonical error response for all non-2xx responses (spec §12.1)."""

    error: ErrorBody


class TextAnalyzeRequest(BaseModel):
    content: str = Field(..., min_length=1)
    scan_type: Literal[ScanType.TEXT, ScanType.EMAIL] = ScanType.TEXT
    context: Literal[
        "sms",
        "whatsapp",
        "email",
        "social",
        "job",
        "shopping",
        "payment",
        "other",
    ] | None = None
    language: Literal["auto", "en", "hi", "hinglish"] = "auto"


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    context: Literal[
        "sms",
        "whatsapp",
        "email",
        "social",
        "job",
        "shopping",
        "payment",
        "other",
    ] | None = None
    language: Literal["auto", "en", "hi", "hinglish"] = "auto"


class ScoreBlend(BaseModel):
    rules: float
    ai: float


class ScoreBreakdown(BaseModel):
    scoring_version: str = "s1.1"
    rule_score: int | None = None
    ai_score: int | None = None
    blend: ScoreBlend | None = None
    floors_applied: list[str] = Field(default_factory=list)
    caps_applied: list[str] = Field(default_factory=list)
    disagreement: bool = False
    critical_gate_met: bool = False
    signal_groups_counted: list[CorrelationGroup] = Field(default_factory=list)
    qualifying_group_count: int = 0
    provider_disagreement: bool = False


class Indicator(BaseModel):
    type: str
    group: CorrelationGroup
    counted: bool = True
    severity: Literal["low", "medium", "high", "critical"]
    evidence_snippet: str
    explanation: str
    source: Literal["rule", "ai", "provider", "lexical"]


class Recommendation(BaseModel):
    priority: int = Field(..., ge=1)
    action: str
    reason: str
    incident_stage: Literal["prevent", "respond"]


class ProviderResult(BaseModel):
    provider: str
    verdict_raw: Literal["listed_threat", "heuristic_flag", "no_match"]
    match_level: Literal["exact_url", "host", "domain", "none"]
    confidence: Literal["high", "low"]
    threat_type: str | None = None
    review_url: str | None = None
    checked_at: datetime


class CheckDetails(BaseModel):
    provider_results: list[ProviderResult] | None = None
    extracted_urls: list[str] | None = None
    domain_age_days: int | None = None
    registrar: str | None = None


class CheckResult(BaseModel):
    check_name: Literal[
        "text_rules",
        "ai_assessment",
        "url_lexical",
        "url_reputation",
        "domain_age",
    ]
    status: CheckStatus
    core: bool
    result_summary: str
    provider: str | None = None
    error_code: str | None = None
    checked_at: datetime | None = None
    details: CheckDetails | None = None


class ModelMetadata(BaseModel):
    provider: str | None = None
    model: str | None = None
    prompt_version: str
    rules_version: str
    scoring_version: str = "s1.1"
    timestamp: datetime


class AnalysisResult(BaseModel):
    """Single source of truth Result Contract (spec §8)."""

    scan_id: str | None = None
    request_id: str
    scan_type: ScanType
    status: OverallStatus
    reason: Literal[
        "insufficient_content",
        "core_check_incomplete",
        "ai_inconclusive",
    ] | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_level: RiskLevel
    primary_category: ScamCategory
    language: str = "en"
    summary: str
    verdict_note: str | None = None
    score_breakdown: ScoreBreakdown
    indicators: list[Indicator] = Field(default_factory=list)
    recommendations: list[Recommendation] = Field(default_factory=list)
    checks: list[CheckResult] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    model_metadata: ModelMetadata


# --- AI Output Schema (§7.5.1): strictly forbids score or risk_level ---


class AIModelIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    signal_id: str
    strength: Literal["strong", "moderate", "weak"]
    evidence_snippet: str
    explanation: str


class AIModelRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str
    reason: str
    incident_stage: Literal["prevent", "respond"]


class AIModelOutput(BaseModel):
    """Schema-validated LLM response (spec §7.5.1).

    extra="forbid" ensures any unknown field—including `score` or `risk_level`—
    causes schema validation rejection.
    """

    model_config = ConfigDict(extra="forbid")

    category: ScamCategory
    category_confidence: Literal["high", "medium", "low"]
    indicators: list[AIModelIndicator] = Field(default_factory=list)
    mitigating_factors: list[
        Literal[
            "informational_only_no_request",
            "official_style_warning_not_to_share_credentials",
            "transactional_receipt_no_action_needed",
            "verifiable_official_channel_only",
        ]
    ] = Field(default_factory=list)
    evidence_sufficiency: Literal["sufficient", "limited", "insufficient"]
    summary: str
    recommendations: list[AIModelRecommendation] = Field(default_factory=list)
