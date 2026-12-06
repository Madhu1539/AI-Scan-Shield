from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.analysis import AnalysisResult
from app.schemas.common import OverallStatus, RiskLevel, ScamCategory, ScanType


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    version: str = "0.1.0"


class ProfileResponse(BaseModel):
    id: str
    email: str | None = None
    display_name: str | None = None
    language: Literal["en", "hi", "hinglish"] = "en"
    retention_days: int = 90
    save_history_consent: bool = True
    email_verified: bool = False
    created_at: datetime


class ProfilePatchRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=100)
    language: Literal["en", "hi", "hinglish"] | None = None
    retention_days: int | None = Field(default=None, ge=1, le=365)
    save_history_consent: bool | None = None


class ScanSummaryItem(BaseModel):
    scan_id: str
    scan_type: ScanType
    safe_preview: str
    risk_score: int | None = None
    risk_level: RiskLevel
    primary_category: ScamCategory
    status: OverallStatus
    created_at: datetime


class ScanListResponse(BaseModel):
    items: list[ScanSummaryItem]
    total: int
    page: int
    page_size: int


class ScanDetailResponse(BaseModel):
    scan_id: str
    safe_preview: str
    created_at: datetime
    result: AnalysisResult


class CategoryTrendItem(BaseModel):
    category: ScamCategory
    count: int


class DashboardSummaryResponse(BaseModel):
    total_scans: int
    high_critical_count: int
    low_risk_count: int
    unable_to_assess_count: int
    recent_scans: list[ScanSummaryItem]
    category_breakdown: list[CategoryTrendItem]
    is_demo_data: bool = False


class FeedbackRequest(BaseModel):
    rating: Literal["looks_genuine", "seems_unsafe", "helpful", "not_helpful"]
    comment: str | None = Field(default=None, max_length=500)
    consent: bool = Field(...)


class FeedbackResponse(BaseModel):
    id: str
    scan_id: str
    status: Literal["recorded"] = "recorded"


class AwarenessArticleResponse(BaseModel):
    id: str
    slug: str
    title: str
    topic: str
    language: str
    summary: str
    body: str
    source_url: str | None = None
    source_date: str | None = None
    updated_at: str


class DeleteConfirmRequest(BaseModel):
    confirm: bool = Field(...)


class DeletionOutcomeResponse(BaseModel):
    status: Literal["deleted", "partial"]
    deleted_count: int | None = None
    details: dict[str, str] = Field(default_factory=dict)
