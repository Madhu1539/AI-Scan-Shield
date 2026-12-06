import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Profile(Base):
    __tablename__ = "profiles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    language: Mapped[str] = mapped_column(String(16), default="en", nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    save_history_consent: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="profile", cascade="all, delete-orphan"
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("profiles.id", ondelete="CASCADE"), index=True, nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    input_type: Mapped[str] = mapped_column(String(16), nullable=False)
    safe_preview: Mapped[str] = mapped_column(String(240), nullable=False)
    content_hmac: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_breakdown: Mapped[dict] = mapped_column(JSON, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    language: Mapped[str] = mapped_column(String(16), default="en", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    verdict_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    checks: Mapped[list] = mapped_column(JSON, nullable=False)
    limitations: Mapped[list] = mapped_column(JSON, nullable=False)
    extracted_urls: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    model_metadata: Mapped[dict] = mapped_column(JSON, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False, index=True
    )

    profile: Mapped["Profile"] = relationship(back_populates="scans")
    indicators: Mapped[list["ScanIndicator"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    recommendations: Mapped[list["ScanRecommendation"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    feedbacks: Mapped[list["ScanFeedback"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class ScanIndicator(Base):
    __tablename__ = "scan_indicators"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    group_name: Mapped[str] = mapped_column(String(64), nullable=False)
    counted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence_snippet: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="indicators")


class ScanRecommendation(Base):
    __tablename__ = "scan_recommendations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    priority: Mapped[int] = mapped_column(Integer, nullable=False)
    action_text: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    incident_stage: Mapped[str] = mapped_column(String(16), nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="recommendations")


class ScanFeedback(Base):
    __tablename__ = "scan_feedback"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    rating: Mapped[str] = mapped_column(String(32), nullable=False)
    comment_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    consent: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="feedbacks")


class AwarenessArticle(Base):
    __tablename__ = "awareness_articles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    slug: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    topic: Mapped[str] = mapped_column(String(64), nullable=False)
    language: Mapped[str] = mapped_column(String(16), default="en", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    published: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)


class DeletionLedger(Base):
    """Records purged scans/users so PITR backup restores can re-apply deletions (§11)."""

    __tablename__ = "deletion_ledger"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    deleted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
