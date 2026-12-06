import time
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError
from app.db.models import AwarenessArticle
from app.db.session import get_db
from app.schemas.api import AwarenessArticleResponse
from app.schemas.common import ErrorCode

router = APIRouter(prefix="/api", tags=["awareness"])

_AWARENESS_CACHE: tuple[float, list[AwarenessArticleResponse]] | None = None
_AWARENESS_CACHE_TTL = 300.0

SEED_ARTICLES = [
    {
        "slug": "upi-qr-collect-scams",
        "title": "UPI Collect & QR Code Scams: Why You Never Enter PIN to Receive Money",
        "topic": "upi_payment_fraud",
        "language": "en",
        "summary": "Scammers send QR codes or UPI collect requests pretending to pay you for items or cashback.",
        "body": (
            "In UPI, scanning a QR code, approving a collect request, or entering your UPI PIN ALWAYS sends money "
            "out of your account—it is never required to receive money. Always decline unexpected collect requests "
            "and verify buyer payments in your bank balance directly."
        ),
        "source_url": "https://www.npci.org.in/what-we-do/upi/safety-guidelines",
        "source_date": "2026-12-06",
        "updated_at": "2026-12-06",
    },
    {
        "slug": "digital-arrest-extortion",
        "title": "Digital Arrest Scams: No Indian Agency Arrests Over Video Call",
        "topic": "digital_arrest_extortion",
        "language": "en",
        "summary": "Impersonators pose as CBI, Police, Customs, or RBI officers and demand 'safe account' transfers.",
        "body": (
            "Indian law enforcement agencies (Police, CBI, ED, NCB, Customs, Courts) never conduct 'digital arrests' "
            "over WhatsApp or Skype video calls, and never ask citizens to transfer money to a 'safe' or 'verification' "
            "account. Hang up immediately, tell a family member, and report the caller at 1930 or Sanchar Saathi Chakshu."
        ),
        "source_url": "https://cybercrime.gov.in/",
        "source_date": "2026-12-06",
        "updated_at": "2026-12-06",
    },
    {
        "slug": "kyc-sim-block-phishing",
        "title": "KYC Expiry & SIM/Account Block Messages (Hinglish & SMS Scams)",
        "topic": "kyc_account_block",
        "language": "en",
        "summary": "Urgent SMS or WhatsApp warnings claiming your bank account, PAN, or SIM will be blocked today.",
        "body": (
            "Messages such as 'aapka bank account aaj band ho jayega, turant KYC update karein' link to lookalike "
            "websites to steal netbanking logins, OTPs, or install malicious APKs. Never click links in urgent SMS "
            "notices; open your bank's official app or visit a branch directly."
        ),
        "source_url": "https://www.rbi.org.in/",
        "source_date": "2026-12-06",
        "updated_at": "2026-12-06",
    },
    {
        "slug": "fake-task-job-offers",
        "title": "Fake Task Jobs & Registration-Fee Recruitment Scams",
        "topic": "fake_job",
        "language": "en",
        "summary": "Part-time Telegram/WhatsApp offers promising Rs 3,000–5,000 daily for liking videos or reviews.",
        "body": (
            "Task-based job scams often pay a small initial amount to build trust, then demand 'prepaid deposits' "
            "or 'registration/training fees' to unlock higher earnings. Legitimate employers never ask candidates "
            "to pay money to receive a salary or task payout."
        ),
        "source_url": "https://cybercrime.gov.in/",
        "source_date": "2026-12-06",
        "updated_at": "2026-12-06",
    },
    {
        "slug": "courier-customs-malware-apk",
        "title": "Parcel Held at Customs & Malicious .APK / Remote-Access App Scams",
        "topic": "courier_customs",
        "language": "en",
        "summary": "Fake courier or government links asking you to pay customs duty or install .apk / AnyDesk apps.",
        "body": (
            "Never install .apk files sent via WhatsApp or SMS, and never install remote-access tools (AnyDesk, "
            "TeamViewer, QuickSupport) for unknown callers. Remote-access apps allow scammers to see your screen "
            "and intercept OTPs."
        ),
        "source_url": "https://sancharsaathi.gov.in/",
        "source_date": "2026-12-06",
        "updated_at": "2026-12-06",
    },
]


async def seed_awareness_articles(db: AsyncSession) -> None:
    existing_slugs = set((await db.execute(select(AwarenessArticle.slug))).scalars().all())
    added = False
    for art in SEED_ARTICLES:
        if art["slug"] not in existing_slugs:
            db.add(AwarenessArticle(**art, published=True))
            added = True
    if added:
        await db.commit()


@router.get("/awareness", response_model=list[AwarenessArticleResponse])
async def list_awareness_articles(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[AwarenessArticleResponse]:
    global _AWARENESS_CACHE
    now_mono = time.monotonic()
    if _AWARENESS_CACHE is not None and _AWARENESS_CACHE[0] > now_mono:
        return _AWARENESS_CACHE[1]

    rows = (
        await db.execute(
            select(AwarenessArticle).where(AwarenessArticle.published.is_(True))
        )
    ).scalars().all()
    items = [
        AwarenessArticleResponse(
            id=r.id,
            slug=r.slug,
            title=r.title,
            topic=r.topic,
            language=r.language,
            summary=r.summary,
            body=r.body,
            source_url=r.source_url,
            source_date=r.source_date,
            updated_at=r.updated_at,
        )
        for r in rows
    ]
    if items:
        _AWARENESS_CACHE = (now_mono + _AWARENESS_CACHE_TTL, items)
    return items


@router.get("/awareness/{slug}", response_model=AwarenessArticleResponse)
async def get_awareness_article(
    slug: str,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AwarenessArticleResponse:
    row = (
        await db.execute(
            select(AwarenessArticle).where(
                AwarenessArticle.slug == slug, AwarenessArticle.published.is_(True)
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise AppError(status_code=404, code=ErrorCode.NOT_FOUND, message="Article not found.")
    return AwarenessArticleResponse(
        id=row.id,
        slug=row.slug,
        title=row.title,
        topic=row.topic,
        language=row.language,
        summary=row.summary,
        body=row.body,
        source_url=row.source_url,
        source_date=row.source_date,
        updated_at=row.updated_at,
    )
