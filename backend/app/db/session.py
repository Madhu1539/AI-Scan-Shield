from collections.abc import AsyncGenerator
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings
from app.db.models import Base

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def normalize_async_db_url(raw_url: str) -> tuple[str, dict[str, Any]]:
    """Normalize Postgres / Supabase Pooler URLs for SQLAlchemy + asyncpg."""
    url = raw_url.strip()
    connect_args: dict[str, Any] = {}

    if url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://") :]

    if url.startswith("postgresql+asyncpg://"):
        parts = urlsplit(url)
        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
        ssl_mode = query_params.pop("sslmode", None)
        if ssl_mode in {"require", "verify-ca", "verify-full"} or "supabase.com" in (parts.hostname or ""):
            connect_args["ssl"] = "require"
        if parts.port == 6543:
            # Transaction pooler (6543) does not support prepared statement caching
            connect_args["statement_cache_size"] = 0
        url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(query_params), parts.fragment)
        )

    return url, connect_args


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        db_url, connect_args = normalize_async_db_url(settings.database_url)
        _engine = create_async_engine(
            db_url,
            echo=False,
            future=True,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            expire_on_commit=False,
            class_=AsyncSession,
        )
    return _session_factory


async def init_db() -> None:
    """Create schema automatically only for local SQLite dev/tests.

    PostgreSQL/Supabase schemas and RLS policies must be applied via migrations/001_init.sql.
    """
    settings = get_settings()
    if not settings.database_url.strip().startswith("sqlite"):
        return
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncGenerator[AsyncSession]:
    factory = get_session_factory()
    async with factory() as session:
        yield session
