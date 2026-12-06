import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes import analyze, auth_profile, awareness, dashboard, scans
from app.api.routes.awareness import seed_awareness_articles
from app.core.config import get_settings
from app.core.errors import (
    AppError,
    app_error_handler,
    http_exception_handler,
    unhandled_exception_handler,
    validation_error_handler,
)
from app.core.middleware import MaxBodySizeMiddleware, RequestIDAndSecurityMiddleware
from app.db.session import get_session_factory, init_db


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    await init_db()
    factory = get_session_factory()
    async with factory() as session:
        await seed_awareness_articles(session)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    # Prevent httpx INFO logs from leaking external request query parameters
    logging.getLogger("httpx").setLevel(logging.WARNING)

    app = FastAPI(
        title="AI Scam Shield API",
        version="0.1.0",
        description="Backend API for AI Scam Shield (Detect, Explain & Prevent Digital Scams)",
        lifespan=lifespan,
    )

    app.add_middleware(RequestIDAndSecurityMiddleware)
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=settings.max_request_body_bytes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )

    app.add_exception_handler(AppError, app_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    app.include_router(analyze.router)
    app.include_router(auth_profile.router)
    app.include_router(scans.router)
    app.include_router(dashboard.router)
    app.include_router(awareness.router)
    return app


app = create_app()
