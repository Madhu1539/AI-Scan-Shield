import logging
import re
import time
import uuid

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import get_settings
from app.core.errors import build_error_response
from app.schemas.common import ErrorCode

CLIENT_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
logger = logging.getLogger("scam_shield.access")


class MaxBodySizeMiddleware:
    """Pure ASGI body-size cap rejecting oversized requests before JSON/Pydantic parsing (SEC-004)."""

    def __init__(self, app: ASGIApp, max_bytes: int = 65536) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    await self._send_413(scope, send)
                    return
            except ValueError:
                pass

        received_bytes = 0

        async def limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_bytes:
                    raise _BodyTooLargeError()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLargeError:
            await self._send_413(scope, send)

    async def _send_413(self, scope: Scope, send: Send) -> None:
        request = Request(scope)
        if not hasattr(request.state, "request_id"):
            request.state.request_id = f"req_{uuid.uuid4().hex}"
        resp = build_error_response(
            request=request,
            status_code=413,
            code=ErrorCode.PAYLOAD_TOO_LARGE,
            message=f"Request body exceeds maximum size ({self.max_bytes} bytes).",
        )
        await resp(scope, _noop_receive, send)


class _BodyTooLargeError(Exception):
    pass


async def _noop_receive() -> Message:
    return {"type": "http.disconnect"}


class RequestIDAndSecurityMiddleware(BaseHTTPMiddleware):
    """Generates server request_id (req_<uuid4>) and applies security headers (§12.1, §14)."""

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        req_id = getattr(request.state, "request_id", None) or f"req_{uuid.uuid4().hex}"
        request.state.request_id = req_id

        client_req_id = request.headers.get("X-Request-ID")
        if client_req_id and CLIENT_REQUEST_ID_PATTERN.match(client_req_id):
            request.state.client_request_id = client_req_id
        else:
            request.state.client_request_id = None

        start = time.perf_counter()
        response = await call_next(request)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

        if get_settings().app_env.lower() == "production":
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        # Log only non-sensitive metadata (§11, §14: never log content, tokens, or credentials)
        logger.info(
            "request_completed",
            extra={
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "latency_ms": latency_ms,
            },
        )
        return response
