from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.schemas.analysis import ErrorBody, ErrorDetail, ErrorEnvelope
from app.schemas.common import ErrorCode


class AppError(Exception):
    """Domain/API exception that renders as the §12.1 ErrorEnvelope."""

    def __init__(
        self,
        status_code: int,
        code: ErrorCode,
        message: str,
        details: list[ErrorDetail] | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.retry_after_seconds = retry_after_seconds


def get_request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "req_unknown")


def build_error_response(
    request: Request,
    status_code: int,
    code: ErrorCode,
    message: str,
    details: list[ErrorDetail] | None = None,
    retry_after_seconds: int | None = None,
) -> JSONResponse:
    req_id = get_request_id(request)
    envelope = ErrorEnvelope(
        error=ErrorBody(
            code=code,
            message=message,
            request_id=req_id,
            details=details,
            retry_after_seconds=retry_after_seconds,
        )
    )
    headers: dict[str, str] = {"X-Request-ID": req_id}
    if retry_after_seconds is not None:
        headers["Retry-After"] = str(retry_after_seconds)
    return JSONResponse(
        status_code=status_code,
        content=envelope.model_dump(mode="json"),
        headers=headers,
    )


async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    return build_error_response(
        request=request,
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        details=exc.details,
        retry_after_seconds=exc.retry_after_seconds,
    )


async def validation_error_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    details = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err.get("loc", []) if part != "body")
        details.append(
            ErrorDetail(
                field=loc or "request",
                issue=err.get("type", "invalid"),
            )
        )
    return build_error_response(
        request=request,
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        code=ErrorCode.VALIDATION_ERROR,
        message="Invalid request input. Please check the submitted fields.",
        details=details or None,
    )


async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    code_map = {
        401: ErrorCode.UNAUTHENTICATED,
        403: ErrorCode.FORBIDDEN,
        404: ErrorCode.NOT_FOUND,
        409: ErrorCode.CONFLICT,
        413: ErrorCode.PAYLOAD_TOO_LARGE,
        415: ErrorCode.UNSUPPORTED_MEDIA_TYPE,
        422: ErrorCode.VALIDATION_ERROR,
        429: ErrorCode.RATE_LIMITED,
        503: ErrorCode.SERVICE_UNAVAILABLE,
    }
    code = code_map.get(exc.status_code, ErrorCode.INTERNAL_ERROR)
    safe_msg = (
        str(exc.detail)
        if exc.status_code < 500 and isinstance(exc.detail, str)
        else "The request could not be completed."
    )
    return build_error_response(
        request=request,
        status_code=exc.status_code,
        code=code,
        message=safe_msg,
    )


async def unhandled_exception_handler(request: Request, _exc: Exception) -> JSONResponse:
    # Never expose stack traces, secrets, or raw internal details (§12.1)
    return build_error_response(
        request=request,
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        code=ErrorCode.INTERNAL_ERROR,
        message="An unexpected server error occurred. Please try again later.",
    )
