"""Errors the API turns into HTTP responses: ``status`` + stable machine-readable ``code``."""
from __future__ import annotations


class GatewayError(Exception):
    """An error the API turns into an HTTP response: ``status`` + stable machine ``code``."""

    status = 500
    code = "error"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class BadRequest(GatewayError):
    status, code = 400, "bad_request"


class Forbidden(GatewayError):
    status, code = 403, "forbidden"


class NotFound(GatewayError):
    status, code = 404, "not_found"


class Conflict(GatewayError):
    status, code = 409, "conflict"


class InvalidInput(GatewayError):
    status, code = 422, "invalid_value"


class RateLimited(GatewayError):
    status, code = 429, "rate_limited"


class UpstreamError(GatewayError):
    status, code = 502, "accessory_error"


class AccessoryUnavailable(GatewayError):
    status, code = 503, "accessory_unavailable"


class InvalidCredentials(GatewayError):
    status, code = 401, "invalid_credentials"
