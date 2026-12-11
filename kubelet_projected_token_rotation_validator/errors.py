"""Typed errors for the projected token rotation validator."""

from __future__ import annotations


class RotationValidatorError(Exception):
    """Base class for all validator failures."""


class CapacityExceeded(RotationValidatorError):
    """A bounded structure rejected an insertion because its hard limit was reached."""

    def __init__(self, resource: str, limit: int, actual: int, kind: str = "entries") -> None:
        self.resource = resource
        self.limit = limit
        self.actual = actual
        self.kind = kind
        super().__init__(f"{resource} {kind} limit exceeded: {actual} > {limit}")


class TokenError(RotationValidatorError):
    """Base class for token parsing and validation failures."""

    code = "TOKEN_ERROR"


class TokenParseError(TokenError):
    code = "TOKEN_MALFORMED"


class TokenSignatureError(TokenError):
    code = "BAD_SIGNATURE"


class TokenValidationError(TokenError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class ProjectionReadError(RotationValidatorError):
    """A projected credential could not be read as one complete token."""

    code = "PROJECTION_READ_ERROR"


class RevocationError(RotationValidatorError):
    """Revocation state could not be enqueued or delivered safely."""
