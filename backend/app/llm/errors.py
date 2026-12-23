"""Errors of the AI layer, shared by the Anthropic and the local backends."""
from __future__ import annotations


class AIUnavailableError(RuntimeError):
    """No credentials configured for the AI layer, or it cannot be reached."""


class AIServiceError(RuntimeError):
    """The API call failed or returned an unusable response."""

    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.status_code = status_code
