"""Custom exceptions for the SHADOWWATCH Python SDK."""

from typing import Any, Dict, Optional


class ShadowWatchError(Exception):
    """Raised when SHADOWWATCH API or transport fails."""

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        error_code: str = "SDK_ERROR",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.details = details or {}
