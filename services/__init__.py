"""ScamShield-AI service layer.

Contains modular interfaces for content analysis, live web verification,
evidence aggregation, structural URL inspection, risk evaluation, and
end-to-end investigation orchestration.
"""

from __future__ import annotations


class ServiceError(Exception):
    """Base error raised by ScamShield-AI service modules."""


class ServiceNotConfiguredError(ServiceError):
    """Raised when a service is invoked without its required API key."""


class ServiceNotImplementedError(ServiceError):
    """Raised when a service interface is ready but not yet wired to a live provider."""


__all__ = [
    "ServiceError",
    "ServiceNotConfiguredError",
    "ServiceNotImplementedError",
]
