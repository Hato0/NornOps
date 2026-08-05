"""Entitlement failures raised by providers; routers map them to HTTP errors."""


class EntitlementError(Exception):
    """Base class for feature/quota denials."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class FeatureNotEntitled(EntitlementError):
    def __init__(self, feature: str, message: str | None = None) -> None:
        super().__init__(
            message or f"Feature '{feature}' is not included in your plan",
            code="feature_not_entitled",
        )
        self.feature = feature


class QuotaExceeded(EntitlementError):
    def __init__(self, meter: str, message: str | None = None) -> None:
        super().__init__(
            message or f"Daily quota exceeded for '{meter}'",
            code="quota_exceeded",
        )
        self.meter = meter
