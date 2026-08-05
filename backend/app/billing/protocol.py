"""Optional billing service protocol — cloud package implements Stripe checkout/portal."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class BillingService(Protocol):
    def checkout_enabled(self) -> bool: ...

    def create_checkout_session(
        self,
        *,
        user_id: int,
        plan: str,
        success_url: str,
        cancel_url: str,
        customer_email: str | None,
    ) -> str:
        """Return hosted Checkout URL."""
        ...

    def create_portal_session(
        self,
        *,
        user_id: int,
        return_url: str,
    ) -> str:
        """Return Stripe Customer Portal URL."""
        ...
