"""Resolve entitlements, optional billing service, and extra routers."""

from __future__ import annotations

import importlib
from functools import lru_cache
from typing import Any

from app.billing.protocol import BillingService
from app.config import settings
from app.entitlements.protocol import EntitlementsProvider
from app.entitlements.self_hosted import SelfHostedEntitlements


def _load_attr(spec: str) -> Any:
    if ":" not in spec:
        raise RuntimeError(f"Entrypoint must be 'module.path:attr' (got {spec!r})")
    module_name, attr = spec.rsplit(":", 1)
    module = importlib.import_module(module_name)
    target = getattr(module, attr, None)
    if target is None:
        raise RuntimeError(f"Entrypoint attribute not found: {spec}")
    return target


def _load_entrypoint(spec: str) -> EntitlementsProvider:
    factory = _load_attr(spec)
    provider = factory() if callable(factory) else factory
    return provider  # type: ignore[return-value]


@lru_cache(maxsize=1)
def get_entitlements_provider() -> EntitlementsProvider:
    edition = (settings.nornops_edition or "self_hosted").strip().lower()
    entrypoint = (settings.entitlements_entrypoint or "").strip()

    if edition == "self_hosted":
        if entrypoint:
            return _load_entrypoint(entrypoint)
        return SelfHostedEntitlements()

    if edition == "cloud":
        if not entrypoint:
            raise RuntimeError(
                "NORNOPS_EDITION=cloud requires ENTITLEMENTS_ENTRYPOINT "
                "(private cloud entitlements package)"
            )
        return _load_entrypoint(entrypoint)

    raise RuntimeError(
        f"Unknown NORNOPS_EDITION={edition!r}; use 'self_hosted' or 'cloud'"
    )


@lru_cache(maxsize=1)
def get_billing_service() -> BillingService | None:
    spec = (settings.billing_entrypoint or "").strip()
    if not spec:
        return None
    factory = _load_attr(spec)
    service = factory() if callable(factory) else factory
    return service  # type: ignore[return-value]


@lru_cache(maxsize=1)
def get_extra_routers() -> tuple[Any, ...]:
    spec = (settings.extra_routers_entrypoint or "").strip()
    if not spec:
        return ()
    factory = _load_attr(spec)
    routers = factory() if callable(factory) else factory
    return tuple(routers or ())


def reset_entitlements_provider() -> None:
    """Clear cached provider/services (tests / hot-reload)."""
    for fn in (get_entitlements_provider, get_billing_service, get_extra_routers):
        clear = getattr(fn, "cache_clear", None)
        if callable(clear):
            clear()


def is_cloud_edition() -> bool:
    return (settings.nornops_edition or "self_hosted").strip().lower() == "cloud"
