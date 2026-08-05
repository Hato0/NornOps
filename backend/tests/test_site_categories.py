"""Tests for site category normalization and inference."""

from __future__ import annotations

from app.enrichment.site_categories import (
    infer_site_category,
    normalize_site_category,
    resolve_site_category,
)


def test_normalize_known_aliases() -> None:
    assert normalize_site_category("blog") == "blog"
    assert normalize_site_category("personal_blog") == "blog"
    assert normalize_site_category("E-Commerce") == "commerce"
    assert normalize_site_category("landing page") == "marketing"
    assert normalize_site_category("c2") == "malware"


def test_infer_blog_from_summary() -> None:
    assert (
        infer_site_category("Appears to be a personal or project-related blog site.")
        == "blog"
    )


def test_resolve_unknown_falls_back_to_text() -> None:
    assert (
        resolve_site_category(
            "unknown",
            fallback_texts=["Appears to be a personal or project-related blog site."],
        )
        == "blog"
    )


def test_resolve_keeps_specific_model_label() -> None:
    assert (
        resolve_site_category(
            "saas",
            fallback_texts=["This is actually a blog."],
        )
        == "saas"
    )
