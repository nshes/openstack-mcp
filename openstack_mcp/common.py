"""Shared input and output boundaries for OpenStack tools."""

from itertools import islice
from uuid import UUID


class UserError(Exception):
    """A fixed message safe for the MCP caller."""


def uid(value: str) -> str:
    try:
        if str(UUID(value)) == value:
            return value
    except (ValueError, TypeError, AttributeError):
        pass
    raise UserError("Expected a canonical resource UUID.")


def name(value: str) -> str:
    if not value or len(value) > 255 or value.strip() != value or not value.isprintable():
        raise UserError(
            "Expected a printable name of 1–255 characters without surrounding whitespace."
        )
    return value


def owned(resource, project_id: str):
    if not project_id or getattr(resource, "project_id", None) != project_id:
        raise UserError("Resource not found in the authenticated project.")
    return resource


def confirm(actual: str, supplied: str) -> None:
    if not actual or actual != supplied:
        raise UserError("Confirmation must match the current resource exactly.")


def fields(resource, *keys: str) -> dict:
    return {key: getattr(resource, key, None) for key in keys}


def rows(iterable, limit: int, view) -> dict:
    if not 1 <= limit <= 200:
        raise UserError("Limit must be between 1 and 200.")
    items = list(islice(iterable, limit + 1))
    return {"items": [view(item) for item in items[:limit]], "truncated": len(items) > limit}
