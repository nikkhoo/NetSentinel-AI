"""Roles, permissions and the authenticated-user value object (BC-T6, DECISIONS.md D-027).

One module is the single source of truth for who may do what. Routes declare the *permission* they need
(``require_permission``); they never test role names. Admin receives an explicit set (no wildcard), so a new
permission is unavailable to every role until it is added to ``ROLE_PERMISSIONS`` on purpose, and the
table-driven tests force that review.

This module knows nothing of HTTP, the database or the ORM: role names are plain strings (a test checks they
agree with ``app.models.auth.ROLE_NAMES``), and an unknown role gets **no** permissions (fail closed).
"""

from __future__ import annotations

import enum
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType


class Permission(enum.StrEnum):
    DASHBOARD_READ = "dashboard:read"
    ALERTS_READ = "alerts:read"
    ALERTS_WRITE = "alerts:write"
    DATA_EXPORT = "data:export"  # D-020: admin and analyst only
    USERS_MANAGE = "users:manage"
    SYSTEM_ADMIN = "system:admin"


_VIEWER = frozenset({Permission.DASHBOARD_READ, Permission.ALERTS_READ})
_ANALYST = _VIEWER | {Permission.ALERTS_WRITE, Permission.DATA_EXPORT}
_ADMIN = _ANALYST | {Permission.USERS_MANAGE, Permission.SYSTEM_ADMIN}

ROLE_PERMISSIONS: Mapping[str, frozenset[Permission]] = MappingProxyType(
    {"viewer": _VIEWER, "analyst": _ANALYST, "admin": _ADMIN}
)


def permissions_for_role(role: str) -> frozenset[Permission]:
    """The permissions of a role; an unknown role (or a non-string) has none."""
    if not isinstance(role, str):
        return frozenset()
    return ROLE_PERMISSIONS.get(role, frozenset())


@dataclass(frozen=True, slots=True)
class CurrentUser:
    """The authenticated principal for one request. Built from the database, never from token claims.

    Deliberately holds no ORM object, no e-mail and no credential material.
    """

    id: uuid.UUID
    username: str
    role: str
    permissions: frozenset[Permission]
    must_change_password: bool

    def has(self, permission: Permission) -> bool:
        return permission in self.permissions
