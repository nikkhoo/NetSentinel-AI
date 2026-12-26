"""Permission matrix and CurrentUser (BC-T6, D-027, D-020). Pure unit tests, no database."""

from __future__ import annotations

import dataclasses
import uuid

import pytest
from app.models.auth import ROLE_NAMES
from app.security.permissions import ROLE_PERMISSIONS, CurrentUser, Permission, permissions_for_role

P = Permission
MATRIX = {
    "viewer": {P.DASHBOARD_READ, P.ALERTS_READ},
    "analyst": {P.DASHBOARD_READ, P.ALERTS_READ, P.ALERTS_WRITE, P.DATA_EXPORT},
    "admin": {P.DASHBOARD_READ, P.ALERTS_READ, P.ALERTS_WRITE, P.DATA_EXPORT, P.USERS_MANAGE, P.SYSTEM_ADMIN},
}


@pytest.mark.parametrize("role", sorted(MATRIX))
@pytest.mark.parametrize("permission", list(Permission))
def test_full_role_by_permission_matrix(role: str, permission: Permission) -> None:
    assert (permission in permissions_for_role(role)) is (permission in MATRIX[role])


def test_the_six_approved_permissions_exist_with_their_exact_strings() -> None:
    assert {p.value for p in Permission} == {
        "dashboard:read",
        "alerts:read",
        "alerts:write",
        "data:export",
        "users:manage",
        "system:admin",
    }


def test_admin_has_an_explicit_set_of_every_permission() -> None:
    assert ROLE_PERMISSIONS["admin"] == frozenset(Permission)
    assert all(isinstance(v, frozenset) for v in ROLE_PERMISSIONS.values())


def test_every_permission_belongs_to_at_least_one_role() -> None:
    assigned = set().union(*ROLE_PERMISSIONS.values())
    assert assigned == set(Permission)


def test_viewer_has_no_write_export_manage_or_admin_permission() -> None:
    forbidden = {P.ALERTS_WRITE, P.DATA_EXPORT, P.USERS_MANAGE, P.SYSTEM_ADMIN}
    assert not (permissions_for_role("viewer") & forbidden)
    assert all(p.value.endswith(":read") for p in permissions_for_role("viewer"))


def test_export_is_admin_and_analyst_only_d020() -> None:
    holders = {role for role, perms in ROLE_PERMISSIONS.items() if P.DATA_EXPORT in perms}
    assert holders == {"admin", "analyst"}


def test_role_names_agree_with_the_orm_model() -> None:
    assert set(ROLE_PERMISSIONS) == set(ROLE_NAMES)


@pytest.mark.parametrize("role", ["", "Admin", "ADMIN", "root", "superuser", "admin ", "viewer\x00", "*"])
def test_unknown_roles_fail_closed(role: str) -> None:
    assert permissions_for_role(role) == frozenset()


@pytest.mark.parametrize("role", [None, 1, b"admin", ["admin"]])
def test_non_string_roles_fail_closed(role: object) -> None:
    assert permissions_for_role(role) == frozenset()  # type: ignore[arg-type]


def test_the_mapping_is_immutable() -> None:
    with pytest.raises(TypeError):
        ROLE_PERMISSIONS["viewer"] = frozenset(Permission)  # type: ignore[index]
    with pytest.raises(AttributeError):
        ROLE_PERMISSIONS["viewer"].add(P.USERS_MANAGE)  # type: ignore[attr-defined]


def test_current_user_is_frozen_and_has_only_the_approved_fields() -> None:
    user = CurrentUser(uuid.uuid4(), "alice", "viewer", permissions_for_role("viewer"), False)
    assert [f.name for f in dataclasses.fields(CurrentUser)] == [
        "id",
        "username",
        "role",
        "permissions",
        "must_change_password",
    ]
    with pytest.raises(dataclasses.FrozenInstanceError):
        user.role = "admin"  # type: ignore[misc]
    assert user.has(P.ALERTS_READ) and not user.has(P.ALERTS_WRITE)
    assert not hasattr(user, "email") and not hasattr(user, "password_hash")


def test_security_package_has_no_forbidden_imports() -> None:
    import ast
    from pathlib import Path

    source = Path(__file__).resolve().parents[1] / "app" / "security" / "permissions.py"
    imported = {
        n.module or "" for n in ast.walk(ast.parse(source.read_text())) if isinstance(n, ast.ImportFrom)
    } | {
        a.name for n in ast.walk(ast.parse(source.read_text())) if isinstance(n, ast.Import) for a in n.names
    }
    assert not any(m.startswith("app.") for m in imported)
