"""UserRepository and UserRead on a real PostgreSQL (BC-T4, D-030). Skipped, never passed, without one."""

from __future__ import annotations

import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.models.auth import Role, User
from app.repositories.users import (
    DuplicateUserError,
    SortField,
    UserFilters,
    UserRepository,
    escape_like,
    normalize_username,
)
from app.schemas.users import UserRead
from pydantic import ValidationError
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

pytestmark = pytest.mark.db

HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"


def _role_id(session: Session, name: str) -> int:
    return session.execute(select(Role.id).where(Role.name == name)).scalar_one()


def _make(session: Session, name: str, *, role: str = "viewer", **extra: object) -> User:
    extra.setdefault("email", f"{name.lower()}@example.test")
    return UserRepository(session).create(
        username=name,
        password_hash=HASH,
        role_id=_role_id(session, role),
        **extra,  # type: ignore[arg-type]
    )


# ---- normalisation and lookups ---------------------------------------------------------------------


def test_usernames_are_stored_lower_case_and_looked_up_ignoring_case(db_session: Session) -> None:
    user = _make(db_session, "Alice", email="Alice.Smith@Example.Test")
    assert user.username == "alice"
    assert user.email == "Alice.Smith@Example.Test"  # e-mail keeps its case
    repo = UserRepository(db_session)
    assert repo.get_by_username("ALICE") is user
    assert repo.get_by_username("aLiCe") is user
    assert repo.get_by_email("alice.smith@example.test") is user
    assert repo.get_by_id(user.id) is user
    assert repo.get_by_username("nobody") is None and repo.get_by_id(uuid.uuid4()) is None


@pytest.mark.parametrize("blank", ["", "   ", "\t"])
def test_blank_lookups_match_nobody_instead_of_raising(db_session: Session, blank: str) -> None:
    repo = UserRepository(db_session)
    assert repo.get_by_username(blank) is None and repo.get_by_email(blank) is None
    with pytest.raises(ValueError):
        normalize_username(blank)


def test_lookup_loads_the_role_name(db_session: Session) -> None:
    _make(db_session, "boss", role="admin")
    db_session.expire_all()
    found = UserRepository(db_session).get_by_username("boss")
    assert found is not None and found.role.name == "admin"


def test_must_change_password_defaults_to_false(db_session: Session) -> None:
    assert _make(db_session, "erin").must_change_password is False
    assert _make(db_session, "frank", must_change_password=True).must_change_password is True


# ---- uniqueness, errors, flush-only ---------------------------------------------------------------


def test_duplicate_username_ignoring_case_is_reported_and_the_session_survives(db_session: Session) -> None:
    _make(db_session, "carol")
    with pytest.raises(DuplicateUserError) as exc:
        _make(db_session, "CAROL", email="other@example.test")
    assert exc.value.field == "username"
    assert _make(db_session, "dave").username == "dave"  # savepoint kept the session usable
    assert db_session.execute(select(func.count(User.id))).scalar_one() == 2


def test_duplicate_email_ignoring_case_is_reported(db_session: Session) -> None:
    _make(db_session, "carol", email="shared@example.test")
    with pytest.raises(DuplicateUserError) as exc:
        _make(db_session, "dave", email="SHARED@Example.Test")
    assert exc.value.field == "email"


def test_other_integrity_errors_are_not_disguised_as_duplicates(db_session: Session) -> None:
    with pytest.raises(IntegrityError):
        UserRepository(db_session).create(
            username="x", email="x@example.test", password_hash=HASH, role_id=999
        )


@pytest.mark.parametrize("bad", ["plaintext-password", "", "$argon2i$v=19$x", "$2b$12$abc"])
def test_only_argon2id_hashes_are_accepted(db_session: Session, bad: str) -> None:
    with pytest.raises(ValueError) as exc:
        UserRepository(db_session).create(
            username="x", email="x@example.test", password_hash=bad, role_id=_role_id(db_session, "viewer")
        )
    assert bad not in str(exc.value) or bad == ""


def test_repositories_flush_but_never_commit(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as session:
        _make(session, "ghost")
        session.rollback()  # nothing was committed by the repository
    with Session(migrated_engine) as session:
        assert UserRepository(session).get_by_username("ghost") is None


def test_update_changes_fields_normalises_and_reports_duplicates(db_session: Session) -> None:
    repo = UserRepository(db_session)
    first, second = _make(db_session, "gina"), _make(db_session, "hank")
    repo.update(
        first, username="GINA2", email="  New@Example.Test ", is_active=False, must_change_password=True
    )
    assert (first.username, first.email, first.is_active, first.must_change_password) == (
        "gina2",
        "New@Example.Test",
        False,
        True,
    )
    repo.update(first, role_id=_role_id(db_session, "analyst"))
    assert first.role.name == "analyst"
    with pytest.raises(DuplicateUserError) as exc:
        repo.update(second, username="Gina2")
    assert exc.value.field == "username"
    with pytest.raises(ValueError):
        repo.update(second, password_hash="not-a-hash")


def test_updated_at_moves_on_profile_changes_but_not_on_counter_operations(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as session:
        repo = UserRepository(session)
        user = _make(session, "ivy")
        session.commit()
        created = user.updated_at
        repo.record_failed_login(user.id)
        session.commit()
        session.refresh(user)
        assert user.updated_at == created
        repo.update(user, is_active=False)
        session.commit()
        session.refresh(user)
        assert user.updated_at > created


# ---- list: filters, search escaping, sorting, pagination ------------------------------------------


@pytest.fixture
def populated(db_session: Session) -> Session:
    now = datetime.now(UTC)
    for name, role, active, login in [
        ("bob", "viewer", True, now - timedelta(days=1)),
        ("alice", "admin", True, now),
        ("carol", "analyst", False, None),
        ("dave", "viewer", True, None),
        ("erin", "analyst", True, now - timedelta(days=2)),
    ]:
        user = _make(db_session, name, role=role, is_active=active)
        user.last_login_at = login
    db_session.flush()
    return db_session


def _names(page: object) -> list[str]:
    return [u.username for u in page.items]  # type: ignore[attr-defined]


def test_list_filters_and_total(populated: Session) -> None:
    repo = UserRepository(populated)
    assert repo.list_users().total == 5
    assert _names(repo.list_users(UserFilters(role="analyst"))) == ["carol", "erin"]
    assert _names(repo.list_users(UserFilters(is_active=False))) == ["carol"]
    page = repo.list_users(UserFilters(role="viewer", is_active=True, search="BO"))
    assert _names(page) == ["bob"] and page.total == 1
    assert repo.list_users(UserFilters(search="@example.test")).total == 5  # e-mail search too


def test_list_sorting_is_allow_listed_and_ordered(populated: Session) -> None:
    repo = UserRepository(populated)
    assert _names(repo.list_users(sort=SortField.USERNAME)) == ["alice", "bob", "carol", "dave", "erin"]
    assert _names(repo.list_users(sort=SortField.USERNAME, descending=True))[0] == "erin"
    assert _names(repo.list_users(sort=SortField.EMAIL))[0] == "alice"
    by_login = _names(repo.list_users(sort=SortField.LAST_LOGIN_AT, descending=True))
    assert by_login[:3] == ["alice", "bob", "erin"] and set(by_login[3:]) == {"carol", "dave"}  # NULLs last
    for bad in ("password_hash", "id; DROP TABLE users", "", "role"):
        with pytest.raises(ValueError):
            repo.list_users(sort=bad)  # type: ignore[arg-type]


def test_list_pagination_is_bounded_and_stable(populated: Session) -> None:
    repo = UserRepository(populated)
    seen: list[str] = []
    for offset in (0, 2, 4):
        page = repo.list_users(limit=2, offset=offset)
        assert page.total == 5
        seen += _names(page)
    assert seen == ["alice", "bob", "carol", "dave", "erin"]
    assert repo.list_users(limit=2, offset=100).items == []
    for kwargs in ({"limit": 0}, {"limit": 201}, {"offset": -1}, {"offset": 10**12}):
        with pytest.raises(ValueError):
            repo.list_users(**kwargs)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        repo.list_users(UserFilters(search="x" * 101))


def test_search_wildcards_are_matched_literally(db_session: Session) -> None:
    for name in ("100%real", "plain", "under_score", "underXscore", "back\\slash"):
        _make(db_session, name, email=f"{uuid.uuid4().hex}@example.test")
    repo = UserRepository(db_session)
    assert _names(repo.list_users(UserFilters(search="%"))) == ["100%real"]
    assert _names(repo.list_users(UserFilters(search="_"))) == ["under_score"]
    assert _names(repo.list_users(UserFilters(search="\\"))) == ["back\\slash"]
    assert _names(repo.list_users(UserFilters(search="under_s"))) == ["under_score"]
    assert escape_like("a%b_c\\d") == "a\\%b\\_c\\\\d"


def test_search_input_cannot_inject_sql(populated: Session) -> None:
    repo = UserRepository(populated)
    for hostile in ("' OR 1=1 --", "'; DROP TABLE users; --", "%' UNION SELECT password_hash FROM users --"):
        assert repo.list_users(UserFilters(search=hostile)).total == 0
    assert populated.execute(text("SELECT count(*) FROM users")).scalar_one() == 5


# ---- atomic login counters ------------------------------------------------------------------------


def test_failed_login_counter_increments_and_resets(db_session: Session) -> None:
    repo = UserRepository(db_session)
    user = _make(db_session, "jack")
    assert [repo.record_failed_login(user.id) for _ in range(3)] == [1, 2, 3]
    assert user.failed_login_count == 3  # the loaded object is kept in step
    assert repo.reset_failed_logins(user.id) is True
    assert user.failed_login_count == 0
    assert repo.record_failed_login(uuid.uuid4()) is None
    assert repo.reset_failed_logins(uuid.uuid4()) is False


def test_concurrent_increments_are_not_lost(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as session:
        user_id = _make(session, "kate").id
        session.commit()
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(25):
                with Session(migrated_engine) as s:  # an independent connection per thread
                    UserRepository(s).record_failed_login(user_id)
                    s.commit()
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == []
    with Session(migrated_engine) as session:
        assert session.get(User, user_id).failed_login_count == 100  # type: ignore[union-attr]


# ---- deterministic row locks ----------------------------------------------------------------------


def test_lock_users_returns_ascending_ids_whatever_the_request_order(db_session: Session) -> None:
    ids = [_make(db_session, n).id for n in ("l1", "l2", "l3")]
    locked = UserRepository(db_session).lock_users(reversed(ids))
    assert [u.id for u in locked] == sorted(ids)
    assert UserRepository(db_session).lock_users([]) == []


def test_lock_admins_locks_only_active_admins_in_id_order(db_session: Session) -> None:
    a1, a2 = _make(db_session, "adm1", role="admin"), _make(db_session, "adm2", role="admin")
    _make(db_session, "adm3", role="admin", is_active=False)
    _make(db_session, "plainuser")
    repo = UserRepository(db_session)
    assert [u.id for u in repo.lock_admins()] == sorted([a1.id, a2.id])
    assert len(repo.lock_admins(active_only=False)) == 3


def test_a_held_lock_blocks_another_connection_and_nowait_reports_it(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as setup:
        admin_id = _make(setup, "root", role="admin").id
        setup.commit()
    holder, other = Session(migrated_engine), Session(migrated_engine)
    try:
        assert len(UserRepository(holder).lock_admins()) == 1
        with pytest.raises(OperationalError):
            UserRepository(other).lock_users([admin_id], nowait=True)
        other.rollback()
        holder.commit()  # releases the lock
        assert len(UserRepository(other).lock_users([admin_id], nowait=True)) == 1
    finally:
        holder.close()
        other.close()


def test_opposite_request_orders_cannot_deadlock(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as setup:
        ids = [_make(setup, n).id for n in ("m1", "m2", "m3")]
        setup.commit()
    barrier, errors = threading.Barrier(2), []

    def worker(order: list[uuid.UUID]) -> None:
        try:
            with Session(migrated_engine) as s:
                barrier.wait(10)
                UserRepository(s).lock_users(order)
                time.sleep(0.3)
                s.commit()
        except BaseException as exc:  # a PostgreSQL deadlock would surface here
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(ids,)),
        threading.Thread(target=worker, args=(list(reversed(ids)),)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == [] and not any(t.is_alive() for t in threads)


# ---- the read model never carries the hash --------------------------------------------------------


def test_user_read_has_no_hash_field_and_serialises_without_it(db_session: Session) -> None:
    user = _make(db_session, "lena", role="analyst")
    assert "password_hash" not in UserRead.model_fields
    assert not any("hash" in name or name == "password" for name in UserRead.model_fields)
    data = UserRead.model_validate(user)
    assert data.role == "analyst" and data.username == "lena"
    dumped = data.model_dump_json() + repr(data) + str(data.model_dump())
    assert HASH not in dumped and "argon2" not in dumped and "password_hash" not in dumped


def test_user_read_refuses_extra_fields_and_is_frozen() -> None:
    now = datetime.now(UTC)
    base = {
        "id": uuid.uuid4(),
        "username": "u",
        "email": "u@example.test",
        "role": {"name": "viewer"},
        "is_active": True,
        "must_change_password": False,
        "locked_until": None,
        "last_login_at": None,
        "created_at": now,
        "updated_at": now,
    }
    ok = UserRead.model_validate(base)
    with pytest.raises(ValidationError):
        UserRead.model_validate({**base, "password_hash": HASH})
    with pytest.raises(ValidationError):
        ok.username = "other"  # type: ignore[misc]
