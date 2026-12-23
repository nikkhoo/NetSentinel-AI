"""RefreshTokenRepository on a real PostgreSQL, including two-connection concurrency (BC-T4, D-030)."""

from __future__ import annotations

import hashlib
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.models.auth import RefreshToken, Role, User
from app.repositories.refresh_tokens import (
    RefreshTokenRepository,
    RotationResult,
    RotationStatus,
    sanitize_user_agent,
)
from app.repositories.users import UserRepository
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

pytestmark = pytest.mark.db

HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
LATER = NOW + timedelta(days=7)


def h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _user(session: Session, name: str = "tok") -> User:
    role_id = session.execute(select(Role.id).where(Role.name == "viewer")).scalar_one()
    return UserRepository(session).create(
        username=name, email=f"{name}@example.test", password_hash=HASH, role_id=role_id
    )


def _issue(
    session: Session, user: User, label: str, family: uuid.UUID | None = None, **kw: object
) -> RefreshToken:
    return RefreshTokenRepository(session).insert(
        user_id=user.id,
        token_hash=h(label),
        family_id=family or uuid.uuid4(),
        expires_at=kw.pop("expires_at", LATER),  # type: ignore[arg-type]
        **kw,  # type: ignore[arg-type]
    )


def _rotate(session: Session, old: str, new: str, *, now: datetime = NOW) -> RotationResult:
    return RefreshTokenRepository(session).rotate(
        token_hash=h(old), new_token_hash=h(new), new_expires_at=now + timedelta(days=7), now=now
    )


# ---- insert / lookup -----------------------------------------------------------------------------


def test_insert_and_lookup_by_hash(db_session: Session) -> None:
    user = _user(db_session)
    token = _issue(db_session, user, "t1", user_agent="Mozilla/5.0")
    repo = RefreshTokenRepository(db_session)
    assert repo.get_by_hash(h("t1")) is token
    assert token.revoked_at is None and token.replaced_by is None and token.user_agent == "Mozilla/5.0"
    assert repo.get_by_hash(h("unknown")) is None


@pytest.mark.parametrize("bad", ["", "short", "A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n"])
def test_only_sha256_hex_digests_are_stored_or_looked_up(db_session: Session, bad: str) -> None:
    user = _user(db_session)
    repo = RefreshTokenRepository(db_session)
    with pytest.raises(ValueError) as exc:
        repo.insert(user_id=user.id, token_hash=bad, family_id=uuid.uuid4(), expires_at=LATER)
    assert bad not in str(exc.value) or bad == ""
    assert repo.get_by_hash(bad) is None


def test_naive_datetimes_are_rejected(db_session: Session) -> None:
    user = _user(db_session)
    repo = RefreshTokenRepository(db_session)
    naive = datetime(2026, 12, 22, 12, 0)
    with pytest.raises(ValueError):
        repo.insert(user_id=user.id, token_hash=h("x"), family_id=uuid.uuid4(), expires_at=naive)
    with pytest.raises(ValueError):
        repo.revoke(uuid.uuid4(), now=naive)
    with pytest.raises(ValueError):
        repo.revoke_family(uuid.uuid4(), now=naive)
    with pytest.raises(ValueError):
        repo.revoke_all_for_user(uuid.uuid4(), now=naive)


def test_a_duplicate_hash_is_rejected_and_the_session_survives(db_session: Session) -> None:
    user = _user(db_session)
    _issue(db_session, user, "dup")
    with pytest.raises(IntegrityError):
        _issue(db_session, user, "dup")
    assert _issue(db_session, user, "other").revoked_at is None


def test_user_agent_is_untrusted_and_bounded(db_session: Session) -> None:
    user = _user(db_session)
    assert _issue(db_session, user, "a", user_agent="x" * 5000).user_agent == "x" * 1024
    assert _issue(db_session, user, "b", user_agent="Agent\x00/1.0\r\nX-Evil: 1\x1b[31m").user_agent == (
        "Agent/1.0X-Evil: 1[31m"
    )
    assert _issue(db_session, user, "c", user_agent="bad\ud800surrogate").user_agent == "badsurrogate"
    assert _issue(db_session, user, "d", user_agent="  \x00\t ").user_agent is None
    assert _issue(db_session, user, "e", user_agent=None).user_agent is None
    assert sanitize_user_agent("é" * 2000) == "é" * 1024  # characters, not bytes
    stored = db_session.execute(select(func.max(func.char_length(RefreshToken.user_agent)))).scalar_one()
    assert stored == 1024


# ---- revocation ----------------------------------------------------------------------------------


def test_revoke_succeeds_once(db_session: Session) -> None:
    user = _user(db_session)
    token = _issue(db_session, user, "r1")
    repo = RefreshTokenRepository(db_session)
    assert repo.revoke(token.id, now=NOW) is True
    assert token.revoked_at == NOW  # the loaded object is kept in step
    assert repo.revoke(token.id, now=NOW + timedelta(hours=1)) is False
    assert token.revoked_at == NOW  # the first revocation time is kept
    assert repo.revoke(uuid.uuid4(), now=NOW) is False


def test_revoke_family_and_revoke_all_touch_only_active_tokens_of_the_right_owner(
    db_session: Session,
) -> None:
    alice, bob = _user(db_session, "alice"), _user(db_session, "bob")
    fam_a, fam_b = uuid.uuid4(), uuid.uuid4()
    a1, a2 = _issue(db_session, alice, "a1", fam_a), _issue(db_session, alice, "a2", fam_a)
    a3 = _issue(db_session, alice, "a3", fam_b)
    b1 = _issue(db_session, bob, "b1")
    repo = RefreshTokenRepository(db_session)
    assert repo.revoke(a1.id, now=NOW)
    assert repo.revoke_family(fam_a, now=NOW + timedelta(minutes=1)) == 1  # only a2 was still active
    assert a1.revoked_at == NOW and a2.revoked_at == NOW + timedelta(minutes=1)
    assert a3.revoked_at is None and b1.revoked_at is None
    assert repo.revoke_all_for_user(alice.id, now=NOW + timedelta(minutes=2)) == 1  # a3
    assert a3.revoked_at is not None and b1.revoked_at is None
    assert repo.revoke_all_for_user(alice.id, now=NOW) == 0
    assert repo.revoke_family(uuid.uuid4(), now=NOW) == 0


def test_tokens_cascade_when_the_user_is_deleted(db_session: Session) -> None:
    user = _user(db_session)
    _issue(db_session, user, "c1")
    _issue(db_session, user, "c2")
    db_session.delete(user)
    db_session.flush()
    db_session.expire_all()
    assert db_session.execute(select(func.count(RefreshToken.id))).scalar_one() == 0


# ---- rotation ------------------------------------------------------------------------------------


def test_rotation_revokes_the_old_token_and_links_the_successor(db_session: Session) -> None:
    user = _user(db_session)
    first = _issue(db_session, user, "t1")
    result = _rotate(db_session, "t1", "t2")
    assert result.status is RotationStatus.ROTATED
    second = result.new_token
    assert second is not None and second.token_hash == h("t2")
    assert (second.user_id, second.family_id, second.revoked_at) == (user.id, first.family_id, None)
    assert result.user_id == user.id and result.family_id == first.family_id
    assert first.revoked_at == NOW and first.replaced_by == second.id
    third = _rotate(db_session, "t2", "t3").new_token
    assert third is not None and second.replaced_by == third.id  # the chain continues


def test_reusing_a_rotated_token_is_reported_and_creates_nothing(db_session: Session) -> None:
    user = _user(db_session)
    first = _issue(db_session, user, "t1")
    assert _rotate(db_session, "t1", "t2").status is RotationStatus.ROTATED
    again = _rotate(db_session, "t1", "t2b", now=NOW + timedelta(minutes=1))
    assert again.status is RotationStatus.REUSED and again.new_token is None
    assert (again.user_id, again.family_id) == (user.id, first.family_id)  # BC-T7 can revoke the family
    assert RefreshTokenRepository(db_session).get_by_hash(h("t2b")) is None
    assert first.revoked_at == NOW  # the first revocation is untouched


def test_a_revoked_token_cannot_be_rotated(db_session: Session) -> None:
    user = _user(db_session)
    token = _issue(db_session, user, "t1")
    RefreshTokenRepository(db_session).revoke(token.id, now=NOW)
    assert _rotate(db_session, "t1", "t2").status is RotationStatus.REUSED


def test_unknown_and_expired_tokens_are_not_rotated(db_session: Session) -> None:
    user = _user(db_session)
    token = _issue(db_session, user, "old", expires_at=NOW + timedelta(hours=1))
    assert _rotate(db_session, "nope", "n2").status is RotationStatus.NOT_FOUND
    expired = _rotate(db_session, "old", "n3", now=NOW + timedelta(hours=1))  # expires_at == now: expired
    assert expired.status is RotationStatus.EXPIRED and expired.new_token is None
    assert token.revoked_at is None and RefreshTokenRepository(db_session).get_by_hash(h("n3")) is None


def test_rotation_argument_checks(db_session: Session) -> None:
    repo = RefreshTokenRepository(db_session)
    kwargs = {"new_expires_at": LATER, "now": NOW}
    with pytest.raises(ValueError):
        repo.rotate(token_hash=h("a"), new_token_hash=h("a"), **kwargs)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        repo.rotate(token_hash=h("a"), new_token_hash="bad", **kwargs)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        repo.rotate(token_hash=h("a"), new_token_hash=h("b"), new_expires_at=NOW, now=NOW)


# ---- all-or-nothing rotation (D-030): a failure undoes the whole rotation, even if the caller commits ----


def _snapshot(session: Session) -> dict[str, tuple[bool, bool]]:
    """token label -> (revoked?, has a successor?) for every row, read straight from the database."""
    session.expire_all()
    rows = session.execute(select(RefreshToken)).scalars().all()
    return {t.token_hash[:8]: (t.revoked_at is not None, t.replaced_by is not None) for t in rows}


def _failing_session_call(monkeypatch: pytest.MonkeyPatch, session: Session, where: str) -> None:
    """Make one step of rotate() raise: the ``replaced_by`` link UPDATE, or the refresh after the insert."""
    if where == "link":
        real_execute = session.execute

        def execute(statement: object, *args: object, **kwargs: object) -> object:
            if "replaced_by" in str(statement) and str(statement).lstrip().upper().startswith("UPDATE"):
                raise RuntimeError("simulated failure while linking replaced_by")
            return real_execute(statement, *args, **kwargs)  # type: ignore[call-overload]

        monkeypatch.setattr(session, "execute", execute)
    else:

        def refresh(*_: object, **__: object) -> None:
            raise RuntimeError("simulated failure after the successor insert")

        monkeypatch.setattr(session, "refresh", refresh)


def test_failed_successor_insert_rolls_back_the_claim_even_if_the_caller_commits(
    migrated_engine: Engine,
) -> None:
    with Session(migrated_engine) as setup:
        user = _user(setup, "atomic")
        _issue(setup, user, "old")
        _issue(setup, user, "other")  # its hash will collide with the successor's
        setup.commit()
        user_id = user.id
    with Session(migrated_engine) as session:
        bystander = RefreshTokenRepository(session).insert(  # uncommitted work of the caller
            user_id=user_id, token_hash=h("bystander"), family_id=uuid.uuid4(), expires_at=LATER
        )
        with pytest.raises(IntegrityError):
            _rotate(session, "old", "other")  # the successor hash already exists
        # the caller swallows the error and carries on, which used to commit a revocation without a successor
        assert session.in_transaction()  # rotate() did not roll back or close the caller's transaction
        same_session = _snapshot(session)
        session.commit()
        assert bystander.token_hash == h("bystander")
    assert same_session[h("old")[:8]] == (False, False)  # old token still active, no successor
    # a fresh database session sees the persisted state
    with Session(migrated_engine) as fresh:
        persisted = _snapshot(fresh)
        assert persisted == {
            h("old")[:8]: (False, False),
            h("other")[:8]: (False, False),
            h("bystander")[:8]: (False, False),  # the caller's own earlier work was kept and committed
        }
        assert RefreshTokenRepository(fresh).get_by_hash(h("old")).revoked_at is None  # type: ignore[union-attr]
        assert fresh.execute(select(func.count(RefreshToken.id))).scalar_one() == 3  # no successor added


@pytest.mark.parametrize("where", ["link", "refresh"])
def test_a_failure_after_the_claim_rolls_back_the_whole_rotation(
    migrated_engine: Engine, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    with Session(migrated_engine) as setup:
        _issue(setup, _user(setup, "atomic2"), "old")
        setup.commit()
    with Session(migrated_engine) as session:
        _failing_session_call(monkeypatch, session, where)
        with pytest.raises(RuntimeError, match="simulated failure"):
            _rotate(session, "old", "successor")
        monkeypatch.undo()  # the caller catches the error and commits what is left
        assert session.in_transaction()
        assert _snapshot(session) == {h("old")[:8]: (False, False)}
        session.commit()
    with Session(migrated_engine) as fresh:
        assert _snapshot(fresh) == {h("old")[:8]: (False, False)}
        old = RefreshTokenRepository(fresh).get_by_hash(h("old"))
        assert old is not None and old.revoked_at is None and old.replaced_by is None
        assert RefreshTokenRepository(fresh).get_by_hash(h("successor")) is None


def test_the_same_token_can_be_rotated_after_a_failed_attempt(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as setup:
        user = _user(setup, "retry")
        _issue(setup, user, "old")
        _issue(setup, user, "other")
        setup.commit()
    with Session(migrated_engine) as session:
        with pytest.raises(IntegrityError):
            _rotate(session, "old", "other")
        retry = _rotate(session, "old", "fresh-hash")  # same transaction, no rollback in between
        assert retry.status is RotationStatus.ROTATED and retry.new_token is not None
        session.commit()
    with Session(migrated_engine) as fresh:
        assert _snapshot(fresh)[h("old")[:8]] == (True, True)
        assert fresh.execute(select(func.count(RefreshToken.id))).scalar_one() == 3


def test_rotation_outcomes_without_a_failure_are_unchanged(db_session: Session) -> None:
    """The savepoint must not change the NOT_FOUND, REUSED, EXPIRED or ROTATED results or side effects."""
    user = _user(db_session, "same")
    _issue(db_session, user, "live")
    _issue(db_session, user, "short", expires_at=NOW + timedelta(minutes=5))
    assert _rotate(db_session, "missing", "n1").status is RotationStatus.NOT_FOUND
    assert _rotate(db_session, "short", "n2", now=NOW + timedelta(hours=1)).status is RotationStatus.EXPIRED
    assert _rotate(db_session, "live", "n3").status is RotationStatus.ROTATED
    assert _rotate(db_session, "live", "n4", now=NOW + timedelta(seconds=1)).status is RotationStatus.REUSED
    assert _snapshot(db_session) == {
        h("live")[:8]: (True, True),
        h("short")[:8]: (False, False),
        h("n3")[:8]: (False, False),
    }


# ---- concurrency on two independent connections --------------------------------------------------


def _seed(engine: Engine, name: str = "racer") -> None:
    with Session(engine) as s:
        _issue(s, _user(s, name), "t1")
        s.commit()


def _count(engine: Engine) -> int:
    with Session(engine) as s:
        return s.execute(select(func.count(RefreshToken.id))).scalar_one()


def test_a_second_connection_rotating_the_same_token_waits_then_loses(migrated_engine: Engine) -> None:
    _seed(migrated_engine)
    winner, loser = Session(migrated_engine), Session(migrated_engine)
    outcome: list[RotationResult] = []
    try:
        assert _rotate(winner, "t1", "winner").status is RotationStatus.ROTATED  # uncommitted, holds the lock

        def run_loser() -> None:
            outcome.append(_rotate(loser, "t1", "loser", now=NOW + timedelta(seconds=1)))

        thread = threading.Thread(target=run_loser)
        thread.start()
        time.sleep(0.7)
        assert thread.is_alive() and outcome == []  # blocked on the winner's row lock, not racing past it
        winner.commit()
        thread.join(15)
        assert not thread.is_alive()
        loser.rollback()
    finally:
        winner.close()
        loser.close()
    assert [r.status for r in outcome] == [RotationStatus.REUSED] and outcome[0].new_token is None
    with Session(migrated_engine) as s:
        repo = RefreshTokenRepository(s)
        assert repo.get_by_hash(h("winner")) is not None and repo.get_by_hash(h("loser")) is None
    assert _count(migrated_engine) == 2  # old + exactly one successor


def test_exactly_one_of_many_simultaneous_rotations_succeeds(migrated_engine: Engine) -> None:
    _seed(migrated_engine)
    workers = 8
    barrier = threading.Barrier(workers)
    results: list[RotationResult] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        try:
            with Session(migrated_engine) as s:  # each thread owns its own connection
                barrier.wait(10)
                result = _rotate(s, "t1", f"new-{i}", now=NOW + timedelta(seconds=i))
                s.commit() if result.status is RotationStatus.ROTATED else s.rollback()
                with lock:
                    results.append(result)
        except BaseException as exc:  # pragma: no cover - surfaced below
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == [] and len(results) == workers
    statuses = sorted(r.status.value for r in results)
    assert statuses == ["reused"] * (workers - 1) + ["rotated"]
    assert _count(migrated_engine) == 2


def test_two_connections_revoking_the_same_token_cannot_both_win(migrated_engine: Engine) -> None:
    with Session(migrated_engine) as s:
        token_id = _issue(s, _user(s, "dual"), "t1").id
        s.commit()
    barrier, wins, errors = threading.Barrier(2), [], []

    def worker(offset: int) -> None:
        try:
            with Session(migrated_engine) as s:
                barrier.wait(10)
                won = RefreshTokenRepository(s).revoke(token_id, now=NOW + timedelta(seconds=offset))
                s.commit()
                wins.append(won)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == [] and sorted(wins) == [False, True]
