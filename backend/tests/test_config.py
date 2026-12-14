import pytest
from app.core.config import Settings
from ns_testsupport import TEST_SECRET
from pydantic import ValidationError


def _settings(**kw: object) -> Settings:
    base: dict[str, object] = {"database_url": "postgresql://u@localhost/db", "secret_key": TEST_SECRET}
    base.update(kw)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


def test_missing_required_settings_fail_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(ValidationError) as exc:
        Settings(_env_file=None)  # type: ignore[call-arg]
    missing = {err["loc"][0] for err in exc.value.errors()}
    assert {"database_url", "secret_key"} <= missing


def test_short_secret_rejected() -> None:
    with pytest.raises(ValidationError):
        _settings(secret_key="short")


@pytest.mark.parametrize("secret", ["changeme" * 6, "please-REPLACE-" + "x" * 30, "a-secret-" + "y" * 30])
def test_placeholder_secret_rejected(secret: str) -> None:
    with pytest.raises(ValidationError):
        _settings(secret_key=secret)


def test_wildcard_cors_rejected() -> None:
    with pytest.raises(ValidationError):
        _settings(cors_origins="*")


def test_cors_origins_parsed_from_csv() -> None:
    s = _settings(cors_origins="http://a.example, http://b.example")
    assert s.cors_origins == ["http://a.example", "http://b.example"]


def test_live_capture_disabled_by_default() -> None:
    assert _settings().live_capture_enabled is False


def test_docs_default_off_in_production_on_elsewhere() -> None:
    assert _settings(environment="production").api_docs_enabled is False
    assert _settings(environment="development").api_docs_enabled is True
    assert _settings(environment="production", docs_enabled=True).api_docs_enabled is True
