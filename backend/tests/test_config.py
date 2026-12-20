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


def test_auth_defaults_are_conservative_and_http_safe() -> None:
    s = _settings()
    assert s.cookie_secure is False  # plain HTTP is the only verified deployment (D-024)
    assert (s.access_token_minutes, s.refresh_token_days) == (15, 7)
    assert (s.login_max_failures, s.login_lock_minutes) == (5, 15)
    assert s.auth_rate_limit == "5/minute"
    assert s.password_min_length == 12
    assert s.export_max_rows == 50_000
    assert s.trusted_proxy_cidrs == []


@pytest.mark.parametrize("environment", ["development", "test", "production"])
def test_cookie_secure_defaults_to_false_in_every_environment(environment: str) -> None:
    assert _settings(environment=environment).cookie_secure is False


def test_cookie_secure_can_be_enabled_explicitly() -> None:
    assert _settings(environment="production", cookie_secure=True).cookie_secure is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("access_token_minutes", 0),
        ("access_token_minutes", 61),
        ("refresh_token_days", 31),
        ("password_min_length", 11),
        ("login_max_failures", 2),
        ("export_max_rows", 0),
        ("max_json_body_bytes", 10),
    ],
)
def test_out_of_range_auth_settings_are_rejected(field: str, value: int) -> None:
    with pytest.raises(ValidationError):
        _settings(**{field: value})


@pytest.mark.parametrize(
    "value",
    [
        "5",
        "5/minutes",
        "0/minute",
        "abc",
        "5/ minute",
        "5/minute;x",
        "5/minute\n",
        "\n5/minute",
        " 5/minute",
        "5/minute ",
        "1000000/minute",
    ],
)
def test_malformed_rate_limit_is_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        _settings(auth_rate_limit=value)


@pytest.mark.parametrize("value", ["10/second", "100/hour", "1/day", "5/minute"])
def test_valid_rate_limit_is_accepted(value: str) -> None:
    assert _settings(auth_rate_limit=value).auth_rate_limit == value


def test_trusted_proxy_cidrs_valid_networks_are_accepted() -> None:
    s = _settings(trusted_proxy_cidrs="10.0.0.0/8, 172.18.0.0/16, 172.18.0.5, fd00::/16, fd12:3456::/32, ::1")
    assert s.trusted_proxy_cidrs == [
        "10.0.0.0/8",
        "172.18.0.0/16",
        "172.18.0.5/32",
        "fd00::/16",
        "fd12:3456::/32",
        "::1/128",
    ]


def test_trusted_proxy_cidrs_empty_means_trust_none() -> None:
    assert _settings(trusted_proxy_cidrs="").trusted_proxy_cidrs == []
    assert _settings(trusted_proxy_cidrs=" , ").trusted_proxy_cidrs == []


@pytest.mark.parametrize("value", ["10.0.0.5/8", "172.18.0.1/16", "fd00::1/16", "172.18.0.5/24"])
def test_trusted_proxy_cidrs_reject_host_bits_instead_of_normalising(value: str) -> None:
    with pytest.raises(ValidationError):
        _settings(trusted_proxy_cidrs=value)


@pytest.mark.parametrize("value", ["not-an-ip", "10.0.0.0/33", "fd00::/129", "10.0.0.0/", "10.0.0/8"])
def test_trusted_proxy_cidrs_reject_invalid_syntax(value: str) -> None:
    with pytest.raises(ValidationError):
        _settings(trusted_proxy_cidrs=value)


@pytest.mark.parametrize(
    "value", ["0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/7", "::/8", "fd00::/15", "8000::/1"]
)
def test_trusted_proxy_cidrs_reject_overly_broad_networks(value: str) -> None:
    with pytest.raises(ValidationError):
        _settings(trusted_proxy_cidrs=value)


def test_one_bad_entry_rejects_the_whole_list() -> None:
    with pytest.raises(ValidationError):
        _settings(trusted_proxy_cidrs="172.18.0.0/16, 0.0.0.0/0")
