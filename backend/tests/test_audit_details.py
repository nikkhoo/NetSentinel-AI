"""sanitize_details: recursive scrubbing, JSON safety, deterministic 4 KiB cap (BC-T5). No database needed."""

from __future__ import annotations

import copy
import json
import uuid
from datetime import UTC, datetime
from enum import Enum

import pytest
from app.services.audit import MAX_DETAILS_BYTES, REDACTED, is_secret_key, sanitize_details

SECRET = "hunter2-very-secret"


def _size(value: object) -> int:
    return len(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())


@pytest.mark.parametrize(
    "key",
    [
        "password", "Password", "PASSWORD", "new_password", "passwordHash", "old-password", "passwd",
        "token", "access_token", "refreshToken", "X-Auth-Token", "id_token", "csrf.token",
        "secret", "client_secret", "SECRET_KEY", "Authorization", "Proxy-Authorization",
        "authorization_header",
        "api_key", "apiKey", "private_key", "credentials", "cookie", "Set-Cookie",
    ],
)  # fmt: skip
def test_secret_key_variants_are_redacted(key: str) -> None:
    assert is_secret_key(key)
    assert sanitize_details({key: SECRET, "keep": "ok"}) == {key: REDACTED, "keep": "ok"}


@pytest.mark.parametrize("key", ["username", "reason", "status", "count", "ip", "resource"])
def test_ordinary_keys_are_kept(key: str) -> None:
    assert sanitize_details({key: "v"}) == {key: "v"}


def test_scrubbing_is_recursive_through_dicts_lists_tuples_and_sets() -> None:
    details = {
        "outer": {"inner": {"password": SECRET, "name": "n"}},
        "items": [{"token": SECRET}, [{"deep": {"Authorization": SECRET}}], "plain"],
        "pair": ({"secret": SECRET},),
        "unique": {("x")},
        "mixed": [1, None, True, {"api_key": SECRET}],
    }
    result = sanitize_details(details)
    assert result is not None
    assert SECRET not in json.dumps(result)
    assert result["outer"]["inner"] == {"password": REDACTED, "name": "n"}
    assert result["items"][0] == {"token": REDACTED}
    assert result["items"][1] == [{"deep": {"Authorization": REDACTED}}]
    assert result["pair"] == [{"secret": REDACTED}]
    assert result["mixed"][3] == {"api_key": REDACTED}


def test_a_secret_key_redacts_a_whole_nested_value() -> None:
    assert sanitize_details({"credentials": {"user": "a", "pw": SECRET}}) == {"credentials": REDACTED}


@pytest.mark.parametrize(
    "value",
    [
        "Bearer abc.def.ghi",
        "basic dXNlcjpwYXNz",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2ln",
        "failed for $argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
    ],
)
def test_secret_looking_values_are_redacted_under_innocent_keys(value: str) -> None:
    assert sanitize_details({"note": value, "list": [value]}) == {"note": REDACTED, "list": [REDACTED]}


def test_input_is_not_mutated() -> None:
    details = {"a": {"password": SECRET}, "b": [{"token": SECRET}], "c": "x" * 10_000}
    before = copy.deepcopy(details)
    sanitize_details(details)
    assert details == before


class _Color(Enum):
    RED = "red"


class _Evil:
    def __repr__(self) -> str:
        return f"<Evil password={SECRET}>"


def test_output_is_always_json_serialisable_and_never_reprs_objects() -> None:
    uid = uuid.uuid4()
    when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    result = sanitize_details(
        {
            "uuid": uid, "when": when, "color": _Color.RED, "blob": b"abc", "evil": _Evil(),
            "nan": float("nan"), "inf": float("inf"), "n": 3, "f": 1.5, 5: "int key", "nul": "a\x00b\ud800c",
        }
    )  # fmt: skip
    assert result is not None
    text = json.dumps(result, allow_nan=False)
    assert SECRET not in text
    assert result["uuid"] == str(uid) and result["when"] == when.isoformat() and result["color"] == "red"
    assert result["blob"] == "[3 bytes]" and result["evil"] == "<_Evil>"
    assert result["nan"] == "nan" and result["inf"] == "inf" and result["5"] == "int key"
    assert result["nul"] == "abc"
    json.dumps(result).encode("utf-8")  # no lone surrogate left


def test_self_referencing_and_deep_structures_terminate() -> None:
    loop: dict[str, object] = {}
    loop["self"] = loop
    deep: object = "bottom"
    for _ in range(500):
        deep = {"d": deep}
    for payload in (loop, {"deep": deep}):
        result = sanitize_details(payload)
        assert result is not None and _size(result) <= MAX_DETAILS_BYTES
        assert "[max depth]" in json.dumps(result)


def test_none_and_non_dict_details() -> None:
    assert sanitize_details(None) is None
    assert sanitize_details({}) == {}
    assert sanitize_details("just text") == {"value": "just text"}
    assert sanitize_details([1, {"password": SECRET}]) == {"value": [1, {"password": REDACTED}]}


def test_single_strings_are_capped_at_2048_characters_with_an_ellipsis() -> None:
    result = sanitize_details({"s": "x" * 100_000})
    assert result == {"s": "x" * 2048 + "…"}


def test_big_containers_are_capped() -> None:
    result = sanitize_details({"rows": list(range(1000))})
    assert result is not None and len(result["rows"]) == 101 and result["rows"][-1] == "[+900 more]"


# ---- the 4 KiB limit ---------------------------------------------------------------------------------


def _padded(total_bytes: int) -> dict[str, str]:
    base = _size({"k": ""})
    return {"k": "a" * (total_bytes - base)}


def test_the_limit_is_exact_at_4096_and_4097_bytes() -> None:
    # strings are capped at 2048 chars, so build the boundary out of several keys
    def build(total: int) -> dict[str, str]:
        out = {f"k{i}": "a" * 1000 for i in range(3)}
        gap = total - _size(out) - len(',"z":""')
        out["z"] = "a" * gap
        assert _size(out) == total
        return out

    exact = build(MAX_DETAILS_BYTES)
    assert sanitize_details(exact) == exact  # untouched, no marker
    over = sanitize_details(build(MAX_DETAILS_BYTES + 1))
    assert over is not None and over["_truncated"] is True
    assert over["_original_bytes"] == MAX_DETAILS_BYTES + 1
    assert _size(over) <= MAX_DETAILS_BYTES


@pytest.mark.parametrize(
    "payload",
    [
        {"big": ["x" * 2000] * 5},
        {"emoji": "😀" * 5000, "cjk": "漢" * 5000},
        {f"key{i:03d}": "v" * 200 for i in range(100)},
        {f"key{i:03d}": {"nested": ["v" * 300] * 5} for i in range(60)},
        {f"{i:02d}" + "k" * 62: "y" * 900 for i in range(60)},
        {f"{'é' * 60}{i}": i for i in range(100)},
        {"list": [{"a": "b" * 100} for _ in range(500)]},
    ],
)
def test_result_never_exceeds_4096_bytes_and_is_valid_json(payload: dict[str, object]) -> None:
    result = sanitize_details(payload)
    assert result is not None
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert len(encoded) <= MAX_DETAILS_BYTES
    assert json.loads(encoded) == result  # round-trips: valid JSON, nothing cut mid-structure
    assert result["_truncated"] is True and result["_original_bytes"] > MAX_DETAILS_BYTES
    # JSONB-safe: the strict encoder accepts it
    json.dumps(result, allow_nan=False)


def test_truncation_shortens_strings_first_and_keeps_all_keys_when_that_is_enough() -> None:
    result = sanitize_details({"a": "x" * 2000, "b": "y" * 2000, "c": "z", "d": "w" * 100})
    assert result is not None
    assert set(result) == {"a", "b", "c", "d", "_truncated", "_original_bytes"}
    assert result["a"].endswith("…") and len(result["a"]) == 257 and result["c"] == "z"


def test_truncation_drops_whole_keys_in_sorted_order_and_names_them() -> None:
    payload = {f"key{i:03d}": "v" * 200 for i in range(100)}
    result = sanitize_details(payload)
    assert result is not None
    kept = sorted(k for k in result if k.startswith("key"))
    assert kept == [f"key{i:03d}" for i in range(len(kept))]  # a sorted prefix: nothing arbitrary
    assert 0 < len(kept) < 100
    assert "_dropped_keys" in result
    assert all(result[k] == "v" * 200 for k in kept)  # surviving values are whole, not cut
    assert len(kept) + len([k for k in result["_dropped_keys"] if not k.startswith("+")]) <= 100


def test_truncation_is_deterministic_regardless_of_key_order() -> None:
    items = [(f"k{i:02d}", "v" * 150) for i in range(60)]
    forward = sanitize_details(dict(items))
    backward = sanitize_details(dict(reversed(items)))
    assert forward == backward
    assert json.dumps(forward, sort_keys=True) == json.dumps(backward, sort_keys=True)
    assert sanitize_details(dict(items)) == forward


def test_caller_cannot_forge_or_hide_truncation_markers() -> None:
    forged = sanitize_details({"_truncated": False, "_original_bytes": 1, "_dropped_keys": ["x"], "a": 1})
    assert forged == {"a": 1}  # small and honest: caller-supplied markers are removed
    big = sanitize_details({"_truncated": False, "a": "x" * 100_000, "b": "y" * 100_000})
    assert big is not None and big["_truncated"] is True


def test_secrets_never_survive_truncation_either() -> None:
    result = sanitize_details({"password": SECRET, "blob": "x" * 50_000, "nested": {"token": SECRET}})
    assert result is not None and SECRET not in json.dumps(result)


# ---- secrets inside key names (review of PR #9) ------------------------------------------------------

_BEARER = "Bearer abcDEF123456.part"
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"
_ARGON = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g"
_UNSAFE_KEYS = {
    "bearer": (f"Authorization: {_BEARER}", "abcDEF123456"),
    "jwt": (f"session {_JWT}", "eyJhbGciOiJIUzI1NiJ9"),
    "argon": (f"hash={_ARGON}", "c2FsdHNhbHQ"),
    "basic": ("Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNz"),
}


@pytest.mark.parametrize("name", list(_UNSAFE_KEYS))
def test_credentials_in_key_names_never_reach_the_output(name: str) -> None:
    key, fragment = _UNSAFE_KEYS[name]
    result = sanitize_details({key: "v", "nested": {key: [{key: "w"}]}, "ok": 1})
    assert result is not None
    text = json.dumps(result, ensure_ascii=False)
    assert fragment not in text and key not in text
    assert result["[REDACTED_KEY]"] == "v" or result["[REDACTED_KEY]"] == REDACTED
    assert result["ok"] == 1


def test_a_secret_in_a_key_cut_by_the_key_cap_is_still_detected() -> None:
    key = "x" * 60 + _BEARER  # the 64-character cap would otherwise cut the credential in half
    result = sanitize_details({key: 1})
    assert result == {"[REDACTED_KEY]": 1}


def test_unsafe_keys_inside_lists_tuples_and_sets_are_sanitised() -> None:
    key = f"Authorization: {_BEARER}"
    result = sanitize_details({"l": [{key: 1}], "t": ({key: 2},)})
    assert "abcDEF123456" not in json.dumps(result)


def test_key_collisions_get_stable_suffixes_and_do_not_lose_data() -> None:
    keys = [f"a{_BEARER}", f"b{_BEARER}", f"c{_JWT}"]
    forward = sanitize_details({k: i for i, k in enumerate(keys)})
    backward = sanitize_details({k: i for i, k in reversed(list(enumerate(keys)))})
    assert forward == backward
    assert forward is not None
    assert sorted(forward) == ["[REDACTED_KEY]", "[REDACTED_KEY]#2", "[REDACTED_KEY]#3"]
    assert sorted(forward.values()) == [0, 1, 2]


def test_values_stay_attached_to_the_same_keys_across_orderings() -> None:
    a = sanitize_details({f"x{_BEARER}": "first", f"y{_BEARER}": "second"})
    b = sanitize_details({f"y{_BEARER}": "second", f"x{_BEARER}": "first"})
    assert a == b == {"[REDACTED_KEY]": "first", "[REDACTED_KEY]#2": "second"}


def test_capped_key_collisions_no_longer_overwrite_each_other() -> None:
    result = sanitize_details({"k" * 64 + "1": "one", "k" * 64 + "2": "two"})
    assert result == {"k" * 64: "one", "k" * 64 + "#2": "two"}


def test_a_suffixed_name_never_collides_with_a_real_key() -> None:
    result = sanitize_details({f"a{_BEARER}": 1, f"b{_BEARER}": 2, "[REDACTED_KEY]#2": 3})
    assert result is not None and sorted(result.values()) == [1, 2, 3] and len(result) == 3


def test_unsafe_keys_are_absent_after_truncation_including_dropped_keys() -> None:
    payload: dict[str, object] = {f"k{i:03d}{_BEARER}{i}": "v" * 200 for i in range(40)}
    payload.update({f"z{i:03d}{_JWT}": "v" * 200 for i in range(40)})
    payload.update({f"zz{i:03d}{_ARGON}": "v" * 200 for i in range(40)})
    payload["Authorization"] = "x"
    result = sanitize_details(payload)
    assert result is not None and result["_truncated"] is True
    text = json.dumps(result, ensure_ascii=False)
    for fragment in ("abcDEF123456", "eyJhbGciOiJIUzI1NiJ9", "c2FsdHNhbHQ", "$argon2"):
        assert fragment not in text
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert len(encoded) <= MAX_DETAILS_BYTES and json.loads(encoded) == result
    assert all(k.startswith(("[REDACTED_KEY]", "_", "Authorization")) for k in result)
    assert sanitize_details(payload) == result  # deterministic


def test_dropped_keys_metadata_only_names_safe_keys() -> None:
    payload = {f"ok{i:03d}": "v" * 200 for i in range(100)}
    payload[f"zzz {_BEARER}"] = "v" * 200
    result = sanitize_details(payload)
    assert result is not None and "_dropped_keys" in result
    assert "abcDEF123456" not in json.dumps(result)
    assert "[REDACTED_KEY]" in result["_dropped_keys"] or "[REDACTED_KEY]" in result


@pytest.mark.parametrize(
    "text",
    [f"Authorization: {_BEARER}", f"x {_JWT} y", f"{_ARGON}", "call basic dXNlcjpwYXNzd29yZA== now"],
)
def test_secret_spans_are_found_anywhere_in_a_string_value(text: str) -> None:
    assert sanitize_details({"note": text}) == {"note": REDACTED}


# ---- collision order for distinct keys with the same str() (second review of PR #9) -----------------


def test_int_and_str_keys_with_the_same_text_are_order_independent() -> None:
    forward = sanitize_details({1: "integer", "1": "string"})
    backward = sanitize_details({"1": "string", 1: "integer"})
    assert forward == backward
    assert forward is not None
    assert sorted(forward) == ["1", "1#2"]  # unique output keys, stable suffix
    assert sorted(forward.values()) == ["integer", "string"]  # each value exactly once
    assert forward == {"1": "integer", "1#2": "string"}  # int sorts before str by type name, always


@pytest.mark.parametrize(
    "keys",
    [
        (None, "None"),
        (True, "True"),
        (2.5, "2.5"),
        (uuid.UUID(int=7), str(uuid.UUID(int=7))),
        (b"x", "b'x'"),
        (_Color.RED, str(_Color.RED)),
        (1, "1", "1\x00"),
    ],
)
def test_distinct_keys_with_equal_text_keep_every_value_in_any_order(keys: tuple[object, ...]) -> None:
    import itertools

    outputs = []
    for order in itertools.permutations(range(len(keys))):
        outputs.append(sanitize_details({keys[i]: f"v{i}" for i in order}))
    assert all(o == outputs[0] for o in outputs)
    assert outputs[0] is not None
    assert sorted(outputs[0].values()) == sorted(f"v{i}" for i in range(len(keys)))
    assert len(outputs[0]) == len(keys)


def test_equal_text_keys_with_different_nested_values_stay_attached_to_their_type() -> None:
    a = sanitize_details({1: {"n": 1}, "1": {"n": 2}})
    b = sanitize_details({"1": {"n": 2}, 1: {"n": 1}})
    assert a == b == {"1": {"n": 1}, "1#2": {"n": 2}}


def test_equal_text_keys_of_one_type_are_ordered_by_their_sanitised_value() -> None:
    class Key:
        def __str__(self) -> str:
            return "same"

        def __repr__(self) -> str:
            return f"Key(password={SECRET})"

    one, two = Key(), Key()
    a = sanitize_details({one: "a", two: "b"})
    b = sanitize_details({two: "b", one: "a"})
    assert a == b == {"same": "a", "same#2": "b"}
    assert SECRET not in json.dumps(a)


def test_equal_text_secret_keys_are_still_redacted_and_ordered() -> None:
    a = sanitize_details({1: "x", "1": "y", "password": SECRET, f"Bearer {SECRET}": "z"})
    b = sanitize_details({f"Bearer {SECRET}": "z", "password": SECRET, "1": "y", 1: "x"})
    assert a == b and a is not None and SECRET not in json.dumps(a)
