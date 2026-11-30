from __future__ import annotations

import json
import os
import subprocess
import sys
from binascii import unhexlify
from io import BytesIO
from pathlib import Path

import pytest

import cbor2
import cbor2._decoder


def test_strict_entry_points_are_pure_python() -> None:
    """The strict entry points must never resolve to the C implementation."""
    assert cbor2.strict_load is cbor2._decoder.strict_load
    assert cbor2.strict_loads is cbor2._decoder.strict_loads
    assert cbor2.StrictCBORDecoder is cbor2._decoder.StrictCBORDecoder
    assert cbor2.StrictDecodeConfig is cbor2._decoder.StrictDecodeConfig


def test_strict_loads_accepts_unambiguous_data() -> None:
    assert cbor2.strict_loads(unhexlify("a26161016162820203")) == {
        "a": 1,
        "b": [2, 3],
    }
    assert cbor2.strict_loads(unhexlify("bf616101616202ff")) == {"a": 1, "b": 2}
    assert cbor2.strict_loads(unhexlify("a20101616102")) == {1: 1, "a": 2}


def test_strict_loads_allows_nan_as_value() -> None:
    value = cbor2.strict_loads(unhexlify("a16161f97e00"))
    assert value.keys() == {"a"}
    assert value["a"] != value["a"]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("a201010102", id="duplicate-raw"),
        pytest.param("bf01010102ff", id="duplicate-indefinite"),
        pytest.param("a16161a201010102", id="duplicate-nested"),
        pytest.param("a20101180102", id="duplicate-respelled-int"),
        pytest.param("a20101f502", id="duplicate-int-bool"),
        pytest.param("a20101f93c0002", id="duplicate-int-float"),
        pytest.param("a20001f9800002", id="duplicate-zero-negative-zero"),
        pytest.param("a26161017f6161ff02", id="duplicate-definite-indefinite-text"),
        pytest.param("a24161015f4161ff02", id="duplicate-definite-indefinite-bytes"),
        pytest.param("a28101019f01ff02", id="duplicate-definite-indefinite-array"),
        pytest.param("a181010102", id="duplicate-array-key"),
    ],
)
def test_strict_loads_rejects_duplicate_keys(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError):
        cbor2.strict_loads(unhexlify(payload))


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("a1f97e0001", id="nan-float16"),
        pytest.param("a1fa7fc0000001", id="nan-float32"),
        pytest.param("a1fb7ff800000000000001", id="nan-float64"),
        pytest.param("a181f97e0001", id="nan-in-array-key"),
        pytest.param("a1a16161f97e0001", id="nan-in-map-key"),
    ],
)
def test_strict_loads_rejects_unstable_keys(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="NaN|unstable"):
        cbor2.strict_loads(unhexlify(payload))


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("d81c81d81d00", id="shareable-tag"),
        pytest.param("d81d00", id="sharedref-tag"),
        pytest.param("d81ca100d81d00", id="cyclic-map"),
    ],
)
def test_strict_loads_rejects_shared_value_references(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="shared value"):
        cbor2.strict_loads(unhexlify(payload))


@pytest.mark.parametrize(
    "payload, kwargs",
    [
        pytest.param("81818101", {"max_depth": 2}, id="arrays"),
        pytest.param("a16161a16162a1616301", {"max_depth": 2}, id="maps"),
        pytest.param("d82ad82ad82a01", {"max_depth": 2}, id="tags"),
    ],
)
def test_strict_loads_rejects_excessive_depth(payload: str, kwargs: dict) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="recursion depth"):
        cbor2.strict_loads(unhexlify(payload), **kwargs)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("83010203", id="array"),
        pytest.param("9f010203ff", id="indefinite-array"),
        pytest.param("a3010102020303", id="map"),
        pytest.param("bf010102020303ff", id="indefinite-map"),
        pytest.param("7f606060ff", id="indefinite-text-chunks"),
        pytest.param("5f404040ff", id="indefinite-bytes-chunks"),
        pytest.param("9b000000000000000a", id="large-declared-array"),
        pytest.param("bb000000000000000a", id="large-declared-map"),
    ],
)
def test_strict_loads_rejects_excessive_container_items(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="item limit"):
        cbor2.strict_loads(unhexlify(payload), max_container_items=2)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("826361626363646567", id="text"),
        pytest.param("824361626343646567", id="bytes"),
        pytest.param("7f6361626363646566ff", id="indefinite-text"),
        pytest.param("5f4361626343646566ff", id="indefinite-bytes"),
        pytest.param("5b7fffffffffffffff", id="large-declared-bytes"),
        pytest.param("7b7fffffffffffffff", id="large-declared-text"),
    ],
)
def test_strict_loads_rejects_excessive_string_bytes(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="string byte limit"):
        cbor2.strict_loads(unhexlify(payload), max_string_bytes=5)


def test_strict_loads_checks_string_budget_before_allocation() -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="string byte limit"):
        cbor2.strict_loads(unhexlify("5b7fffffffffffffff"), max_string_bytes=100)

    with pytest.raises(cbor2.CBORDecodeValueError, match="string byte limit"):
        cbor2.strict_loads(unhexlify("7b7fffffffffffffff"), max_string_bytes=100)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("a201", id="map-truncated"),
        pytest.param("636162", id="text-truncated"),
        pytest.param("5a000000056162", id="bytes-truncated"),
        pytest.param("9b0000000000000003", id="array-truncated"),
    ],
)
def test_strict_loads_rejects_truncated_stream(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeEOF):
        cbor2.strict_loads(unhexlify(payload))


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("0102", id="second-integer"),
        pytest.param("01a0", id="second-map"),
        pytest.param("6101ff", id="second-break"),
    ],
)
def test_strict_loads_rejects_trailing_data(payload: str) -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="trailing data"):
        cbor2.strict_loads(unhexlify(payload))


def test_strict_loads_can_allow_trailing_data_explicitly() -> None:
    assert cbor2.strict_loads(unhexlify("0102"), allow_trailing=True) == 1


def test_legacy_loads_ignores_trailing_data() -> None:
    assert cbor2.loads(unhexlify("0102")) == 1


def test_legacy_load_leaves_trailing_data_unread() -> None:
    stream = BytesIO(unhexlify("0102"))
    assert cbor2.load(stream) == 1
    assert stream.tell() == 1
    assert stream.read() == unhexlify("02")


def test_strict_load_rejects_trailing_data() -> None:
    with pytest.raises(cbor2.CBORDecodeValueError, match="trailing data"):
        cbor2.strict_load(BytesIO(unhexlify("0102")))


def test_strict_load_can_leave_trailing_data_unread() -> None:
    stream = BytesIO(unhexlify("0102"))
    assert cbor2.strict_load(stream, allow_trailing=True) == 1
    assert stream.tell() == 1


def test_strict_decode_config() -> None:
    config = cbor2.StrictDecodeConfig(max_depth=1)
    with pytest.raises(cbor2.CBORDecodeValueError, match="recursion depth"):
        cbor2.strict_loads(unhexlify("818101"), config=config)

    config = cbor2.StrictDecodeConfig(max_total_string_bytes=2)
    with pytest.raises(cbor2.CBORDecodeValueError, match="string byte limit"):
        cbor2.strict_loads(unhexlify("63616263"), config=config)

    config = cbor2.StrictDecodeConfig(max_items=1)
    with pytest.raises(cbor2.CBORDecodeValueError, match="item limit"):
        cbor2.strict_loads(unhexlify("820102"), config=config)


@pytest.mark.parametrize("value", [-1, True, 1.5])
def test_strict_decode_config_rejects_invalid_limits(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        cbor2.StrictDecodeConfig(max_depth=value)  # type: ignore[arg-type]


def test_object_hook_not_called_for_duplicate_map() -> None:
    calls = []

    def object_hook(decoder: cbor2.CBORDecoder, value: dict) -> dict:
        calls.append(value)
        return value

    with pytest.raises(cbor2.CBORDecodeValueError):
        cbor2.strict_loads(unhexlify("a201010102"), object_hook=object_hook)

    assert calls == []


def test_tag_hook_not_called_when_container_is_rejected() -> None:
    calls = []

    def tag_hook(decoder: cbor2.CBORDecoder, tag: cbor2.CBORTag) -> object:
        calls.append(tag)
        return tag.value

    with pytest.raises(cbor2.CBORDecodeValueError):
        cbor2.strict_loads(unhexlify("d82aa201010102"), tag_hook=tag_hook)

    assert calls == []


def test_decode_from_bytes_reentry_shares_budget() -> None:
    payload = unhexlify("d82a4463616263")

    def tag_hook(decoder: cbor2.CBORDecoder, tag: cbor2.CBORTag) -> object:
        return decoder.decode_from_bytes(tag.value)

    with pytest.raises(cbor2.CBORDecodeValueError, match="string byte limit"):
        cbor2.strict_loads(payload, tag_hook=tag_hook, max_string_bytes=6)

    assert cbor2.strict_loads(payload, tag_hook=tag_hook, max_string_bytes=7) == "abc"


def test_object_hook_decode_from_bytes_reentry_shares_budget() -> None:
    payload = unhexlify("a161614463616263")

    def object_hook(decoder: cbor2.CBORDecoder, value: dict) -> dict:
        decoder.decode_from_bytes(value["a"])
        return value

    with pytest.raises(cbor2.CBORDecodeValueError, match="string byte limit"):
        cbor2.strict_loads(payload, object_hook=object_hook, max_string_bytes=6)

    assert cbor2.strict_loads(payload, object_hook=object_hook, max_string_bytes=8) == {
        "a": unhexlify("63616263")
    }


def test_callbacks_not_retried_after_reentry_failure() -> None:
    calls = []

    def tag_hook(decoder: cbor2.CBORDecoder, tag: cbor2.CBORTag) -> object:
        calls.append("hook")
        try:
            decoder.decode_from_bytes(tag.value)
        except cbor2.CBORDecodeValueError:
            calls.append("first-failed")

        return decoder.decode_from_bytes(tag.value)

    with pytest.raises(cbor2.CBORDecodeValueError, match="unusable"):
        cbor2.strict_loads(
            unhexlify("d82a4463616263"), tag_hook=tag_hook, max_string_bytes=6
        )

    assert calls == ["hook", "first-failed"]


def test_decode_from_bytes_rejects_trailing_data_in_strict_mode() -> None:
    def tag_hook(decoder: cbor2.CBORDecoder, tag: cbor2.CBORTag) -> object:
        return decoder.decode_from_bytes(tag.value)

    with pytest.raises(cbor2.CBORDecodeValueError, match="trailing data"):
        cbor2.strict_loads(unhexlify("d82a420102"), tag_hook=tag_hook)


_ENV_SCRIPT = r"""
import json
import os
import sys
import types

fake_c = os.environ.get("FAKE_C") == "1"
block_c = os.environ.get("BLOCK_C") == "1"

if block_c:
    class BlockC:
        def find_spec(self, fullname, path=None, target=None):
            if fullname == "_cbor2":
                raise ModuleNotFoundError("No module named '_cbor2'")

    sys.meta_path.insert(0, BlockC())

if fake_c:
    m = types.ModuleType("_cbor2")

    class PermissiveMeta(type):
        def __getattr__(cls, name):
            return lambda *args, **kwargs: None

    class Encoder(metaclass=PermissiveMeta):
        pass

    class Tag:
        def __init__(self, tag, value):
            self.tag = tag
            self.value = value

        def __eq__(self, other):
            return isinstance(other, Tag) and (self.tag, self.value) == (
                other.tag,
                other.value,
            )

        def __hash__(self):
            return hash((self.tag, self.value))

    class SimpleValue(int):
        pass

    class Undefined:
        def __repr__(self):
            return "undefined"

        def __bool__(self):
            return False

    class CBORError(Exception):
        pass

    class CBORDecodeError(CBORError):
        pass

    class CBORDecodeValueError(CBORDecodeError, ValueError):
        pass

    class CBORDecodeEOF(CBORDecodeError, EOFError):
        pass

    def c_load(*args, **kwargs):
        raise AssertionError("C load() was called")

    def c_loads(*args, **kwargs):
        raise AssertionError("C loads() was called")

    m.CBORTag = Tag
    m.CBORSimpleValue = SimpleValue
    m.undefined = Undefined()
    m.break_marker = object()
    m.CBOREncoder = Encoder
    m.CBORDecoder = object
    m.CBORError = CBORError
    m.CBORDecodeError = CBORDecodeError
    m.CBORDecodeValueError = CBORDecodeValueError
    m.CBORDecodeEOF = CBORDecodeEOF
    m.load = c_load
    m.loads = c_loads
    m.__all__ = [
        "CBORTag",
        "CBORSimpleValue",
        "undefined",
        "break_marker",
        "CBOREncoder",
        "CBORDecoder",
        "CBORError",
        "CBORDecodeError",
        "CBORDecodeValueError",
        "CBORDecodeEOF",
        "load",
        "loads",
    ]
    sys.modules["_cbor2"] = m

import cbor2

if fake_c:
    assert cbor2.load is m.load
    assert cbor2.loads is m.loads

assert cbor2.strict_loads is cbor2._decoder.strict_loads
assert isinstance(cbor2.strict_loads(bytes.fromhex("d82a01")), cbor2.CBORTag)
assert isinstance(cbor2.strict_loads(bytes.fromhex("f0")), cbor2.CBORSimpleValue)
assert cbor2.strict_loads(bytes.fromhex("f7")) is cbor2.undefined

results = []
for case in json.loads(os.environ["STRICT_CASES"]):
    calls = {"hook": 0, "object": 0}
    kwargs = dict(case.get("kwargs", {}))

    hook_mode = case.get("hook")
    if hook_mode:
        def tag_hook(decoder, tag, mode=hook_mode):
            calls["hook"] += 1
            if mode == "count":
                return tag.value
            if mode == "decode":
                return decoder.decode_from_bytes(tag.value)
            if mode == "twice":
                try:
                    decoder.decode_from_bytes(tag.value)
                except Exception:
                    pass
                return decoder.decode_from_bytes(tag.value)

        kwargs["tag_hook"] = tag_hook

    object_mode = case.get("object_hook")
    if object_mode:
        def object_hook(decoder, value, mode=object_mode):
            calls["object"] += 1
            if mode == "reenter":
                decoder.decode_from_bytes(value["a"])
            return value

        kwargs["object_hook"] = object_hook

    try:
        cbor2.strict_loads(bytes.fromhex(case["hex"]), **kwargs)
        result = "ok"
    except Exception as exc:
        result = "err:" + type(exc).__name__

    results.append(
        {
            "result": result,
            "hook": calls["hook"],
            "object": calls["object"],
        }
    )

sys.stdout.write(json.dumps(results))
"""


_ENV_CASES = [
    {"hex": "a26161016162820203", "expect": "ok"},
    {"hex": "a16161a1616201", "expect": "ok"},
    {"hex": "bf616101616202ff", "expect": "ok"},
    {"hex": "a16161f97e00", "expect": "ok"},
    {"hex": "a201010102", "expect": "err:CBORDecodeValueError"},
    {"hex": "a16161a201010102", "expect": "err:CBORDecodeValueError"},
    {"hex": "a20101180102", "expect": "err:CBORDecodeValueError"},
    {"hex": "a20101f502", "expect": "err:CBORDecodeValueError"},
    {"hex": "a20101f93c0002", "expect": "err:CBORDecodeValueError"},
    {"hex": "a26161017f6161ff02", "expect": "err:CBORDecodeValueError"},
    {"hex": "a1f97e0001", "expect": "err:CBORDecodeValueError"},
    {"hex": "d81c81d81d00", "expect": "err:CBORDecodeValueError"},
    {"hex": "d81d00", "expect": "err:CBORDecodeValueError"},
    {
        "hex": "81818101",
        "kwargs": {"max_depth": 2},
        "expect": "err:CBORDecodeValueError",
    },
    {
        "hex": "83010203",
        "kwargs": {"max_container_items": 2},
        "expect": "err:CBORDecodeValueError",
    },
    {
        "hex": "826361626363646567",
        "kwargs": {"max_string_bytes": 5},
        "expect": "err:CBORDecodeValueError",
    },
    {
        "hex": "5b7fffffffffffffff",
        "kwargs": {"max_string_bytes": 5},
        "expect": "err:CBORDecodeValueError",
    },
    {"hex": "a201", "expect": "err:CBORDecodeEOF"},
    {"hex": "636162", "expect": "err:CBORDecodeEOF"},
    {"hex": "0102", "expect": "err:CBORDecodeValueError"},
    {
        "hex": "a201010102",
        "object_hook": "count",
        "expect": "err:CBORDecodeValueError",
        "object_calls": 0,
    },
    {
        "hex": "d82aa201010102",
        "hook": "count",
        "expect": "err:CBORDecodeValueError",
        "hook_calls": 0,
    },
    {
        "hex": "d82a4463616263",
        "hook": "decode",
        "kwargs": {"max_string_bytes": 6},
        "expect": "err:CBORDecodeValueError",
        "hook_calls": 1,
    },
    {
        "hex": "d82a4463616263",
        "hook": "decode",
        "kwargs": {"max_string_bytes": 7},
        "expect": "ok",
        "hook_calls": 1,
    },
    {
        "hex": "d82a4463616263",
        "hook": "twice",
        "kwargs": {"max_string_bytes": 6},
        "expect": "err:CBORDecodeValueError",
        "hook_calls": 1,
    },
    {
        "hex": "a161614463616263",
        "object_hook": "reenter",
        "kwargs": {"max_string_bytes": 6},
        "expect": "err:CBORDecodeValueError",
        "object_calls": 1,
    },
]


def _run_strict_env(fake_c: bool) -> list[dict]:
    env = os.environ.copy()
    env["FAKE_C"] = "1" if fake_c else "0"
    env["BLOCK_C"] = "0" if fake_c else "1"
    env["STRICT_CASES"] = json.dumps(_ENV_CASES)
    root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-c", _ENV_SCRIPT],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_same_cases_with_and_without_c_extension_import() -> None:
    without_c = _run_strict_env(fake_c=False)
    with_fake_c = _run_strict_env(fake_c=True)
    assert with_fake_c == without_c

    for case, result in zip(_ENV_CASES, without_c):
        assert result["result"] == case["expect"], (case, result)
        assert result["hook"] == case.get("hook_calls", 0)
        assert result["object"] == case.get("object_calls", 0)
