from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from io import BytesIO
from pathlib import Path

import pytest

import cbor2
from cbor2 import (
    CBORDecodeError,
    StrictCBORDecoder,
    StrictDecodeConfig,
    strict_load,
    strict_loads,
)


@pytest.fixture(params=["python", "c"])
def strict_api(request):
    if request.param == "c":
        pytest.importorskip("_cbor2")

    return cbor2


def _raises_strict_error(payload: bytes, **kwargs) -> None:
    with pytest.raises(CBORDecodeError):
        strict_loads(payload, **kwargs)


def test_strict_loads_accepts_unambiguous_values(strict_api):
    assert strict_api.strict_loads(bytes.fromhex("01")) == 1
    assert strict_api.strict_loads(bytes.fromhex("a201020304")) == {1: 2, 3: 4}
    assert strict_api.strict_loads(bytes.fromhex("a16161a1616201")) == {
        "a": {"b": 1}
    }
    assert strict_api.strict_loads(bytes.fromhex("5f42010243030405ff")) == (
        b"\x01\x02\x03\x04\x05"
    )


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("a201010102", id="same-int-encoding"),
        pytest.param("a20101180102", id="different-int-encoding"),
        pytest.param("a20101f502", id="int-then-true"),
        pytest.param("a2f5010102", id="true-then-int"),
        pytest.param("a20101fb3ff000000000000002", id="int-then-float"),
        pytest.param("a2fb3ff0000000000000010102", id="float-then-int"),
        pytest.param("a261610178016102", id="same-string-different-encoding"),
        pytest.param("a16161a201010102", id="nested-map"),
    ],
)
def test_strict_loads_rejects_python_duplicate_keys(strict_api, payload):
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex(payload))


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("a1f97e0001", id="float16"),
        pytest.param("a1fa7fc0000001", id="float32"),
        pytest.param("a1fb7ff800000000000001", id="float64"),
        pytest.param("a1a1f97e00010101", id="nested-in-map-key"),
    ],
)
def test_strict_loads_rejects_nan_keys(strict_api, payload):
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex(payload))


@pytest.mark.parametrize("payload", ["d81c81d81d00", "d81d00", "d81ca100d81d00"])
def test_strict_loads_rejects_shared_value_references(strict_api, payload):
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex(payload))


def test_strict_loads_depth_limit(strict_api):
    assert strict_api.strict_loads(bytes.fromhex("01"), max_depth=0) == 1
    assert strict_api.strict_loads(bytes.fromhex("80"), max_depth=0) == []
    assert strict_api.strict_loads(bytes.fromhex("8100"), max_depth=1) == [0]
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("8100"), max_depth=0)
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("818100"), max_depth=1)


def test_strict_loads_container_item_limit(strict_api):
    assert strict_api.strict_loads(bytes.fromhex("83010203"), max_items=3) == [1, 2, 3]
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("8401020304"), max_items=3)

    assert strict_api.strict_loads(bytes.fromhex("a201010202"), max_items=2) == {
        1: 1,
        2: 2,
    }
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("a3010102020303"), max_items=2)


def test_strict_loads_indefinite_container_item_limit(strict_api):
    assert strict_api.strict_loads(bytes.fromhex("9f010203ff"), max_items=3) == [1, 2, 3]
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("9f01020304ff"), max_items=3)


def test_strict_loads_cumulative_string_limit(strict_api):
    payload = bytes.fromhex("826161626262")
    assert strict_api.strict_loads(payload, max_string_bytes=3) == ["a", "bb"]
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(payload, max_string_bytes=2)

    bytes_payload = bytes.fromhex("824101420102")
    assert strict_api.strict_loads(bytes_payload, max_string_bytes=3) == [
        b"\x01",
        b"\x01\x02",
    ]
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes_payload, max_string_bytes=2)


def test_strict_loads_checks_declared_length_before_reading(strict_api):
    payload = bytes.fromhex("5bffffffffffffffff")

    class GuardedFile:
        def __init__(self, data):
            self._fp = BytesIO(data)
            self.reads = []

        def read(self, amount):
            self.reads.append(amount)
            if amount > 8:
                raise AssertionError(f"read({amount}) must not be called")

            return self._fp.read(amount)

    fp = GuardedFile(payload)
    with pytest.raises(CBORDecodeError):
        strict_api.strict_load(fp, max_string_bytes=100)

    assert 2**64 - 1 not in fp.reads


def test_strict_loads_truncated_stream(strict_api):
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("437879"))


def test_strict_hooks_do_not_see_rejected_maps(strict_api):
    seen = []

    def object_hook(decoder, value):
        seen.append(dict(value))
        return value

    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(
            bytes.fromhex("a16161a201010102"), object_hook=object_hook
        )

    assert seen == []


def test_strict_hooks_see_only_validated_children(strict_api):
    seen = []

    def object_hook(decoder, value):
        seen.append(dict(value))
        return value

    payload = bytes.fromhex("a26161a1616201616102")
    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(payload, object_hook=object_hook)

    assert seen == [{"b": 1}]


def test_strict_tag_hook_not_called_after_rejection(strict_api):
    seen = []

    def tag_hook(decoder, tag):
        seen.append(tag)
        return tag.value

    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(
            bytes.fromhex("d91770a201010102"), tag_hook=tag_hook
        )

    assert seen == []


def test_strict_decode_from_bytes_counts_against_budget(strict_api):
    def object_hook(decoder, value):
        return decoder.decode_from_bytes(bytes.fromhex("5a00000005") + b"abcde")

    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(
            bytes.fromhex("a1616101"), object_hook=object_hook, max_string_bytes=5
        )


def test_strict_decode_from_bytes_rejects_trailing_data(strict_api):
    def object_hook(decoder, value):
        return decoder.decode_from_bytes(bytes.fromhex("0102"))

    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("a1616101"), object_hook=object_hook)


def test_strict_no_callbacks_after_reentrant_rejection(strict_api):
    calls = []

    def first_hook(decoder, value):
        calls.append("first")
        try:
            decoder.decode_from_bytes(bytes.fromhex("a201010102"))
        except CBORDecodeError:
            return value

        return value

    def second_hook(decoder, value):
        calls.append("second")
        return value

    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(
            bytes.fromhex("a26161a1616201616302"),
            object_hook=lambda decoder, value: (
                second_hook(decoder, value)
                if value == {"c": 2}
                else first_hook(decoder, value)
            ),
        )

    assert calls == ["first"]


def test_strict_uses_python_decoder_even_if_public_decoder_is_replaced(
    strict_api, monkeypatch
):
    class PoisonedDecoder:
        def __init__(self, *args, **kwargs):
            raise AssertionError("the public decoder must not be used")

    monkeypatch.setattr(strict_api, "CBORDecoder", PoisonedDecoder)
    assert strict_api.strict_loads(bytes.fromhex("01")) == 1

    seen = []

    def tag_hook(decoder, tag):
        seen.append(decoder.__class__)
        return tag.value

    assert strict_api.strict_loads(bytes.fromhex("d9177001"), tag_hook=tag_hook) == 1
    assert seen and issubclass(seen[0], StrictCBORDecoder)
    assert not seen[0].__module__.startswith("_cbor2")


def test_strict_config_aliases_and_overrides(strict_api):
    config = StrictDecodeConfig(max_container_items=1, max_total_string_bytes=1)
    assert config.max_items == 1
    assert config.max_string_bytes == 1

    with pytest.raises(CBORDecodeError):
        strict_api.strict_loads(bytes.fromhex("820102"), config=config)

    assert strict_api.strict_loads(
        bytes.fromhex("0102"), config=config, allow_trailing=True
    ) == 1


def test_regular_loads_still_ignores_trailing_data():
    assert cbor2.loads(bytes.fromhex("0102")) == 1


def test_strict_loads_rejects_trailing_data():
    with pytest.raises(CBORDecodeError):
        strict_loads(bytes.fromhex("0102"))

    assert strict_loads(bytes.fromhex("0102"), allow_trailing=True) == 1


def test_strict_load_rejects_trailing_data():
    with pytest.raises(CBORDecodeError):
        strict_load(BytesIO(bytes.fromhex("0102")))

    assert strict_load(BytesIO(bytes.fromhex("0102")), allow_trailing=True) == 1


def test_strict_load_uses_file_object():
    with BytesIO(bytes.fromhex("a1616101")) as fp:
        assert strict_load(fp) == {"a": 1}


def test_nan_key_is_actually_nan_before_rejection():
    # Guard against the test passing for an unrelated reason.
    with pytest.raises(CBORDecodeError, match="NaN"):
        strict_loads(bytes.fromhex("a1f97e0001"))


MATRIX_CASES = [
    ("scalar", "01", None),
    ("nested-map", "a16161a1616201", None),
    ("duplicate-bytes", "a201010102", None),
    ("duplicate-int-bool", "a20101f502", None),
    ("duplicate-int-float", "a20101fb3ff000000000000002", None),
    ("duplicate-string-encoding", "a261610178016102", None),
    ("nan-key", "a1f97e0001", None),
    ("shared-reference", "d81c81d81d00", None),
    ("truncated", "437879", None),
    ("trailing", "0102", None),
]


def _run_matrix():
    results = []
    for name, payload, options in MATRIX_CASES:
        kwargs = dict(options or {})
        try:
            result = cbor2.strict_loads(bytes.fromhex(payload), **kwargs)
        except Exception as exc:  # noqa: BLE001
            results.append([name, "error", type(exc).__name__])
        else:
            results.append([name, "ok", type(result).__name__])

    return results


def test_same_matrix_with_and_without_c_extension():
    script = """
import json
import sys

if sys.argv[1] == "block":
    class BlockCbor2Extension:
        def find_spec(self, fullname, path=None, target=None):
            if fullname == "_cbor2":
                raise ModuleNotFoundError("blocked", name="_cbor2")

    sys.meta_path.insert(0, BlockCbor2Extension())

from tests.test_strict_decoder import _run_matrix

print(json.dumps(_run_matrix()))
"""
    root = Path(__file__).resolve().parents[1]
    without_c = subprocess.run(
        [sys.executable, "-c", script, "block"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    expected = json.loads(without_c.stdout)

    if importlib.util.find_spec("_cbor2") is None:
        pytest.skip("C extension is not installed")

    with_c = subprocess.run(
        [sys.executable, "-c", script, "allow"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(with_c.stdout) == expected


def test_no_installed_c_extension_matrix_is_fully_exercised():
    # The subprocess helper above must actually have blocked the extension.
    results = _run_matrix()
    by_name = {name: (status, detail) for name, status, detail in results}
    assert by_name["scalar"] == ("ok", "int")
    assert by_name["nested-map"] == ("ok", "dict")
    for name in (
        "duplicate-bytes",
        "duplicate-int-bool",
        "duplicate-int-float",
        "duplicate-string-encoding",
        "nan-key",
        "shared-reference",
        "truncated",
        "trailing",
    ):
        assert by_name[name][0] == "error"
