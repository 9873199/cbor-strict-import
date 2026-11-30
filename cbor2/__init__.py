from typing import Any

from ._decoder import CBORDecoder as CBORDecoder
from ._decoder import StrictCBORDecoder as StrictCBORDecoder
from ._decoder import StrictDecodeConfig as StrictDecodeConfig
from ._decoder import load as load
from ._decoder import loads as loads
from ._decoder import strict_load as strict_load
from ._decoder import strict_loads as strict_loads
from ._encoder import CBOREncoder as CBOREncoder
from ._encoder import dump as dump
from ._encoder import dumps as dumps
from ._encoder import shareable_encoder as shareable_encoder
from ._types import CBORDecodeEOF as CBORDecodeEOF
from ._types import CBORDecodeError as CBORDecodeError
from ._types import CBORDecodeValueError as CBORDecodeValueError
from ._types import CBOREncodeError as CBOREncodeError
from ._types import CBOREncodeTypeError as CBOREncodeTypeError
from ._types import CBOREncodeValueError as CBOREncodeValueError
from ._types import CBORError as CBORError
from ._types import CBORSimpleValue as CBORSimpleValue
from ._types import CBORTag as CBORTag
from ._types import FrozenDict as FrozenDict
from ._types import undefined as undefined

try:
    from _cbor2 import *  # noqa: F403
except ImportError:
    # Couldn't import the optimized C version; ignore the failure and leave the
    # pure Python implementations in place.

    # Re-export imports so they look like they live directly in this package
    key: str
    value: Any
    for key, value in list(locals().items()):
        if callable(value) and getattr(value, "__module__", "").startswith("cbor2."):
            value.__module__ = __name__
else:
    # The pure Python implementations are replaced with the optimized C
    # variants, but we still need to create the encoder dictionaries for the C
    # variant here (this is much simpler than doing so in C, and doesn't affect
    # overall performance as it's a one-off initialization cost).
    def _init_cbor2() -> None:
        from collections import OrderedDict

        import _cbor2

        from ._encoder import canonical_encoders, default_encoders
        from ._types import CBORSimpleValue, CBORTag, undefined

        _cbor2.default_encoders = OrderedDict(
            [
                (
                    (
                        _cbor2.CBORSimpleValue
                        if type_ is CBORSimpleValue
                        else _cbor2.CBORTag
                        if type_ is CBORTag
                        else type(_cbor2.undefined)
                        if type_ is type(undefined)
                        else type_
                    ),
                    getattr(_cbor2.CBOREncoder, method.__name__),
                )
                for type_, method in default_encoders.items()
            ]
        )
        _cbor2.canonical_encoders = OrderedDict(
            [
                (
                    (
                        _cbor2.CBORSimpleValue
                        if type_ is CBORSimpleValue
                        else _cbor2.CBORTag
                        if type_ is CBORTag
                        else type(_cbor2.undefined)
                        if type_ is type(undefined)
                        else type_
                    ),
                    getattr(_cbor2.CBOREncoder, method.__name__),
                )
                for type_, method in canonical_encoders.items()
            ]
        )

    _init_cbor2()
    del _init_cbor2

    # The strict entry points deliberately stay in Python. Keep the runtime
    # value and exception types they construct consistent with the rest of the
    # package when the C extension is available.
    import _cbor2 as _c_impl

    from . import _decoder as _py_decoder

    _py_decoder.CBORDecodeError = _c_impl.CBORDecodeError
    _py_decoder.CBORDecodeValueError = _c_impl.CBORDecodeValueError
    _py_decoder.CBORDecodeEOF = _c_impl.CBORDecodeEOF
    _py_decoder.StrictCBORDecoder._tag_type = _c_impl.CBORTag
    _py_decoder.StrictCBORDecoder._simple_value_type = _c_impl.CBORSimpleValue
    _py_decoder.StrictCBORDecoder._undefined = _c_impl.undefined
    _py_decoder.StrictCBORDecoder._break_marker = _c_impl.break_marker
    StrictCBORDecoder = _py_decoder.StrictCBORDecoder
    StrictDecodeConfig = _py_decoder.StrictDecodeConfig
    strict_load = _py_decoder.strict_load
    strict_loads = _py_decoder.strict_loads
    del _c_impl, _py_decoder
