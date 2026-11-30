from warnings import warn

from ._decoder import CBORDecoder as CBORDecoder
from ._decoder import StrictCBORDecoder as StrictCBORDecoder
from ._decoder import StrictDecodeConfig as StrictDecodeConfig
from ._decoder import load as load
from ._decoder import loads as loads
from ._decoder import strict_load as strict_load
from ._decoder import strict_loads as strict_loads

warn("The cbor.decoder module has been deprecated. Instead import everything directly from cbor2.")
