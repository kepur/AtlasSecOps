"""Compatibility shim. Implementation lives in src/atlasec (see v3 architecture)."""

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from atlasec.modules.waf_nginx.nginx_validator import *  # noqa: E402

import importlib as _importlib
_impl = _importlib.import_module('atlasec.modules.waf_nginx.nginx_validator')
sys.modules[__name__] = _impl
