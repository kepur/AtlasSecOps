"""Compatibility shim. Implementation lives in src/atlasec (see v3 architecture)."""

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

if __name__ == "__main__":
    from atlasec.worker import run
    run()
else:
    import importlib as _importlib
    import atlasec.worker as _impl
    sys.modules[__name__] = _impl
