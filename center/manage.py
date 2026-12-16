"""Compatibility shim. Implementation lives in src/atlasec (see v3 architecture)."""

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

if __name__ == "__main__":
    from atlasec.manage import main
    main()
else:
    import importlib as _importlib
    import atlasec.manage as _impl
    sys.modules[__name__] = _impl
