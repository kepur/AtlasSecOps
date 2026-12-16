"""AtlasSecOps application package (v3 architecture).

Exposes the `atlasec` CLI API at package level for compatibility with the legacy
`atlasec.py` entry point, while submodules live under core/modules/scanners.
"""

from pathlib import Path as _Path

_cli = _Path(__file__).resolve().parent / "cli.py"
exec(compile(_cli.read_text(encoding="utf-8"), str(_cli), "exec"), globals())

import sys as _sys
import types as _types


class _CompatPackageModule(_types.ModuleType):
    """Keep the CLI ``main`` callable even when atlasec.main is imported."""

    def __setattr__(self, name, value):
        if name == "main" and getattr(self, "main", None) not in (None, value) and not callable(value):
            return
        super().__setattr__(name, value)


_sys.modules[__name__].__class__ = _CompatPackageModule
