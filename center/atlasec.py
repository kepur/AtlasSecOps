#!/usr/bin/env python3
"""Compatibility entry point for the atlas CLI (implementation: src/atlasec/cli.py)."""

import sys as _sys
from pathlib import Path as _Path

_ROOT = _Path(__file__).resolve().parent
_SRC = _ROOT / "src"
if str(_SRC) not in _sys.path:
    _sys.path.insert(0, str(_SRC))
# Allow `import atlasec.core...` even when this legacy module shadows the package.
globals().setdefault("__path__", [str(_SRC / "atlasec")])

_cli = _SRC / "atlasec" / "cli.py"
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
