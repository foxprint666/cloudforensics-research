"""Experiment and benchmark workloads for Architecture 03 Stage 7."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SIM_DIR = _REPO_ROOT / "architecture_03" / "agent-simulator"

for _p in (str(_REPO_ROOT), str(_SIM_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
