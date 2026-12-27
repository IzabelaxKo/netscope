"""Unit tests for backend/engine/host_checker.py."""

from __future__ import annotations

from pathlib import Path
import socket
import subprocess
import sys

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from engine import host_checker  # noqa: E402
from engine.host_checker import HostChecker  # noqa: E402


def test_host_checker_imports_with_only_backend_on_sys_path() -> None:
    """HostChecker imports cleanly when only backend/ (not backend/engine/) is on sys.path."""
    engine_dir = str(_BACKEND_DIR / "engine")
    script = (
        "import sys; "
        f"sys.path[:] = [{str(_BACKEND_DIR)!r}] + "
        f"[p for p in sys.path if p and p.lower() != {engine_dir.lower()!r} "
        f"and p.lower() != {str(_REPO_ROOT).lower()!r}]; "
        "from engine.host_checker import HostChecker; "
        "assert HostChecker([80]).ports == [80]"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_check_host_availability_measures_total_elapsed_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """check_host_availability returns total elapsed time across all failed port probes."""
    ticks = iter([10.0, 10.75])
    monkeypatch.setattr(host_checker.time, "perf_counter", lambda: next(ticks))

    def _refuse(address, timeout=None):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", _refuse)

    online, elapsed = HostChecker([80, 443]).check_host_availability("127.0.0.1", timeout=0.5)

    assert online is False
    assert elapsed == pytest.approx(0.75)


def test_check_host_availability_validates_inputs() -> None:
    """Invalid target, ports, or timeout raise ValueError."""
    with pytest.raises(ValueError):
        HostChecker([80]).check_host_availability("")
    with pytest.raises(ValueError):
        HostChecker([]).check_host_availability("127.0.0.1")
    with pytest.raises(ValueError):
        HostChecker([0]).check_host_availability("127.0.0.1")
    with pytest.raises(ValueError):
        HostChecker([80]).check_host_availability("127.0.0.1", timeout=10.0)
