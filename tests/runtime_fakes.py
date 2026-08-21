"""Explicit test-only runtime containment doubles; never imported by production."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional

from ramo.core.resource_limits import ResourceLimits
from ramo.core.runtime_containment import RuntimeFailure


class DirectProcessTestMonitor:
    def __init__(
        self,
        *,
        check_failure: Optional[RuntimeFailure] = None,
        check_exception: Optional[BaseException] = None,
        descendant_failure: Optional[RuntimeFailure] = None,
    ) -> None:
        self.check_failure = check_failure
        self.check_exception = check_exception
        self.descendant_failure = descendant_failure
        self.terminated = False
        self.reaped = False

    def check_due(self, now: float) -> Optional[RuntimeFailure]:
        del now
        if self.check_exception is not None:
            raise self.check_exception
        failure = self.check_failure
        self.check_failure = None
        return failure

    def check_after_direct_exit(self) -> Optional[RuntimeFailure]:
        return self.descendant_failure

    def terminate_and_reap(self, proc: subprocess.Popen[bytes]) -> Optional[int]:
        self.terminated = True
        if proc.poll() is None:
            proc.kill()
        result = proc.wait(timeout=2.0)
        self.reaped = True
        return result

    def reap_direct(self, proc: subprocess.Popen[bytes]) -> Optional[int]:
        result = proc.wait(timeout=2.0)
        self.reaped = True
        return result


class TestRuntimeContainment:
    """Portable explicit injection for tests that do not claim Linux containment."""

    __test__ = False

    def __init__(self, monitor: Optional[DirectProcessTestMonitor] = None) -> None:
        self.monitor = monitor or DirectProcessTestMonitor()
        self.ensure_calls = 0
        self.prepare_calls: list[tuple[Path, ResourceLimits]] = []
        self.attach_calls: list[int] = []
        self.failed_attach_cleanup_calls: list[int] = []

    def ensure_supported(self) -> None:
        self.ensure_calls += 1

    def prepare(self, workspace_root: Path, resource_limits: ResourceLimits) -> None:
        self.prepare_calls.append((Path(workspace_root), resource_limits))

    def popen_kwargs(self) -> dict[str, object]:
        return {}

    def attach(
        self,
        proc: subprocess.Popen[bytes],
        workspace_root: Path,
        resource_limits: ResourceLimits,
    ) -> DirectProcessTestMonitor:
        del workspace_root, resource_limits
        self.attach_calls.append(proc.pid)
        return self.monitor

    def cleanup_failed_attach(
        self,
        proc: subprocess.Popen[bytes],
    ) -> Optional[int]:
        self.failed_attach_cleanup_calls.append(proc.pid)
        return self.monitor.terminate_and_reap(proc)
