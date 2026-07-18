"""Secret-free executable, environment-name, and loopback port checks."""

from __future__ import annotations

import os
import shutil
import socket

from local_dev_doctor_mcp.discovery import stable_id
from local_dev_doctor_mcp.models import CheckStatus, PreflightCheck, ProjectProfile
from local_dev_doctor_mcp.store import utc_now


class PreflightRunner:
    def run(self, profile: ProjectProfile) -> list[PreflightCheck]:
        checks: list[PreflightCheck] = []
        for executable in profile.required_executables:
            path = shutil.which(executable)
            checks.append(
                PreflightCheck(
                    check_id=stable_id("check", "executable", executable),
                    kind="executable",
                    subject=executable,
                    status="pass" if path else "fail",
                    summary=(
                        "Executable is available on PATH."
                        if path
                        else "Executable is not available on PATH."
                    ),
                    evidence={"resolved": bool(path)},
                    observed_at=utc_now(),
                )
            )
        for name in profile.environment_names:
            present = name in os.environ
            checks.append(
                PreflightCheck(
                    check_id=stable_id("check", "environment", name),
                    kind="environment",
                    subject=name,
                    status="pass" if present else "fail",
                    summary=(
                        "Environment variable name is present."
                        if present
                        else "Environment variable name is not present."
                    ),
                    evidence={"present": present},
                    observed_at=utc_now(),
                )
            )
        for port in profile.ports:
            listening = self._is_listening(port.host, port.host_port, port.protocol)
            status: CheckStatus = "pass" if listening is True else "unknown"
            checks.append(
                PreflightCheck(
                    check_id=stable_id("check", "port", port.host, port.host_port, port.protocol),
                    kind="port",
                    subject=f"{port.host}:{port.host_port}/{port.protocol}",
                    status=status,
                    summary=(
                        "A loopback service accepted the connection."
                        if listening is True
                        else "No loopback listener was observed."
                        if listening is False
                        else "UDP listening state is not inferred by this check."
                    ),
                    evidence={"listening": listening, "service": port.service},
                    observed_at=utc_now(),
                )
            )
        return checks

    @staticmethod
    def _is_listening(host: str, port: int, protocol: str) -> bool | None:
        if protocol != "tcp":
            return None
        wildcard_hosts = {"0.0.0.0", "[::]", "localhost"}  # noqa: S104 - parsed config values
        loopback = "127.0.0.1" if host in wildcard_hosts else host
        if loopback != "127.0.0.1":
            return None
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(0.15)
            return client.connect_ex((loopback, port)) == 0
