"""Dynamic local-development dependency and command discovery."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Literal

from local_dev_doctor_mcp.fingerprint import WorkspaceFingerprint
from local_dev_doctor_mcp.models import (
    CommandCandidate,
    PortNode,
    ProjectProfile,
    ServiceNode,
)
from local_dev_doctor_mcp.security import redact

ENV_PATTERNS = (
    re.compile(r"\b(?:os\.)?getenv\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}"),
)


def stable_id(prefix: str, *parts: object) -> str:
    value = "\x1f".join(str(part) for part in parts)
    return f"{prefix}-{hashlib.sha256(value.encode()).hexdigest()[:16]}"


class ProfileDiscovery:
    def __init__(self, fingerprints: WorkspaceFingerprint | None = None) -> None:
        self.fingerprints = fingerprints or WorkspaceFingerprint()
        self.maximum_file_bytes = int(
            os.getenv("LOCAL_DEV_DOCTOR_MAX_DISCOVERY_FILE_BYTES", "524288")
        )
        self.long_running = re.compile(
            os.getenv(
                "LOCAL_DEV_DOCTOR_LONG_RUNNING_PATTERN",
                r"(?i)(^|[\s_:\-])(dev|serve|server|start|watch|daemon)([\s_:\-]|$)",
            )
        )
        self.mutating = re.compile(
            os.getenv(
                "LOCAL_DEV_DOCTOR_MUTATING_PATTERN",
                r"(?i)(--fix|\bwrite\b|\binstall\b|\bmigrate\b|\bseed\b|\bdeploy\b|\brm\b)",
            )
        )
        if self.maximum_file_bytes <= 0:
            raise ValueError("discovery file limit must be positive")

    def discover(self, diagnosis_id: str, root: Path) -> ProjectProfile:
        candidates: list[CommandCandidate] = []
        environment_names: set[str] = set()
        services: list[ServiceNode] = []
        ports: list[PortNode] = []
        sources: list[str] = []
        ignored = self.fingerprints.ignored
        for directory, names, filenames in os.walk(root, followlinks=False):
            names[:] = sorted(name for name in names if name not in ignored)
            base = Path(directory)
            relative_cwd = str(base.relative_to(root)) or "."
            for filename in sorted(filenames):
                path = base / filename
                if (
                    path.is_symlink()
                    or not path.is_file()
                    or path.stat().st_size > self.maximum_file_bytes
                ):
                    continue
                data = path.read_bytes()
                if b"\x00" in data[:8192]:
                    continue
                text = data.decode("utf-8", errors="replace")
                relative = str(path.relative_to(root))
                lowered = filename.lower()
                if lowered == "package.json":
                    candidates.extend(
                        self._package_candidates(root, path, relative, relative_cwd, text)
                    )
                    sources.append(relative)
                elif lowered == "pyproject.toml":
                    candidates.extend(
                        self._python_candidates(root, path, relative, relative_cwd, text)
                    )
                    sources.append(relative)
                elif lowered == "makefile":
                    candidates.extend(self._make_candidates(relative, relative_cwd, text))
                    sources.append(relative)
                if "compose" in lowered and path.suffix.lower() in {".yml", ".yaml"}:
                    compose_candidates, compose_services, compose_ports = self._compose(
                        relative, relative_cwd, text
                    )
                    candidates.extend(compose_candidates)
                    services.extend(compose_services)
                    ports.extend(compose_ports)
                    sources.append(relative)
                if lowered.startswith(".env") and any(
                    marker in lowered for marker in ("example", "sample", "template")
                ):
                    environment_names.update(self._env_file_names(text))
                    sources.append(relative)
                if path.suffix.lower() in {
                    ".py",
                    ".js",
                    ".jsx",
                    ".ts",
                    ".tsx",
                    ".rs",
                    ".go",
                    ".java",
                    ".kt",
                    ".toml",
                    ".yaml",
                    ".yml",
                    ".json",
                }:
                    environment_names.update(self._source_env_names(text))
        unique_candidates = {item.candidate_id: item for item in candidates}
        executables = sorted({item.argv[0] for item in unique_candidates.values()})
        return ProjectProfile(
            diagnosis_id=diagnosis_id,
            fingerprint=self.fingerprints.calculate(root),
            candidates=list(unique_candidates.values()),
            required_executables=executables,
            environment_names=sorted(environment_names),
            services=self._merge_services(services),
            ports=list(
                {(item.service, item.host, item.host_port): item for item in ports}.values()
            ),
            source_files=sorted(set(sources)),
        )

    def _package_candidates(
        self, root: Path, path: Path, relative: str, relative_cwd: str, text: str
    ) -> list[CommandCandidate]:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return []
        scripts = payload.get("scripts", {}) if isinstance(payload, dict) else {}
        if not isinstance(scripts, dict):
            return []
        manager = self._package_manager(root, path.parent)
        values: list[CommandCandidate] = []
        lines = text.splitlines()
        for name, implementation in scripts.items():
            argv = [manager, "run", str(name)] if manager != "yarn" else [manager, str(name)]
            line = self._line_containing(lines, f'"{name}"')
            values.append(
                self._candidate(
                    f"package script {name}",
                    argv,
                    relative_cwd,
                    relative,
                    line,
                    str(implementation),
                )
            )
        return values

    @staticmethod
    def _package_manager(root: Path, package_directory: Path) -> str:
        candidates = (
            ("pnpm-lock.yaml", "pnpm"),
            ("yarn.lock", "yarn"),
            ("bun.lock", "bun"),
            ("bun.lockb", "bun"),
            ("package-lock.json", "npm"),
        )
        for directory in (package_directory, root):
            for filename, manager in candidates:
                if (directory / filename).is_file():
                    return manager
        return "npm"

    def _python_candidates(
        self, root: Path, path: Path, relative: str, relative_cwd: str, text: str
    ) -> list[CommandCandidate]:
        try:
            payload = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        project = payload.get("project", {})
        scripts = project.get("scripts", {}) if isinstance(project, dict) else {}
        if not isinstance(scripts, dict):
            return []
        executable = (
            "uv"
            if (path.parent / "uv.lock").is_file() or (root / "uv.lock").is_file()
            else "python"
        )
        lines = text.splitlines()
        values: list[CommandCandidate] = []
        for name, target in scripts.items():
            module = str(target).split(":", maxsplit=1)[0].strip()
            argv = ["uv", "run", str(name)] if executable == "uv" else ["python", "-m", module]
            line = self._line_containing(lines, str(name))
            values.append(
                self._candidate(
                    f"python script {name}",
                    argv,
                    relative_cwd,
                    relative,
                    line,
                    str(target),
                )
            )
        return values

    def _make_candidates(
        self, relative: str, relative_cwd: str, text: str
    ) -> list[CommandCandidate]:
        values: list[CommandCandidate] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*:(?![=])", line)
            if match and not match.group(1).startswith("."):
                name = match.group(1)
                values.append(
                    self._candidate(
                        f"make target {name}",
                        ["make", name],
                        relative_cwd,
                        relative,
                        line_number,
                        line,
                    )
                )
        return values

    def _compose(
        self, relative: str, relative_cwd: str, text: str
    ) -> tuple[list[CommandCandidate], list[ServiceNode], list[PortNode]]:
        compose_argument = str(Path(relative).relative_to(Path(relative_cwd)))
        candidate = self._candidate(
            "validate compose configuration",
            ["docker", "compose", "-f", compose_argument, "config", "--quiet"],
            relative_cwd,
            relative,
            1,
            "docker compose config --quiet",
        )
        lines = text.splitlines()
        services: list[ServiceNode] = []
        ports: list[PortNode] = []
        services_indent: int | None = None
        service_indent: int | None = None
        dependency_indent: int | None = None
        current: ServiceNode | None = None
        for line_number, line in enumerate(lines, start=1):
            if re.match(r"^\s*services\s*:\s*$", line):
                services_indent = len(line) - len(line.lstrip())
                continue
            if services_indent is None or not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= services_indent:
                services_indent = None
                current = None
                continue
            key = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*$", line)
            if service_indent is None and key:
                service_indent = indent
            if key and indent == service_indent:
                current = ServiceNode(name=key.group(1), source_path=relative, line=line_number)
                services.append(current)
                dependency_indent = None
                continue
            if current is None:
                continue
            if re.match(r"^\s*depends_on\s*:\s*$", line):
                dependency_indent = indent
                continue
            if dependency_indent is not None and indent > dependency_indent:
                dependency = re.match(r"^\s*(?:-\s*)?([A-Za-z0-9_.-]+)\s*:?(?:\s|$)", line)
                if dependency and dependency.group(1) not in current.dependencies:
                    current.dependencies.append(dependency.group(1))
            elif dependency_indent is not None and indent <= dependency_indent:
                dependency_indent = None
            port = re.search(
                r"['\"]?(?:(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::\]):)?"
                r"([0-9]{1,5}):([0-9]{1,5})(?:/(tcp|udp))?['\"]?",
                line,
            )
            if port:
                protocol_value = port.group(4)
                protocol: Literal["tcp", "udp"] = "udp" if protocol_value == "udp" else "tcp"
                ports.append(
                    PortNode(
                        service=current.name,
                        host=port.group(1) or "127.0.0.1",
                        host_port=int(port.group(2)),
                        container_port=int(port.group(3)),
                        protocol=protocol,
                        source_path=relative,
                        line=line_number,
                    )
                )
        return [candidate], services, ports

    @staticmethod
    def _env_file_names(text: str) -> set[str]:
        return {
            match.group(1)
            for line in text.splitlines()
            if (match := re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line))
        }

    @staticmethod
    def _source_env_names(text: str) -> set[str]:
        return {match.group(1) for pattern in ENV_PATTERNS for match in pattern.finditer(text)}

    def _candidate(
        self,
        label: str,
        argv: list[str],
        relative_cwd: str,
        source_path: str,
        line: int,
        implementation: str,
    ) -> CommandCandidate:
        searchable = " ".join([label, *argv, implementation])
        return CommandCandidate(
            candidate_id=stable_id("candidate", relative_cwd, *argv),
            label=label,
            argv=argv,
            relative_cwd=relative_cwd,
            source_path=source_path,
            line=line,
            implementation_hint=redact(implementation)[0],
            likely_long_running=bool(self.long_running.search(searchable)),
            may_write_workspace=bool(self.mutating.search(searchable)),
        )

    @staticmethod
    def _line_containing(lines: list[str], needle: str) -> int:
        return next((index for index, line in enumerate(lines, start=1) if needle in line), 1)

    @staticmethod
    def _merge_services(values: list[ServiceNode]) -> list[ServiceNode]:
        merged: dict[tuple[str, str], ServiceNode] = {}
        for value in values:
            key = (value.source_path, value.name)
            if key not in merged:
                merged[key] = value
            else:
                merged[key].dependencies = sorted(
                    set(merged[key].dependencies) | set(value.dependencies)
                )
        return list(merged.values())
