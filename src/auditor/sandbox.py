"""Chạy công cụ quét trong container bị khóa: không mạng, không secrets, source chỉ đọc."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

IMAGE = "security-audit-tools:local"
TRIVY_VOLUME = "security-audit-trivy"
SOURCE_MOUNT = "/src"
MAX_OUTPUT_BYTES = 200 * 1024**2


class SandboxError(Exception):
    """Không khởi động được sandbox hoặc công cụ vượt giới hạn."""


@dataclass(frozen=True)
class Output:
    code: int
    stdout: str
    stderr: str
    seconds: float


@dataclass(frozen=True)
class Limits:
    memory: str = "4g"
    cpus: str = "2"
    pids: int = 512
    timeout: int = 900


def _docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["docker", *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )  # fmt: skip
    except FileNotFoundError as error:
        raise SandboxError("Chưa cài Docker.") from error
    except subprocess.TimeoutExpired as error:
        raise SandboxError("Docker không phản hồi.") from error


class Sandbox:
    def __init__(self, source: Path, *, runtime: str = "auto", limits: Limits | None = None):
        self.source = source.resolve()
        self.limits = limits or Limits()
        self.runtime = self._pick_runtime(runtime)

    @staticmethod
    def _pick_runtime(requested: str) -> str:
        info = _docker("info", "--format", "{{json .Runtimes}}")
        if info.returncode != 0:
            raise SandboxError("Docker chưa chạy. Hãy mở Docker rồi thử lại.")
        available = json.loads(info.stdout or "{}") or {}
        if requested == "auto":
            return "runsc" if "runsc" in available else "runc"
        if requested not in available:
            raise SandboxError(f"Docker chưa có runtime {requested}.")
        return requested

    @staticmethod
    def check_ready() -> None:
        if _docker("image", "inspect", IMAGE).returncode != 0:
            raise SandboxError("Chưa có image công cụ. Hãy chạy `auditor setup` trước.")

    def command(self, name: str, args: list[str], workdir: str) -> list[str]:
        limits = self.limits
        return [
            "docker", "run", "--rm", "--name", name,
            "--runtime", self.runtime,
            "--pull", "never",
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "--pids-limit", str(limits.pids),
            "--memory", limits.memory, "--memory-swap", limits.memory,
            "--cpus", limits.cpus,
            "--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=1g",  # noqa: S108
            "--env", "HOME=/tmp",
            # Git từ chối đọc repo của user khác nếu không khai báo.
            "--env", "GIT_CONFIG_COUNT=1",
            "--env", "GIT_CONFIG_KEY_0=safe.directory",
            "--env", "GIT_CONFIG_VALUE_0=*",
            "--mount", f"type=bind,source={self.source},target={SOURCE_MOUNT},readonly",
            "--mount", f"type=volume,source={TRIVY_VOLUME},target=/trivy-cache,readonly",
            "--workdir", workdir,
            IMAGE, *args,
        ]  # fmt: skip

    def run(self, args: list[str], *, workdir: str = "/tmp") -> Output:  # noqa: S108
        name = f"auditor-{uuid.uuid4().hex}"
        started = time.monotonic()
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(self.command(name, args, workdir), stdout=out, stderr=err)
            try:
                self._wait(process, started, out, err)
            except BaseException:
                _docker("kill", name)
                process.kill()
                process.wait()
                raise
            return Output(
                code=process.returncode,
                stdout=_read(out),
                stderr=_read(err),
                seconds=time.monotonic() - started,
            )

    def _wait(self, process: subprocess.Popen, started: float, *files) -> None:
        while True:
            try:
                process.wait(timeout=0.5)
                return
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() - started > self.limits.timeout:
                raise SandboxError(f"Quá {self.limits.timeout} giây, đã dừng.")
            if any(_size(file) > MAX_OUTPUT_BYTES for file in files):
                raise SandboxError("Công cụ ghi ra quá nhiều dữ liệu, đã dừng.")


def _size(file) -> int:
    return os.fstat(file.fileno()).st_size


def _read(file) -> str:
    file.seek(0)
    return file.read(MAX_OUTPUT_BYTES).decode("utf-8", errors="replace")


def setup(docker_dir: Path, *, live: tuple[str, str] | None = None) -> None:
    """Build image công cụ và tải dữ liệu CVE. Đây là bước duy nhất cần mạng."""
    commands = [["docker", "build", "--tag", IMAGE, str(docker_dir)], update_command()]
    if live:
        runner, scanner = live
        commands.append(["docker", "build", "--tag", runner, str(docker_dir / "live")])
        commands.append(["docker", "pull", scanner])
    for command in commands:
        try:
            code = subprocess.run(command, check=False).returncode
        except FileNotFoundError as error:
            raise SandboxError("Chưa cài Docker.") from error
        if code != 0:
            raise SandboxError("Lệnh Docker bị lỗi, xem chi tiết phía trên.")


def update_command() -> list[str]:
    # Container này có mạng nhưng không được mount source của dự án nào.
    return [
        "docker", "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--env", "HOME=/tmp",
        "--mount", f"type=volume,source={TRIVY_VOLUME},target=/trivy-cache",
        IMAGE, "trivy", "fs", "--download-db-only", "--no-progress", "--cache-dir", "/trivy-cache",
    ]  # fmt: skip
