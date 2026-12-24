"""Dựng bản sao của ứng dụng trong mạng Docker không ra được Internet, rồi xóa sạch.

Bản sao gồm database trống, dịch vụ ngoài giả lập và chính ứng dụng. Không container nào mở cổng ra
máy chủ, nên công cụ kiểm thử không thể chạm tới hệ thống thật.
"""

from __future__ import annotations

import ipaddress
import json
import secrets
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from auditor.live.profile import Profile
from auditor.sandbox import Limits, SandboxError
from auditor.sandbox import _docker as docker

IMAGE = "security-audit-live:local"
ZAP_IMAGE = (
    "zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
)
KIT = Path(__file__).parent / "kit"
LABEL = "security-audit-live"
START_TIMEOUT = 90
APP = "app"


def check_ready() -> None:
    if any(docker("image", "inspect", image).returncode for image in (IMAGE, ZAP_IMAGE)):
        raise SandboxError("Chưa có image kiểm thử. Hãy chạy `auditor setup --live` trước.")


class Environment:
    def __init__(self, source: Path, profile: Profile, *, runtime: str = "runc"):
        self.source = source.resolve()
        self.profile = profile
        self.runtime = runtime
        self.id = uuid.uuid4().hex[:12]
        self.network = f"auditor-{self.id}"
        self.app_image = f"security-audit-app-{self.id}"
        self.work = Path(tempfile.mkdtemp(prefix="auditor-live-"))
        self.work.chmod(0o755)
        self.password = secrets.token_urlsafe(24)
        self.runner_ip = ""

    def __enter__(self) -> Environment:
        try:
            self._start()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        listed = docker("ps", "--all", "--quiet", "--filter", f"label={LABEL}={self.id}")
        if names := listed.stdout.split():
            docker("rm", "--force", "--volumes", *names)
        docker("network", "rm", self.network)
        docker("image", "rm", "--force", self.app_image)
        shutil.rmtree(self.work, ignore_errors=True)

    @property
    def app_url(self) -> str:
        return f"http://{APP}:{self.profile.app.port}"

    # --- Dựng

    def _start(self) -> None:
        self._build()
        _must(docker("network", "create", "--internal", self.network), "Không tạo được mạng riêng")
        shown = json.loads(docker("network", "inspect", self.network).stdout)
        hosts = list(ipaddress.ip_network(shown[0]["IPAM"]["Config"][0]["Subnet"]).hosts())
        # Địa chỉ cố định, để ứng dụng chỉ tin X-Forwarded-For từ máy kiểm thử.
        self.runner_ip = str(hosts[-1])
        self._start_database()
        if self.profile.stubs:
            self._start_stubs()
        for command in self.profile.app.prepare:
            done = self._run_app(command)
            _must(done, f"Bước chuẩn bị {' '.join(command)} bị lỗi")
        self._must_run(
            *self._app_options(APP, detach=True), self.app_image, *self.profile.app.command
        )
        self._wait_for_app()
        schema = self._run_app(self.profile.app.openapi)
        _must(schema, "Không lấy được mô tả OpenAPI")
        self.write("openapi.json", schema.stdout)

    def _build(self) -> None:
        """Bước duy nhất có mạng. Chỉ đưa file khai báo thư viện vào, không đưa code của dự án."""
        app = self.profile.app
        context = self.work / "build"
        context.mkdir()
        shutil.copy(self.profile.file(app.dockerfile), context / "Dockerfile")
        for name in app.copy_files:
            file = (self.source / name).resolve()
            if not file.is_relative_to(self.source) or not file.is_file():
                raise SandboxError(f"Source không có file {name} mà hồ sơ cần để dựng.")
            # Giữ nguyên thư mục, vì hai file ở hai nơi có thể trùng tên.
            target = context / file.relative_to(self.source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(file, target)
        built = docker("build", "--quiet", "--tag", self.app_image, str(context), timeout=900)
        _must(built, "Không build được image của ứng dụng")

    def _start_database(self) -> None:
        name = self._name("db")
        self._must_run(
            "--detach", "--name", name, *self._common("db", Limits(memory="1g", cpus="1")),
            "--env", f"POSTGRES_PASSWORD={self.password}", "--env", "POSTGRES_DB=audit",
            "--tmpfs", "/var/lib/postgresql/data:rw,size=1g",
            self.profile.database.image,
        )  # fmt: skip
        self._wait(
            # Lần khởi động đầu, PostgreSQL chỉ nghe qua socket cho tới khi tạo xong database.
            lambda: docker("exec", name, "pg_isready", "-h", "127.0.0.1", "-d", "audit"),
            "Database của bản sao không khởi động được",
        )

    def _start_stubs(self) -> None:
        stubs = self.profile.stubs
        names = ",".join(f"DNS:{host}" for host in stubs.hosts)
        made = docker(
            "run", "--rm", "--network", "none", *self._locked(Limits(memory="256m", cpus="1")),
            IMAGE, "sh", "-c",
            "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=audit-stub "
            '-addext "subjectAltName=$1" -keyout /tmp/key -out /tmp/cert 2>/dev/null '
            "&& cat /tmp/key /tmp/cert", "sh", names,
        )  # fmt: skip
        _must(made, "Không tạo được chứng chỉ giả lập")
        self.write("stub.pem", made.stdout)
        self.write("ca.pem", made.stdout[made.stdout.index("-----BEGIN CERTIFICATE-----") :])
        aliases = [part for host in stubs.hosts for part in ("--network-alias", host)]
        self._must_run(
            "--detach", "--name", self._name("stubs"),
            *self._common("stubs", Limits(memory="256m", cpus="1")), *aliases,
            *self._locked(Limits(memory="256m", cpus="1"), sized=False), *self._mounts(),
            IMAGE, "python3", f"/profile/{stubs.script}",
        )  # fmt: skip

    def _wait_for_app(self) -> None:
        url = self.app_url + self.profile.app.ready
        code = "import sys,urllib.request as u; u.urlopen(sys.argv[1], timeout=2)"

        def ready():
            if not self.app_state().get("Running"):
                raise SandboxError("Ứng dụng tự tắt khi khởi động.")
            return self.run(["python3", "-c", code, url])

        try:
            self._wait(ready, "Ứng dụng không khởi động")
        except SandboxError as error:
            log = docker("logs", "--tail", "15", self._name(APP))
            raise SandboxError(f"{error} {log.stdout[-500:]}{log.stderr[-1000:]}") from error

    # --- Chạy lệnh trong mạng của bản sao

    def run(self, args: list[str], *, timeout: int = 60, image: str = IMAGE, env=None):
        name = self._name("runner")
        variables = {
            "AUDIT_BASE_URL": self.app_url,
            "AUDIT_ORIGIN": self.profile.app.origin,
            **(env or {}),
        }
        command = [
            "run", "--rm", "--name", name, *self._common("runner", None),
            "--ip", self.runner_ip,
            *self._locked(Limits(memory="3g", cpus="2")), *self._mounts(),
            "--mount", f"type=bind,source={KIT},target=/kit,readonly",
            *(part for key, value in variables.items() for part in ("--env", f"{key}={value}")),
            image, *args,
        ]  # fmt: skip
        try:
            return docker(*command, timeout=timeout)
        except SandboxError as error:
            docker("rm", "--force", name)
            raise SandboxError(f"Quá {timeout} giây, đã dừng.") from error

    def app_log(self) -> str:
        log = docker("logs", self._name(APP))
        return log.stdout + log.stderr

    def app_state(self) -> dict:
        shown = docker("inspect", self._name(APP), "--format", "{{json .State}}")
        return json.loads(shown.stdout or "{}")

    def _run_app(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        return docker("run", *self._app_options("task"), self.app_image, *command, timeout=300)

    def _app_options(self, role: str, *, detach: bool = False) -> list[str]:
        database = f"postgresql://postgres:{self.password}@db:5432/audit"
        env = {
            **self.profile.app.env,
            self.profile.database.url_env: database,
            "HOME": "/tmp",  # noqa: S108
            "PYTHONDONTWRITEBYTECODE": "1",
            "SSL_CERT_FILE": "/work/ca.pem",
            "REQUESTS_CA_BUNDLE": "/work/ca.pem",
        }
        env = {key: value.replace("{runner_ip}", self.runner_ip) for key, value in env.items()}
        return [
            *(["--detach", "--name", self._name(role)] if detach else ["--rm"]),
            *self._common(role, None), *self._locked(Limits(memory="2g", cpus="2")),
            *self._mounts(),
            "--mount", f"type=bind,source={self.source},target=/src,readonly",
            "--workdir", "/src",
            *(part for key, value in env.items() for part in ("--env", f"{key}={value}")),
        ]  # fmt: skip

    # --- Tùy chọn chung

    def _name(self, role: str) -> str:
        return f"auditor-{self.id}-{role}"

    def _common(self, role: str, limits: Limits | None) -> list[str]:
        return [
            "--runtime", self.runtime, "--label", f"{LABEL}={self.id}",
            "--network", self.network, "--network-alias", role,
            "--security-opt", "no-new-privileges",
            *(["--memory", limits.memory, "--cpus", limits.cpus] if limits else []),
        ]  # fmt: skip

    @staticmethod
    def _locked(limits: Limits, *, sized: bool = True) -> list[str]:
        return [
            "--read-only", "--cap-drop", "ALL", "--user", "65534:65534",
            "--pids-limit", str(limits.pids),
            "--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=1g", "--shm-size", "512m",  # noqa: S108
            *(["--memory", limits.memory, "--cpus", limits.cpus] if sized else []),
        ]  # fmt: skip

    def _mounts(self) -> list[str]:
        return [
            "--mount", f"type=bind,source={self.profile.folder},target=/profile,readonly",
            "--mount", f"type=bind,source={self.work},target=/work,readonly",
        ]  # fmt: skip

    def write(self, name: str, text: str) -> None:
        (self.work / name).write_text(text, encoding="utf-8", newline="\n")

    def _must_run(self, *args: str) -> None:
        _must(docker("run", *args), "Không khởi động được container")

    @staticmethod
    def _wait(check, message: str) -> None:
        deadline = time.monotonic() + START_TIMEOUT
        while check().returncode != 0:
            if time.monotonic() > deadline:
                raise SandboxError(f"{message} sau {START_TIMEOUT} giây.")
            time.sleep(1)


def _must(done: subprocess.CompletedProcess[str], message: str) -> None:
    if done.returncode != 0:
        raise SandboxError(f"{message}. {(done.stderr or done.stdout).strip()[-800:]}")
