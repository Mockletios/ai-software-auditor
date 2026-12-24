"""Giao diện chung của mọi công cụ quét."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from auditor.models import Finding, Project
from auditor.sandbox import SOURCE_MOUNT, Output


class ToolError(Exception):
    """Công cụ chạy lỗi hoặc trả về dữ liệu không đọc được."""


@dataclass(frozen=True)
class Command:
    args: list[str]
    workdir: str = "/tmp"  # noqa: S108 - đường dẫn trong container
    ok_codes: tuple[int, ...] = (0,)


class Adapter(ABC):
    name: str

    @abstractmethod
    def commands(self, project: Project) -> list[Command]:
        """Các lệnh cần chạy. Danh sách rỗng nghĩa là không áp dụng cho dự án này."""

    @abstractmethod
    def parse(self, output: Output) -> list[Finding]:
        """Đổi kết quả của công cụ sang định dạng chung."""

    def combine(self, findings: list[Finding]) -> list[Finding]:
        """Gộp kết quả của nhiều lệnh. Mặc định giữ nguyên."""
        return findings


def load_json(output: Output) -> Any:
    try:
        return json.loads(output.stdout)
    except json.JSONDecodeError as error:
        detail = output.stderr.strip()[-300:] or "không có thông báo"
        raise ToolError(f"Kết quả không phải JSON hợp lệ ({detail})") from error


def relative(path: str) -> str:
    return path.removeprefix(f"{SOURCE_MOUNT}/").removeprefix("./")
