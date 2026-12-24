"""Đọc hồ sơ chạy của một dự án: cách dựng bản sao và những quy tắc cần kiểm tra.

Hồ sơ nằm trong repo auditor và do người có trách nhiệm duyệt. Không bao giờ đọc từ source được
audit.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ProfileError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class App(_Strict):
    dockerfile: str
    copy_files: list[str] = Field(description="File của source được đưa vào lúc build")
    command: list[str]
    port: int = Field(gt=0, lt=65536)
    ready: str
    origin: str = Field(
        default="https://audit.test", description="Địa chỉ HTTPS mà ứng dụng tưởng là của mình"
    )
    prepare: list[list[str]] = Field(default_factory=list)
    openapi: list[str]
    env: dict[str, str] = Field(default_factory=dict)


class Database(_Strict):
    image: str
    url_env: str = "DATABASE_URL"


class Stubs(_Strict):
    script: str
    hosts: list[str]


class Access(_Strict):
    public: list[str] = Field(default_factory=list, description='"GET /duong/dan" mở có chủ ý')
    admin: list[str] = Field(
        default_factory=list, description="Biểu thức chính quy của route admin"
    )
    whoami: str = Field(default="", description="Route trả về người đang đăng nhập")


class Fuzz(_Strict):
    exclude: list[str] = Field(default_factory=list, description="Biểu thức chính quy")
    seconds: int = Field(default=60, gt=0, le=1800)


class Load(_Strict):
    """Mức tải và ngưỡng chấp nhận. Trần ở đây để không ai vô tình đặt tải quá lớn."""

    users: int = Field(default=20, gt=0, le=200)
    seconds: int = Field(default=40, ge=10, le=600)
    p95_ms: int = Field(default=1000, gt=0)
    error_rate: float = Field(default=0.01, ge=0, lt=1)


class Scan(_Strict):
    minutes: int = Field(default=1, gt=0, le=60)


class Profile(_Strict):
    name: str
    app: App
    database: Database
    stubs: Stubs | None = None
    access: Access = Field(default_factory=Access)
    fuzz: Fuzz = Field(default_factory=Fuzz)
    load: Load = Field(default_factory=Load)
    scan: Scan = Field(default_factory=Scan)
    folder: Path = Path()

    def file(self, name: str) -> Path:
        return self.folder / name


def load(folder: Path) -> Profile:
    folder = folder.resolve()
    try:
        data = tomllib.loads((folder / "profile.toml").read_text(encoding="utf-8"))
        profile = Profile.model_validate(data | {"folder": folder})
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValidationError) as error:
        raise ProfileError(f"Không đọc được hồ sơ {folder}: {error}") from error
    if "@sha256:" not in profile.database.image:
        raise ProfileError("Image database trong hồ sơ phải ghim bằng digest.")
    return profile
