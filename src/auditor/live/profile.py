"""Reads a project's profile: how to build the copy and which rules to check.

The person who runs the auditor provides and approves the profile. It is never read from the audited
source.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from auditor.i18n import t


class ProfileError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class App(_Strict):
    dockerfile: str
    copy_files: list[str] = Field(description="Source files that the build step receives")
    command: list[str]
    port: int = Field(gt=0, lt=65536)
    ready: str
    origin: str = Field(
        default="https://audit.test", description="The HTTPS address that the app believes it has"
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
    public: list[str] = Field(
        default_factory=list, description='"GET /path" that is public on purpose'
    )
    admin: list[str] = Field(
        default_factory=list, description="Regular expressions of admin routes"
    )
    whoami: str = Field(default="", description="Route that returns the signed-in user")


class Fuzz(_Strict):
    exclude: list[str] = Field(default_factory=list, description="Regular expressions")
    seconds: int = Field(default=60, gt=0, le=1800)


class Load(_Strict):
    """The load and the accepted limits. The ceilings prevent a huge load set by mistake."""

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
        message = t("Cannot read the profile {folder}: {error}", folder=folder, error=error)
        raise ProfileError(message) from error
    if "@sha256:" not in profile.database.image:
        raise ProfileError(t("The database image in the profile must be pinned by digest."))
    return profile
