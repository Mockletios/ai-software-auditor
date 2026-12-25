"""Detects languages, frameworks, databases and configuration by reading files. Runs nothing."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections import Counter
from pathlib import Path, PurePosixPath

from auditor.i18n import t
from auditor.models import Project

LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "go",
    ".java": "java", ".kt": "kotlin", ".php": "php", ".rb": "ruby", ".rs": "rust",
    ".cs": "csharp", ".c": "c", ".h": "c", ".scala": "scala", ".swift": "swift", ".sh": "bash",
}  # fmt: skip
MANIFESTS = {
    "requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "go.mod",
    "pom.xml", "gradle.lockfile", "composer.lock", "Gemfile.lock", "Cargo.lock",
    "build.gradle", "build.gradle.kts", "composer.json", "Gemfile", "Cargo.toml", "Pipfile",
}  # fmt: skip
# For these files Trivy only reads the lock file, which can be in a parent folder.
LOCK_OF = {
    "build.gradle": "gradle.lockfile", "build.gradle.kts": "gradle.lockfile",
    "composer.json": "composer.lock", "Gemfile": "Gemfile.lock", "Cargo.toml": "Cargo.lock",
    "Pipfile": "Pipfile.lock",
}  # fmt: skip
FRAMEWORKS = {
    "fastapi": "FastAPI", "django": "Django", "flask": "Flask", "react": "React",
    "next": "Next.js", "vue": "Vue", "express": "Express", "@nestjs/core": "NestJS",
    "laravel/framework": "Laravel", "rails": "Rails", "spring-boot": "Spring Boot",
}  # fmt: skip
DATABASES = {
    "psycopg": "PostgreSQL", "psycopg2": "PostgreSQL", "psycopg2-binary": "PostgreSQL",
    "asyncpg": "PostgreSQL", "pg": "PostgreSQL", "pymysql": "MySQL", "mysql2": "MySQL",
    "pymongo": "MongoDB", "mongoose": "MongoDB", "redis": "Redis", "sqlite3": "SQLite",
}  # fmt: skip
PYTHON_LOCKS = {"poetry.lock", "uv.lock"}
NODE_LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
MAX_READ = 512 * 1024
WORD = re.compile(r"[@\w][\w./-]*")


def read_text(path: Path) -> str:
    with path.open("rb") as file:
        return file.read(MAX_READ).decode("utf-8", errors="replace")


def detect(root: Path, name: str, source: str, notes: list[str]) -> Project:
    project = Project(name=name, source=source, notes=list(notes))
    languages: Counter[str] = Counter()
    words: set[str] = set()
    unlocked: list[str] = []
    for folder, dirs, files in os.walk(root):
        if ".git" in dirs:
            project.has_git_history |= Path(folder) == root
            dirs.remove(".git")
        dirs.sort()
        for filename in sorted(files):
            path = Path(folder) / filename
            relative = path.relative_to(root).as_posix()
            lowered = filename.lower()
            project.file_count += 1
            if language := LANGUAGES.get(path.suffix.lower()):
                languages[language] += 1
            if filename in MANIFESTS or re.fullmatch(r"requirements[\w.-]*\.txt", lowered):
                project.manifests.append(relative)
                text = read_text(path)
                if _needs_lock(filename, text):
                    unlocked.append(relative)
                if "lock" not in lowered:
                    words.update(word.lower() for word in WORD.findall(text))
            if lowered.startswith("dockerfile") or lowered.endswith(".dockerfile"):
                project.dockerfiles.append(relative)
            elif lowered.endswith(".service") and "ExecStart" in read_text(path):
                project.systemd_units.append(relative)
            elif lowered.startswith(("openapi.", "swagger.")):
                project.openapi_files.append(relative)
            elif _is_nginx(path, relative):
                project.nginx_configs.append(relative)
    project.languages = dict(languages.most_common())
    project.frameworks = sorted({label for key, label in FRAMEWORKS.items() if key in words})
    project.databases = sorted({label for key, label in DATABASES.items() if key in words})
    project.unpinned_manifests = [
        path for path in unlocked if not _is_locked(path, project.manifests, unlocked)
    ]
    if project.unpinned_manifests:
        project.notes.append(
            t(
                "Some dependencies have no pinned version, so vulnerabilities cannot be checked: "
                "{files}",
                files=", ".join(project.unpinned_manifests),
            )
        )
    return project


def _needs_lock(filename: str, text: str) -> bool:
    """The file declares dependencies but does not say which versions are installed."""
    if filename.lower().startswith("requirements"):
        return _has_unpinned(text)
    if filename in LOCK_OF:
        return True
    try:
        if filename == "pyproject.toml":
            data = tomllib.loads(text)
            poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            return bool(data.get("project", {}).get("dependencies") or set(poetry) - {"python"})
        if filename == "package.json":
            return bool(json.loads(text).get("dependencies"))
    except (ValueError, AttributeError, TypeError, RecursionError):
        return True  # Unreadable means unknown, not checked.
    return False


def _is_locked(path: str, manifests: list[str], unlocked: list[str]) -> bool:
    manifest = PurePosixPath(path)
    if manifest.name.lower().startswith("requirements"):
        return False
    if manifest.name == "package.json" or manifest.name in LOCK_OF:
        # Workspaces share one lock file in a parent folder.
        locks = NODE_LOCKS if manifest.name == "package.json" else {LOCK_OF[manifest.name]}
        return any(str(folder / lock) in manifests for folder in manifest.parents for lock in locks)
    pinned = {
        other.name
        for other in map(PurePosixPath, manifests)
        if other.parent == manifest.parent and str(other) not in unlocked
    }
    return bool(pinned & PYTHON_LOCKS) or "requirements.txt" in pinned


def _has_unpinned(text: str) -> bool:
    lines = [line.split("#")[0].strip() for line in text.splitlines()]
    return any(line and line[0].isalnum() and "==" not in line for line in lines)


def _is_nginx(path: Path, relative: str) -> bool:
    in_sites = "sites-available/" in relative or "sites-enabled/" in relative
    if not in_sites and path.suffix != ".conf":
        return False
    text = read_text(path)
    return bool(re.search(r"^\s*(server|http)\s*\{", text, re.MULTILINE))
