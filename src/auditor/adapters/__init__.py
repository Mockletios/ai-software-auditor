"""The list of tools. To add or replace a tool, change it here."""

from auditor.adapters.base import Adapter, ToolError
from auditor.adapters.eslint import Eslint
from auditor.adapters.gitleaks import Gitleaks
from auditor.adapters.gixy import Gixy
from auditor.adapters.ruff import Ruff
from auditor.adapters.semgrep import Semgrep
from auditor.adapters.trivy import Trivy

ALL: tuple[Adapter, ...] = (Gitleaks(), Semgrep(), Trivy(), Ruff(), Eslint(), Gixy())

__all__ = ["ALL", "Adapter", "ToolError"]
