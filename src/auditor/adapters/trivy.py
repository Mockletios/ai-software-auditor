from __future__ import annotations

from collections import defaultdict

from auditor.adapters.base import Adapter, Command, load_json, relative
from auditor.i18n import t
from auditor.models import Finding, Group, Project, Severity, Status

SEVERITY = {
    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
}  # fmt: skip


class Trivy(Adapter):
    name = "Trivy"

    def commands(self, project: Project) -> list[Command]:
        args = [
            "trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig",
            "--cache-dir", "/trivy-cache", "--cache-backend", "memory",
            "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
            "--skip-version-check", "--offline-scan", "/src",
        ]  # fmt: skip
        return [Command(args)]

    def parse(self, output) -> list[Finding]:
        findings: list[Finding] = []
        for result in load_json(output).get("Results") or []:
            path = relative(result["Target"])
            packages = defaultdict(list)
            for item in result.get("Vulnerabilities") or []:
                packages[item["PkgName"], item["InstalledVersion"]].append(item)
            for (package, version), items in packages.items():
                findings.append(self._package(path, package, version, items))
            for item in result.get("Misconfigurations") or []:
                if item.get("Status") == "FAIL":
                    findings.append(self._misconfiguration(path, item))
        return findings

    def _package(self, path: str, package: str, version: str, items: list[dict]) -> Finding:
        """Merge all CVEs of a dependency into one finding, because one upgrade fixes them."""
        items = sorted(items, key=lambda i: (_severity(i).rank, i["VulnerabilityID"]))
        lines = [
            f"{item['VulnerabilityID']} ({_severity(item).value}): {item.get('Title', '')} | "
            + t("fixed in: {version}", version=item.get("FixedVersion") or t("no fix yet"))
            for item in items
        ]
        fixable = any(item.get("FixedVersion") for item in items)
        return Finding(
            tools=[self.name],
            rule=f"dependency/{package}",
            title=t(
                "{package} {version} has {count} known vulnerabilities",
                package=package,
                version=version,
                count=len(items),
            ),
            message=t(
                "The version in use is on the list of published vulnerabilities. The real impact "
                "depends on how the project uses this dependency."
            ),
            severity=_severity(items[0]),
            group=Group.SECURITY,
            # Using a vulnerable version is a fact, the AI does not need to guess.
            status=Status.CONFIRMED,
            path=path,
            cwe=sorted({cwe for item in items for cwe in item.get("CweIDs") or []}),
            fix=t("Upgrade to a version that fixes every vulnerability listed in the evidence.")
            if fixable
            else t("There is no fix yet. Consider another dependency."),
            reference=items[0].get("PrimaryURL", ""),
            evidence="\n".join(lines),
        )

    def _misconfiguration(self, path: str, item: dict) -> Finding:
        cause = item.get("CauseMetadata") or {}
        return Finding(
            tools=[self.name],
            rule=f"misconfig/{item['ID']}",
            title=item["Title"],
            message=item.get("Message") or item.get("Description", ""),
            severity=_severity(item),
            group=Group.INFRASTRUCTURE,
            path=path,
            line=cause.get("StartLine") or 0,
            end_line=cause.get("EndLine") or 0,
            fix=item.get("Resolution", ""),
            reference=item.get("PrimaryURL", ""),
        )


def _severity(item: dict) -> Severity:
    return SEVERITY.get(item.get("Severity", ""), Severity.LOW)
