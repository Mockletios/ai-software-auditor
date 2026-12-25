"""Command line of the auditor."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from auditor import __version__, ai, i18n, pipeline, report, reviews, sandbox, server_report
from auditor.i18n import t
from auditor.live import environment, profile
from auditor.models import AuditResult, Gate
from auditor.sarif import to_sarif
from auditor.workspace import IntakeError

DOCKER_DIR = Path(__file__).parents[2] / "docker"


def main(argv: list[str] | None = None) -> int:
    # Windows cannot print Vietnamese to a redirected output by default.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)
    try:
        i18n.use(args.lang)
        return args.run(args)
    except (
        i18n.LanguageError,
        IntakeError,
        sandbox.SandboxError,
        ai.AiError,
        reviews.ReviewError,
        profile.ProfileError,
        server_report.ServerReportError,
    ) as error:
        print(t("Error: {error}", error=error), file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="auditor", description="AI Software Auditor")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--lang",
        choices=i18n.LANGUAGES,
        default=os.environ.get("AUDITOR_LANG") or i18n.DEFAULT,
        help="language of reports and messages, default: AUDITOR_LANG or en",
    )

    def command(name: str, text: str) -> argparse.ArgumentParser:
        return commands.add_parser(name, help=text, parents=[common])

    setup = command("setup", "build the tool image and download CVE data")
    setup.add_argument(
        "--live", action="store_true", help="also build the images that test a running app, ~8 GB"
    )
    setup.set_defaults(run=_setup)

    update = command("update", "download the latest CVE data")
    update.set_defaults(run=_update)

    scan = command("scan", "audit a folder, a ZIP file or a GitHub repository")
    scan.add_argument("source", help="folder, .zip file or https://github.com/...")
    scan.add_argument("-o", "--output", type=Path, default=Path("audit-results"))
    scan.add_argument("--runtime", choices=["auto", "runsc", "runc"], default="auto")
    scan.add_argument(
        "--ai",
        action="store_true",
        help="send the code around each finding, with secrets masked, to Claude for review",
    )
    scan.add_argument("--ai-model", default=ai.MODEL)
    scan.add_argument("--ai-max-tokens", type=int, default=200_000)
    scan.add_argument(
        "--reviewed", type=Path, help="list of reviewed findings, such as reviewed/my-app.json"
    )
    scan.add_argument(
        "--profile",
        type=Path,
        help="run the app in an isolated copy described by this profile, such as profiles/my-app",
    )
    scan.add_argument(
        "--server-report",
        type=Path,
        help="output of scripts/server_check.sh, which you run on the server yourself",
    )
    scan.set_defaults(run=_scan)

    review = command("review", "record a judgement on findings, to be confirmed")
    review.add_argument("findings", type=Path, help="findings.json of a scan")
    review.add_argument("list", type=Path, help="list to write, created if it does not exist")
    review.add_argument("fingerprints", nargs="+", metavar="id", help="finding ids in the report")
    review.add_argument("--reason", required=True, help="why it does not need a fix")
    review.add_argument("--by", required=True, help="name of the reviewer")
    review.set_defaults(run=_review)

    confirm = command("confirm", "the person in charge confirms the judgements")
    confirm.add_argument("list", type=Path)
    confirm.add_argument("fingerprints", nargs="*", metavar="id", help="leave empty for all")
    confirm.add_argument("--by", required=True, help="name of the person who confirms")
    confirm.set_defaults(run=_confirm)
    return parser


def _setup(args: argparse.Namespace) -> int:
    if not DOCKER_DIR.is_dir():
        raise sandbox.SandboxError(t("No docker folder. Install with `pip install -e .`"))
    images = (environment.IMAGE, environment.ZAP_IMAGE) if args.live else None
    sandbox.setup(DOCKER_DIR, live=images)
    print(t("Ready."))
    return 0


def _update(_args: argparse.Namespace) -> int:
    sandbox.Sandbox.check_ready()
    return subprocess.run(sandbox.update_command(), check=False).returncode


def _scan(args: argparse.Namespace) -> int:
    if args.ai and args.ai_max_tokens < 1:
        raise ai.AiError(t("--ai-max-tokens must be greater than 0."))
    provider = ai.ClaudeProvider(args.ai_model) if args.ai else None
    reviewed = reviews.load(args.reviewed) if args.reviewed else None
    server = server_report.load(args.server_report) if args.server_report else None
    live = profile.load(args.profile) if args.profile else None
    result = pipeline.audit(
        args.source,
        runtime=args.runtime,
        provider=provider,
        ai_max_tokens=args.ai_max_tokens,
        reviewed=reviewed,
        profile=live,
        server=server,
        progress=lambda text: print(f"  {text}", file=sys.stderr),
    )
    slug = re.sub(r"[^\w.-]+", "-", result.project.name).strip(".-") or "audit"
    folder = args.output / f"{slug}-{result.started_at:%Y%m%d-%H%M%S}"
    folder.mkdir(parents=True)
    (folder / "report.html").write_text(report.render(result), encoding="utf-8")
    (folder / "findings.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    sarif = json.dumps(to_sarif(result), ensure_ascii=False, indent=2)
    (folder / "findings.sarif").write_text(sarif, encoding="utf-8")
    print(f"{t(report.GATE_LABEL[result.gate])}. {' '.join(result.gate_reasons)}")
    print(t("Report: {path}", path=folder / "report.html"))
    return 1 if result.gate is Gate.BLOCKED else 0


def _review(args: argparse.Namespace) -> int:
    try:
        text = args.findings.read_text(encoding="utf-8")
        result = AuditResult.model_validate_json(text)
    except (OSError, ValueError) as error:
        message = t("Cannot read {path}: {error}", path=args.findings, error=error)
        raise reviews.ReviewError(message) from error
    exists = args.list.exists()
    entries = reviews.load(args.list) if exists else reviews.ReviewList(project=result.project.name)
    reviews.add(entries, result, args.fingerprints, reason=args.reason, by=args.by)
    reviews.save(args.list, entries)
    print(
        t(
            "Wrote {count} judgements to {path}, waiting for confirmation.",
            count=len(args.fingerprints),
            path=args.list,
        )
    )
    return 0


def _confirm(args: argparse.Namespace) -> int:
    entries = reviews.load(args.list)
    count = reviews.confirm(entries, args.fingerprints, by=args.by)
    reviews.save(args.list, entries)
    print(
        t(
            "{name} confirmed {count} judgements in {path}.",
            name=args.by,
            count=count,
            path=args.list,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
