"""Dòng lệnh của auditor."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from auditor import __version__, ai, pipeline, report, reviews, sandbox, server_report
from auditor.live import environment, profile
from auditor.models import AuditResult, Gate
from auditor.sarif import to_sarif
from auditor.workspace import IntakeError

DOCKER_DIR = Path(__file__).parents[2] / "docker"


def main(argv: list[str] | None = None) -> int:
    # Windows mặc định không in được tiếng Việt khi chuyển hướng đầu ra.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (
        IntakeError,
        sandbox.SandboxError,
        ai.AiError,
        reviews.ReviewError,
        profile.ProfileError,
        server_report.ServerReportError,
    ) as error:
        print(f"Lỗi: {error}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="auditor", description="AI Software Auditor")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True)

    setup = commands.add_parser("setup", help="build image công cụ và tải dữ liệu CVE")
    setup.add_argument(
        "--live", action="store_true", help="thêm image kiểm thử ứng dụng đang chạy, khoảng 8 GB"
    )
    setup.set_defaults(run=_setup)

    update = commands.add_parser("update", help="tải dữ liệu CVE mới nhất")
    update.set_defaults(run=_update)

    scan = commands.add_parser("scan", help="audit một thư mục, file ZIP hoặc repo GitHub")
    scan.add_argument("source", help="thư mục, file .zip hoặc https://github.com/...")
    scan.add_argument("-o", "--output", type=Path, default=Path("audit-results"))
    scan.add_argument("--runtime", choices=["auto", "runsc", "runc"], default="auto")
    scan.add_argument(
        "--ai",
        action="store_true",
        help="gửi các đoạn code quanh cảnh báo, đã che secrets, cho Claude xác minh",
    )
    scan.add_argument("--ai-model", default=ai.MODEL)
    scan.add_argument("--ai-max-tokens", type=int, default=200_000)
    scan.add_argument(
        "--reviewed", type=Path, help="danh sách cảnh báo đã xem xét, ví dụ reviewed/du-an.json"
    )
    scan.add_argument(
        "--profile",
        type=Path,
        help="chạy thử ứng dụng trong bản sao riêng theo hồ sơ này, ví dụ profiles/du-an",
    )
    scan.add_argument(
        "--server-report",
        type=Path,
        help="file kết quả của scripts/server_check.sh, tự chạy trên máy chủ",
    )
    scan.set_defaults(run=_scan)

    review = commands.add_parser("review", help="ghi đánh giá một số cảnh báo, chờ xác nhận")
    review.add_argument("findings", type=Path, help="file findings.json của một lần quét")
    review.add_argument("list", type=Path, help="danh sách cần ghi, chưa có thì được tạo")
    review.add_argument("fingerprints", nargs="+", metavar="mã", help="mã cảnh báo trong báo cáo")
    review.add_argument("--reason", required=True, help="vì sao không cần sửa")
    review.add_argument("--by", required=True, help="tên người đánh giá")
    review.set_defaults(run=_review)

    confirm = commands.add_parser("confirm", help="người có trách nhiệm xác nhận các đánh giá")
    confirm.add_argument("list", type=Path)
    confirm.add_argument("fingerprints", nargs="*", metavar="mã", help="bỏ trống là tất cả")
    confirm.add_argument("--by", required=True, help="tên người xác nhận")
    confirm.set_defaults(run=_confirm)
    return parser


def _setup(args: argparse.Namespace) -> int:
    if not DOCKER_DIR.is_dir():
        raise sandbox.SandboxError("Không thấy thư mục docker. Hãy cài bằng `pip install -e .`")
    images = (environment.IMAGE, environment.ZAP_IMAGE) if args.live else None
    sandbox.setup(DOCKER_DIR, live=images)
    print("Đã sẵn sàng.")
    return 0


def _update(_args: argparse.Namespace) -> int:
    sandbox.Sandbox.check_ready()
    return subprocess.run(sandbox.update_command(), check=False).returncode


def _scan(args: argparse.Namespace) -> int:
    if args.ai and args.ai_max_tokens < 1:
        raise ai.AiError("--ai-max-tokens phải lớn hơn 0.")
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
    print(f"{report.GATE_LABEL[result.gate]}. {' '.join(result.gate_reasons)}")
    print(f"Báo cáo: {folder / 'report.html'}")
    return 1 if result.gate is Gate.BLOCKED else 0


def _review(args: argparse.Namespace) -> int:
    try:
        text = args.findings.read_text(encoding="utf-8")
        result = AuditResult.model_validate_json(text)
    except (OSError, ValueError) as error:
        raise reviews.ReviewError(f"Không đọc được {args.findings}: {error}") from error
    exists = args.list.exists()
    entries = reviews.load(args.list) if exists else reviews.ReviewList(project=result.project.name)
    reviews.add(entries, result, args.fingerprints, reason=args.reason, by=args.by)
    reviews.save(args.list, entries)
    print(f"Đã ghi {len(args.fingerprints)} đánh giá vào {args.list}, đang chờ xác nhận.")
    return 0


def _confirm(args: argparse.Namespace) -> int:
    entries = reviews.load(args.list)
    count = reviews.confirm(entries, args.fingerprints, by=args.by)
    reviews.save(args.list, entries)
    print(f"{args.by} đã xác nhận {count} đánh giá trong {args.list}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
