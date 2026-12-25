"""Downloads Trivy, Gitleaks and the Semgrep rules at build time and checks their SHA-256."""

import hashlib
import io
import pathlib
import sys
import tarfile
import urllib.request

SHA256 = {
    ("trivy", "amd64"): "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
    ("trivy", "arm64"): "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
    ("gitleaks", "amd64"): "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    ("gitleaks", "arm64"): "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
}
# Only the rule folders that are used, without their test files.
RULE_DIRS = {
    "bash",
    "c",
    "csharp",
    "go",
    "java",
    "javascript",
    "kotlin",
    "php",
    "python",
    "ruby",
    "rust",
    "scala",
    "swift",
    "typescript",
}


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
        return response.read()


def fetch_binary(name: str, arch: str, url: str, out: pathlib.Path) -> None:
    data = download(url)
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[(name, arch)]:
        sys.exit(f"SHA-256 of {name} does not match: {digest}")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        target = out / name
        target.write_bytes(tar.extractfile(name).read())
        target.chmod(0o755)


def fetch_rules(commit: str, out: pathlib.Path) -> None:
    # The address has the commit SHA, so its content is fixed. The hash of GitHub's archive is not.
    data = download(f"https://codeload.github.com/semgrep/semgrep-rules/tar.gz/{commit}")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar.getmembers():
            parts = pathlib.PurePosixPath(member.name).parts[1:]
            if not member.isfile() or not parts:
                continue
            is_rule = parts[0] in RULE_DIRS and parts[-1].endswith((".yaml", ".yml"))
            is_rule = is_rule and ".test." not in parts[-1]
            if ".." in parts or not (is_rule or parts == ("LICENSE",)):
                continue
            target = out.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(member).read())


def main() -> None:
    arch, trivy, gitleaks, rules_commit = sys.argv[1:]
    out = pathlib.Path("/out/bin")
    out.mkdir(parents=True)
    trivy_arch = {"amd64": "64bit", "arm64": "ARM64"}[arch]
    gitleaks_arch = {"amd64": "x64", "arm64": "arm64"}[arch]
    releases = "https://github.com/{}/releases/download/v{}/{}"
    fetch_binary(
        "trivy",
        arch,
        releases.format("aquasecurity/trivy", trivy, f"trivy_{trivy}_Linux-{trivy_arch}.tar.gz"),
        out,
    )
    fetch_binary(
        "gitleaks",
        arch,
        releases.format(
            "gitleaks/gitleaks", gitleaks, f"gitleaks_{gitleaks}_linux_{gitleaks_arch}.tar.gz"
        ),
        out,
    )
    fetch_rules(rules_commit, pathlib.Path("/out/semgrep-rules"))


main()
