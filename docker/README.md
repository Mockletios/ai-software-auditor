# docker

Image `security-audit-tools:local` chứa mọi công cụ quét. `auditor setup` build image này và tải dữ
liệu CVE vào volume `security-audit-trivy`. Image có bộ rule Semgrep chỉ được dùng nội bộ, nên không
đẩy lên registry công khai.

| File | Việc |
| --- | --- |
| `Dockerfile` | Các bước build. Image gốc ghim bằng digest |
| `fetch_tools.py` | Tải Trivy, Gitleaks và rule Semgrep, kiểm tra SHA-256 |
| `requirements.in`, `requirements.txt` | Công cụ Python, ghim bằng hash |
| `live/` | Image riêng để chạy thử ứng dụng, build bằng `auditor setup --live` |
| `eslint/` | ESLint và cấu hình cố định, không dùng cấu hình của dự án được audit |

Quét chính repo này sẽ thấy CVE của `mcp` và `wcmatch`. Semgrep bắt buộc đúng các phiên bản đó. Auditor không bật
máy chủ MCP của Semgrep và container không có mạng, nên chờ bản Semgrep mới.

Đổi phiên bản công cụ: sửa ở đây, chạy `auditor setup`, rồi `pytest -m docker`.

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên với Semgrep 1.190.0, Gitleaks 8.30.1, Trivy 0.77.0, Ruff 0.17.8, ESLint 10.17.0, gixy-ng 0.2.71, Playwright 1.66.1, Schemathesis 4.36.5, Hypothesis 6.177.3, k6 2.4.0, ZAP 2.17.1
