# adapters

Mỗi công cụ quét là một lớp `Adapter`: `commands()` cho biết lệnh cần chạy trong sandbox, `parse()`
đổi kết quả sang `Finding`. Kết quả không đọc được phải báo lỗi, không được coi là sạch.

| File | Công cụ | Ghi chú |
| --- | --- | --- |
| `semgrep.py` | Semgrep | Chỉ giữ rule bảo mật và rule về tính đúng. Rule kém chắc chắn bị hạ một mức |
| `gitleaks.py` | Gitleaks | Quét file hiện tại và lịch sử Git |
| `trivy.py` | Trivy | Thư viện có CVE và Dockerfile. Bỏ qua thư viện không ghi phiên bản cố định |
| `ruff.py` | Ruff | Python |
| `eslint.py` | ESLint | JavaScript, TypeScript |
| `gixy.py` | Gixy | Cấu hình nginx |

Thêm công cụ: viết lớp mới, thêm vào `ALL` trong `__init__.py`, cài vào image ở `docker/`, thêm vào
`build_coverage` trong `pipeline.py`, rồi thêm một lỗi cài sẵn vào `samples/`.

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên với Semgrep, Gitleaks, Trivy, Ruff, ESLint, Gixy
