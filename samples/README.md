# samples

Dự án mẫu có lỗi cài sẵn để kiểm tra auditor có bỏ sót không. Không triển khai.

- [`vulnerable-shop`](vulnerable-shop/README.md): FastAPI, JavaScript, Dockerfile, nginx, 18 lỗi.
- [`live-shop`](live-shop/README.md): ứng dụng chạy được, 8 lỗi về phân quyền, dữ liệu lạ, tải
  và JavaScript.

Danh sách lỗi của `vulnerable-shop` nằm trong `tests/expected_findings.json`.

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên với `vulnerable-shop` (18 lỗi) và `live-shop` (8 lỗi)
