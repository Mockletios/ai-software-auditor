# Đóng góp

Cảm ơn bạn muốn giúp. Issue và pull request viết bằng tiếng Việt hoặc tiếng Anh đều được. Code, tài liệu và
thông báo trong repo dùng tiếng Việt.

## Chuẩn bị

```
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -m "not docker"          # vài giây, không cần Docker
auditor setup --live            # một lần, khoảng 11 GB
pytest -m docker                # khi đổi công cụ, sandbox, docker/ hoặc phần chạy thử
```

## Quy tắc

- Đọc README của module bạn sắp sửa.
- Mỗi thay đổi có test. Giảm báo sai thì phải có test cho cả trường hợp lỗi thật vẫn được giữ.
- Không làm yếu các [nguyên tắc](docs/quy-trinh.md#nguyên-tắc). Ví dụ: không xóa cảnh báo, không chạy code của
  dự án khi chỉ đọc source, không ghi "đã kiểm tra" khi công cụ lỗi.
- Không đưa source, báo cáo, hồ sơ hay khóa của dự án thật vào issue, pull request hoặc test.
- Thêm một dòng vào `## Changelog / Cập nhật` trong README của module bị sửa, mới nhất ở trên cùng:

  ```
  - YYYY-MM-DD · PR #N · Làm được gì hoặc sửa lỗi gì (file chính)
  ```

  CI chặn PR thiếu dòng này. Chỉ sửa file `.md` thì không cần. Sửa rất nhỏ trong code thì thêm
  `[no-changelog]` vào tiêu đề PR.

## Thêm một công cụ quét

1. Viết lớp `Adapter` trong `src/auditor/adapters`, thêm vào `ALL`.
2. Cài công cụ trong `docker/`, ghim phiên bản bằng digest hoặc hash. Ghi giấy phép vào README.
3. Thêm vào `build_coverage` trong `pipeline.py` và vào `docs/kiem-tra.md`.
4. Thêm một lỗi cài sẵn vào `samples/vulnerable-shop` và `tests/expected_findings.json`.

Đóng góp của bạn được phát hành theo giấy phép [Apache-2.0](LICENSE).
