# tests

| File | Kiểm tra |
| --- | --- |
| `test_core.py` | Nhận diện, che secrets, gộp, chấm điểm, AI, báo cáo |
| `test_adapters.py` | Đọc kết quả của từng công cụ |
| `test_triage.py` | Hạ mức cảnh báo mà không che lỗi thật |
| `test_reviews.py` | Danh sách đã xem xét không che cảnh báo mới, file đã đổi hoặc lỗi nặng |
| `test_infrastructure.py` | File systemd và kết quả kiểm tra máy chủ |
| `test_live.py` | Hồ sơ chạy thử, đổi kết quả thành cảnh báo |
| `test_live_docker.py` | Chạy `live-shop` trong Docker, cần `auditor setup --live` |
| `test_git_state.py` | Báo cáo nói rõ khi quét code cũ hoặc không biết nhánh |
| `test_workspace.py` | Nhận ZIP, thư mục và GitHub an toàn |
| `test_sync.py` | Lệnh đồng bộ không làm mất code |
| `test_docs.py` | Mỗi module có README và changelog |
| `test_docker.py` | Sandbox thật, đủ 18 lỗi cài sẵn, và `server_check.sh`. Cần chạy `auditor setup` trước |

`sample.py` ghép khóa giả lúc chạy, nên repo không có chuỗi nào giống secrets thật.

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên. Thêm test cho comment tắt cảnh báo và `server_check.sh` (`test_docker.py`, `test_workspace.py`)
