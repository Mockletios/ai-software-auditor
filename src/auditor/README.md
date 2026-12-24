# auditor

Gói Python nhận source, quét trong sandbox và xuất báo cáo. Luồng chạy nằm trong `pipeline.py`:

nhận source → nhận diện → quét → gộp → hạ mức theo ngữ cảnh → chạy thử ứng dụng (nếu có hồ sơ) → đối chiếu danh sách đã xem xét → AI (nếu bật) → chấm điểm → báo cáo

| File | Việc |
| --- | --- |
| `cli.py` | Lệnh `setup`, `update`, `scan`, `review`, `confirm` và mã thoát |
| `pipeline.py` | Nối các bước, lập bảng "đã kiểm tra gì" |
| `workspace.py` | Chép thư mục, ZIP hoặc repo GitHub vào thư mục tạm, có giới hạn, bỏ những thứ dự án dùng để tắt cảnh báo |
| `detect.py` | Nhận diện ngôn ngữ, framework, thư viện thiếu phiên bản cố định |
| `git_state.py` | Nhánh, commit và số commit còn thiếu so với nhánh chính, đọc trong sandbox |
| `sandbox.py` | Chạy container không mạng, không quyền |
| `live/` | Chạy thử ứng dụng trong bản sao riêng, xem [README riêng](live/README.md) |
| `systemd.py` | Dịch vụ chạy bằng root hoặc thiếu lớp bảo vệ |
| `server_report.py` | Đọc file kết quả kiểm tra máy chủ, từ chối file thiếu hoặc cũ |
| `adapters/` | Mỗi công cụ quét một lớp, xem [README riêng](adapters/README.md) |
| `merge.py` | Gộp lỗi trùng, tạo mã nhận dạng ổn định |
| `triage.py` | Hạ mức cảnh báo trong code test và câu SQL chỉ ghép hằng số |
| `constant_sql.py` | Đọc cây cú pháp Python để biết câu SQL có ghép dữ liệu lạ không |
| `reviews.py` | Danh sách cảnh báo đã xem xét, do người chạy đưa vào |
| `redact.py` | Che secrets |
| `ai.py` | Claude xác minh cảnh báo, chỉ chạy với `--ai` |
| `scoring.py` | Điểm quy ước và cổng release |
| `report.py`, `templates/` | Báo cáo HTML |
| `sarif.py` | Xuất SARIF |
| `models.py` | Định dạng chung |

`constant_sql.py` chỉ trả lời "đúng" khi theo được mọi chỗ gán của biến. Gặp thứ không chắc thì cảnh
báo giữ nguyên mức cũ. Nó chỉ hiểu Python.

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên. Comment tắt cảnh báo của Trivy trong source bị bỏ qua, câu SQL dùng danh sách bị hàm khác sửa không còn bị hạ mức, thư viện Ruby, Rust, PHP, Gradle thiếu file lock ghi là chưa kiểm tra, che cả địa chỉ IPv6 (`workspace.py`, `constant_sql.py`, `detect.py`, `server_report.py`)
