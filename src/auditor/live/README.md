# live

Chạy thử ứng dụng trong một bản sao riêng, chỉ dùng khi có `scan --profile`. Bản sao gồm database
trống, dịch vụ ngoài giả lập và chính ứng dụng, trong một mạng Docker không ra được Internet. Không
container nào mở cổng ra máy chủ, và mọi thứ bị xóa khi chạy xong.

| File | Việc |
| --- | --- |
| `profile.py` | Đọc và kiểm tra `profile.toml` của hồ sơ |
| `environment.py` | Dựng, chạy lệnh trong mạng riêng, rồi xóa bản sao |
| `checks.py` | Chạy từng nhóm kiểm thử, đổi kết quả thành cảnh báo |
| `kit/` | Code chạy bên trong container kiểm thử |

Thứ tự kiểm thử:

1. **Phân quyền API**: gọi mọi route trong OpenAPI bằng khách chưa đăng nhập, và mọi route admin bằng
   người dùng thường. Route phải trả về 401 hoặc 403, trừ route ghi trong mục `public` của hồ sơ.
2. **Quy tắc nghiệp vụ**: các hàm `@rule` trong `rules.py` của hồ sơ.
3. **Playwright**: các hàm `@rule` trong `browser.py`, dùng trình duyệt thật qua HTTPS.
4. **k6**: chạy `load.js` với số người dùng và thời gian ghi trong hồ sơ. Đo p95, p99, tỷ lệ lỗi, thời
   gian hồi phục, và đọc lại dữ liệu vừa ghi. Trần là 200 người dùng và 10 phút.
5. **Dữ liệu sau khi thử tải**: các hàm `@rule` trong `load_check.py`, gửi nhiều yêu cầu cùng lúc.
6. **ZAP**: tìm lỗ hổng web bằng quét thụ động và chủ động, với quyền của người dùng thường.
7. **Schemathesis**: gửi dữ liệu ngẫu nhiên vào mọi route. Chạy cuối vì làm bẩn database.

Quy tắc sai (`expect`) là vi phạm. Lỗi khác trong lúc chạy quy tắc nghĩa là chưa kiểm tra được, và cả
nhóm được ghi là "Lỗi". Thông báo lỗi của ứng dụng không được chép vào báo cáo vì có thể chứa dữ liệu.

Build image của ứng dụng là bước duy nhất có mạng. Bước này chỉ nhận các file ghi trong `copy_files`,
thường là file khai báo thư viện, không nhận code của dự án.

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên. Kiểm tra phân quyền báo lỗi khi `whoami` không phân biệt được người đã đăng nhập, `copy_files` giữ nguyên thư mục (`checks.py`, `environment.py`, `kit/run_access.py`)
