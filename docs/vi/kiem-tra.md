# Danh sách kiểm tra

[English](../checks.md) · **Tiếng Việt**

Tên ở cột đầu là tên trong bảng phạm vi của báo cáo khi dùng `--lang vi`.

## Đọc source

| Mục | Công cụ | Kiểm tra gì, bằng cách nào | Không kiểm tra được |
| --- | --- | --- | --- |
| Lỗ hổng trong source code | Semgrep | So code với bộ rule bảo mật và rule về tính đúng: SQL injection, chèn lệnh, XSS, đọc file tùy ý, mã hóa yếu, đọc dữ liệu không an toàn. Python, JavaScript, TypeScript, Go, Java, Kotlin, PHP, Ruby, Rust, C#, C, Scala, Swift, Bash | Lỗi logic riêng của ứng dụng, luồng dữ liệu đi qua nhiều file |
| Secrets bị lộ | Gitleaks | Tìm khóa API, token, khóa riêng trong file hiện tại và mọi commit cũ | Mật khẩu không có định dạng dễ nhận ra. Khóa còn hoạt động hay không |
| Lỗ hổng trong thư viện | Trivy | Tra phiên bản trong file lock với dữ liệu CVE. Gộp mọi CVE của một thư viện thành một lỗi, kèm bản đã sửa | Thư viện không có phiên bản cố định. Code của bạn có gọi tới phần bị lỗi hay không |
| Lỗi lập trình, code thừa, code phức tạp | Ruff, ESLint | Biến không tồn tại, biến và import thừa, cú pháp hỏng, `eval`, hàm quá nhiều nhánh | Ngôn ngữ khác Python, JavaScript, TypeScript. Thư mục `build`, `dist` và file `.min.js` |
| Dockerfile | Trivy | Chạy bằng root, image `latest`, thiếu HEALTHCHECK. File Terraform và Kubernetes cũng được quét, nếu có | Nội dung image đã build |
| Cấu hình nginx | Gixy | Đường dẫn `alias` đọc được file ngoài ý muốn, chèn header, lộ phiên bản | File `include` nằm ngoài source |
| File systemd | Auditor | Dịch vụ chạy bằng root, thiếu `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp` | Cấu hình bổ sung chỉ có trên máy chủ |

Mức của cảnh báo:

- Semgrep: ERROR là High, WARNING là Medium, INFO là Low. Rule kém chắc chắn hoặc khó xảy ra bị hạ một mức,
  trừ khi hậu quả nặng. Rule chỉ gợi ý đọc lại code thì tối đa là Medium.
- Gitleaks: High. Chuỗi trông giống khóa nằm trong code test thì là Medium. Khóa đúng định dạng của một nhà
  cung cấp vẫn là High dù nằm trong test.
- Trivy: theo mức của CVE.
- Ruff, ESLint: lỗi làm chương trình hỏng và rule bảo mật đáng ngờ là Medium, còn lại là Low.
- Cảnh báo khác trong code test bị hạ xuống Low.
- Câu SQL Python ghép chuỗi bị hạ xuống Low khi auditor lần được mọi chỗ gán và thấy tất cả là hằng số trong
  code. Gặp thứ không chắc thì giữ nguyên mức.

## Chạy thử ứng dụng (`--profile`)

| Mục | Cách kiểm tra | Khi nào là lỗi |
| --- | --- | --- |
| Đăng nhập và phân quyền | Gọi mọi route trong OpenAPI khi chưa đăng nhập, và mọi route admin bằng người dùng thường. Route có tham số được điền số 1 hoặc UUID ngẫu nhiên | Route trả lời khác 401 và 403 mà không nằm trong `public`. Trả 2xx là High, còn lại là Medium vì yêu cầu đã qua được bước kiểm tra quyền |
| Quy tắc nghiệp vụ | Chạy từng hàm trong `rules.py` của bạn | Hàm `expect` sai. Mức do bạn đặt |
| Workflow trên trình duyệt | Chạy `browser.py` bằng Chromium thật, qua HTTPS với tên miền giả | `expect` sai, ví dụ trang có lỗi JavaScript hoặc lỗi 5xx |
| Khả năng chịu tải | k6 tăng dần tới số người dùng trong hồ sơ. Đo p95, p99, tỷ lệ lỗi và thời gian trở lại bình thường | Vượt `p95_ms` hoặc `error_rate`, hoặc sau 60 giây chưa trở lại bình thường |
| Không trùng, không mất dữ liệu khi có tải | `load.js` đọc lại dữ liệu vừa ghi. `load_check.py` gửi nhiều yêu cầu giống nhau cùng lúc | Ghi báo thành công mà đọc không thấy là Critical |
| Quét lỗ hổng web từ bên ngoài | ZAP đi qua các trang và route, rồi thử tấn công như XSS, chèn lệnh, với quyền của người dùng thường | Theo mức của ZAP. Ghi chú thông tin không tính là lỗi |
| API với dữ liệu lạ | Schemathesis gửi dữ liệu ngẫu nhiên và dữ liệu biên vào mọi route trong OpenAPI | Trả về 5xx, trừ 501 và 503. Cảnh báo chỉ ra dòng code gây lỗi, lấy từ log |

Không kiểm tra được: route không có trong OpenAPI, đăng nhập chỉ bằng cookie hoặc Basic (ZAP và Schemathesis
dùng Bearer token), WebSocket, việc xem dữ liệu của người khác nếu bạn không viết quy tắc cho nó, tốc độ của
máy chủ thật.

## Máy chủ (`--server-report`)

| Mục của `server_check.sh` | FAIL, thành High | WARN, thành Medium |
| --- | --- | --- |
| Cập nhật hệ điều hành (Debian, Ubuntu) | Có bản vá bảo mật chưa cài | Cần khởi động lại |
| Tài khoản và sudo | UID 0 ngoài root, tài khoản trống mật khẩu | Quy tắc sudo `NOPASSWD` |
| SSH | Root đăng nhập được bằng mật khẩu, nhận mật khẩu trống | Nhận mật khẩu, root đăng nhập được bằng khóa, bật X11Forwarding |
| Tường lửa, chống dò mật khẩu | | Không thấy tường lửa, không có fail2ban khi SSH nhận mật khẩu |
| Cổng mở ra ngoài | Database hoặc Docker nghe trên địa chỉ ngoài máy mà không có tường lửa | Như bên trái nhưng có tường lửa |
| Dịch vụ chạy bằng root | | Dịch vụ tự cài trong `/etc/systemd/system` chạy bằng root |
| Docker | | Container `privileged` hoặc được dùng `docker.sock` |
| Quyền file của ứng dụng | Mọi tài khoản đọc được `.env` hoặc khóa | Mọi tài khoản sửa được file |

Script không kiểm tra tường lửa của nhà cung cấp máy chủ, từng quy tắc của tường lửa trên máy, bản sao lưu,
chứng chỉ TLS, hay phần mềm độc hại.

## Auditor tự được kiểm tra thế nào

| Bài test | Chứng minh gì |
| --- | --- |
| [`vulnerable-shop`](../../samples/vulnerable-shop) có 18 lỗi cài sẵn | Bỏ sót một lỗi trong [`expected_findings.json`](../../tests/expected_findings.json) là test hỏng |
| [`live-shop`](../../samples/live-shop) có 8 lỗi cài sẵn | Phần chạy thử tìm đủ lỗi, và không báo gì trên bản đã sửa (`FIXED=1`) |
| `tests/test_docker.py` | Container thật không có mạng, không ghi được source, không thấy secrets của máy |
| `tests/test_live_docker.py` | Bản sao không ra được Internet, và bị xóa sạch sau khi chạy |
| `tests/test_triage.py` | Mỗi cách hạ mức có test cho cả trường hợp lỗi thật phải giữ nguyên |

Các bài test này chứng minh auditor tìm được những lỗi đã biết, không chứng minh nó tìm được mọi lỗi.
