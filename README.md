# AI Software Auditor

Công cụ dòng lệnh kiểm tra chất lượng và bảo mật của một dự án phần mềm, rồi xuất báo cáo HTML bằng tiếng
Việt. Nó chạy nhiều công cụ mã nguồn mở trong container bị khóa, gộp kết quả trùng nhau, và ghi rõ mục nào
**chưa** kiểm tra được thay vì im lặng.

| Chế độ | Cần gì | Kiểm tra gì |
| --- | --- | --- |
| Đọc source | Thư mục, ZIP hoặc địa chỉ GitHub | Lỗ hổng, secrets, thư viện có CVE, lỗi lập trình, Dockerfile, nginx, systemd |
| Chạy thử ứng dụng | Thêm một [hồ sơ](profiles/README.md) do bạn viết | Phân quyền, quy tắc nghiệp vụ, trình duyệt, tải, lỗ hổng web, dữ liệu ngẫu nhiên |
| Máy chủ | File kết quả của [`server_check.sh`](scripts/server_check.sh) | Bản vá, tài khoản, SSH, tường lửa, cổng mở, dịch vụ chạy bằng root |
| AI xác minh | Khóa Claude API, tắt theo mặc định | Đọc lại từng cảnh báo để chỉ ra báo sai |

Tài liệu:

- [Hướng dẫn sử dụng](docs/huong-dan.md): cài đặt, lần quét đầu tiên, đọc báo cáo, đưa vào CI, xử lý sự cố.
- [Quy trình hoạt động](docs/quy-trinh.md): từng bước từ lúc nhận source tới lúc ra báo cáo.
- [Danh sách kiểm tra](docs/kiem-tra.md): mỗi mục kiểm tra cái gì, bằng cách nào, và không kiểm tra được gì.
- [Viết hồ sơ chạy thử](profiles/README.md): từng bước để thử ứng dụng của bạn.

## Bắt đầu nhanh

Cần Python 3.11 trở lên, Git và Docker đang chạy. Trên Windows dùng Docker Desktop với WSL2.

```
git clone https://github.com/Mockletios/ai-software-auditor
cd ai-software-auditor
python -m venv .venv
.venv\Scripts\activate          # Linux, macOS: source .venv/bin/activate
pip install -e .
auditor setup                   # build image công cụ, tải dữ liệu CVE
auditor scan samples/vulnerable-shop
```

Mở `audit-results/vulnerable-shop-<thời gian>/report.html`. Đây là dự án mẫu có lỗi cài sẵn, nên kết quả
đúng là "Chưa được release". Sau đó quét dự án của bạn:

```
auditor scan C:\dev\du-an
```

## Giới hạn cần biết

- Báo cáo không có lỗi nghiêm trọng **không** có nghĩa là phần mềm an toàn. Nó chỉ nói về các mục ghi "Đã
  kiểm tra". Công cụ không thay được người đánh giá bảo mật.
- Chỉ quét phần mềm của bạn hoặc phần mềm bạn được phép kiểm tra.
- Khi chỉ đọc source, auditor không chạy code của dự án. Với `--profile`, code của dự án **được chạy** trong
  container, nên chỉ dùng với dự án bạn tin tưởng.
- Đừng chạy auditor trên máy chủ production. Phần chạy thử chỉ hỗ trợ ứng dụng web có OpenAPI, đăng nhập
  bằng Bearer token và database PostgreSQL.
- Điểm số là quy ước để so giữa các lần quét, không phải chứng nhận.

## Giấy phép

Code trong repo này dùng [Apache-2.0](LICENSE). Các công cụ mà nó gọi có giấy phép riêng. Repo không chứa
chúng, `auditor setup` tải chúng về máy bạn.

| Công cụ | Giấy phép |
| --- | --- |
| Trivy, ZAP, Playwright | Apache-2.0 |
| Gitleaks, Ruff, ESLint, Schemathesis | MIT |
| Gixy (gixy-ng), Hypothesis | MPL-2.0 |
| Semgrep | LGPL-2.1 |
| k6 | AGPL-3.0 |
| Bộ rule của Semgrep | [Semgrep Rules License](https://semgrep.dev/legal/rules-license), không phải mã nguồn mở |

**Lưu ý về bộ rule của Semgrep:** bạn chỉ được dùng cho công việc nội bộ của mình. Bạn không được phân phối
bộ rule hoặc cung cấp nó cho người khác như một dịch vụ. Vì vậy đừng đẩy image `security-audit-tools:local`
lên registry công khai, và đừng mở dịch vụ quét code cho khách hàng bằng bộ rule này.

## Phát triển

Đọc [CONTRIBUTING.md](CONTRIBUTING.md) trước khi gửi thay đổi. Báo lỗ hổng theo [SECURITY.md](SECURITY.md).

| Thư mục | Nội dung |
| --- | --- |
| [`src/auditor`](src/auditor/README.md) | Chương trình chính |
| [`src/auditor/adapters`](src/auditor/adapters/README.md) | Kết nối từng công cụ quét |
| [`src/auditor/live`](src/auditor/live/README.md) | Chạy thử ứng dụng trong bản sao riêng |
| [`profiles`](profiles/README.md) | Cách viết hồ sơ chạy thử, và nơi để hồ sơ của bạn |
| [`reviewed`](reviewed/README.md) | Nơi để danh sách cảnh báo đã xem xét |
| [`docker`](docker/README.md) | Image chứa công cụ |
| [`samples`](samples/README.md) | Dự án mẫu có lỗi cài sẵn |
| [`tests`](tests/README.md) | Kiểm thử |
| [`docs`](docs) | Hướng dẫn, quy trình, danh sách kiểm tra |
| `scripts` | `server_check.sh` kiểm tra máy chủ, `sync.py` đồng bộ với GitHub, `check_changelog.py` chạy trong CI |

## Changelog / Cập nhật

- 2026-12-24 · Bản 0.7.0: bản mã nguồn mở đầu tiên, có tài liệu và script kiểm tra máy chủ dùng chung (`docs/`, `scripts/server_check.sh`)
