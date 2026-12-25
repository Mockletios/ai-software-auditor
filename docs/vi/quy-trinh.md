# Quy trình hoạt động

[English](../how-it-works.md) · **Tiếng Việt**

```
source ─> 1 chép sạch ─> 2 nhận diện ─> 3 quét trong sandbox ─> 4 gộp ─> 5 hạ mức
                                                                              │
báo cáo <─ 10 chấm điểm <─ 9 AI (nếu bật) <─ 8 đã xem xét <─ 7 máy chủ <─ 6 chạy thử (nếu có hồ sơ)
```

Code của luồng này nằm trong [`pipeline.py`](../../src/auditor/pipeline.py).

| Bước | Việc | File |
| --- | --- | --- |
| 1 | Chép source vào thư mục tạm. Không theo symlink, chặn đường dẫn thoát ra ngoài và ZIP nén quá mức. Bỏ `node_modules`, `venv` và tương tự. Bỏ các file và comment mà dự án dùng để tắt cảnh báo | `workspace.py` |
| 2 | Đọc tên file và file khai báo để biết ngôn ngữ, framework, file lock, Dockerfile, nginx, systemd. Đọc nhánh, commit và số commit còn thiếu so với nhánh chính | `detect.py`, `git_state.py` |
| 3 | Chạy từng công cụ trong container riêng, hai công cụ một lúc. Công cụ không áp dụng cho dự án thì ghi "Không áp dụng" | `sandbox.py`, `adapters/`, `systemd.py` |
| 4 | Hai công cụ cùng báo một lỗi ở một chỗ thì gộp làm một | `merge.py` |
| 5 | Hạ mức cảnh báo ít nguy hiểm theo ngữ cảnh, và ghi lý do | `triage.py`, `constant_sql.py` |
| 6 | Dựng bản sao của ứng dụng, chạy bảy nhóm kiểm thử, xóa bản sao | `live/` |
| 7 | Đọc file kết quả của script máy chủ | `server_report.py` |
| 8 | Che secrets, tạo mã cho từng cảnh báo, đối chiếu danh sách đã xem xét | `redact.py`, `merge.py`, `reviews.py` |
| 9 | Gửi đoạn code đã che secrets cho Claude để nhận xét | `ai.py` |
| 10 | Lập bảng phạm vi, chấm điểm, quyết định cổng release, xuất HTML, JSON, SARIF | `scoring.py`, `report.py`, `sarif.py` |

## Sandbox của phần đọc source

Source được audit là dữ liệu không tin cậy. Mỗi công cụ chạy trong một container:

- không có mạng, không thấy file hay biến môi trường của máy bạn;
- source và hệ thống file chỉ đọc, chỉ ghi được vào `/tmp` trong RAM;
- user không đặc quyền, bỏ mọi quyền đặc biệt của Linux;
- tối đa 4 GB RAM, 2 CPU, 512 tiến trình, 15 phút, 200 MB kết quả.

Không chạy code của dự án. Không nạp cấu hình của nó, vì file cấu hình của ESLint chẳng hạn là code. Nếu
Docker có [gVisor](https://gvisor.dev/docs) (`runsc`) thì auditor tự dùng để cách ly mạnh hơn.

Chỉ các bước sau dùng mạng: `auditor setup` và `auditor update`, tải repo khi bạn đưa địa chỉ GitHub, build
image của ứng dụng khi có hồ sơ, và gọi Claude API khi có `--ai`.

## Bản sao của phần chạy thử

```
┌──────────── mạng Docker riêng, không ra Internet, không mở cổng ra máy bạn ────────────┐
│  máy kiểm thử ──> ứng dụng ──> PostgreSQL trống                                        │
│                        └─────> dịch vụ ngoài giả lập (email, thanh toán...)            │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

1. Build image từ Dockerfile của hồ sơ. Bước này có mạng, nhưng chỉ nhận các file ghi trong `copy_files`.
2. Tạo mạng riêng, bật database trống với mật khẩu ngẫu nhiên, bật dịch vụ giả lập với chứng chỉ tự tạo.
3. Chạy các lệnh `prepare`, ví dụ tạo bảng và tài khoản giả.
4. Bật ứng dụng với source chỉ đọc, đợi route `ready` trả lời, lấy mô tả OpenAPI.
5. Chạy lần lượt: phân quyền, quy tắc nghiệp vụ, trình duyệt, tải, dữ liệu sau khi tải, ZAP, Schemathesis.
   Schemathesis chạy cuối vì làm bẩn database.
6. Xóa container, mạng, image và thư mục tạm, kể cả khi có lỗi.

## Nguyên tắc

- **Không nói là đã kiểm tra khi chưa chắc.** Công cụ lỗi, kết quả không đọc được, thư viện không rõ phiên
  bản hoặc phiên đăng nhập thử bị hỏng đều làm mục đó ghi "Chưa".
- **Không xóa cảnh báo.** Chỉ hạ mức kèm lý do. Danh sách đã xem xét và AI cũng không xóa được gì.
- **Dự án được audit không tự khen mình được.** File và comment tắt cảnh báo của nó bị bỏ qua. Hồ sơ và danh
  sách đã xem xét do người chạy đưa vào, không đọc từ source.
- **AI không quyết định.** Lỗi Critical và High vẫn cần người xem dù AI nói là báo sai.
- **Secrets không ra ngoài.** Giá trị khóa bị che trước khi vào báo cáo hoặc gửi cho AI.
