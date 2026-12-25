# Hướng dẫn sử dụng

[English](../guide.md) · **Tiếng Việt**

1. [Cài đặt](#1-cài-đặt)
2. [Lần quét đầu tiên](#2-lần-quét-đầu-tiên)
3. [Đọc báo cáo](#3-đọc-báo-cáo)
4. [Chạy thử ứng dụng](#4-chạy-thử-ứng-dụng)
5. [Kiểm tra máy chủ](#5-kiểm-tra-máy-chủ)
6. [Cảnh báo đã xem xét](#6-cảnh-báo-đã-xem-xét)
7. [AI xác minh](#7-ai-xác-minh)
8. [Dùng trong CI](#8-dùng-trong-ci)
9. [Xử lý sự cố](#9-xử-lý-sự-cố)

## 1. Cài đặt

| Cần | Ghi chú |
| --- | --- |
| Python 3.11 trở lên | Có sẵn `pip` và `venv` |
| Git | Để tải repo và quét địa chỉ GitHub |
| Docker | Windows, macOS: Docker Desktop. Linux: Docker Engine, tài khoản của bạn chạy được `docker ps` |
| Ổ đĩa | Khoảng 3 GB cho phần đọc source, thêm khoảng 8 GB cho phần chạy thử |
| RAM | Nên cho Docker 8 GB. Hai công cụ chạy cùng lúc, mỗi công cụ được dùng tối đa 4 GB |

```
git clone https://github.com/Mockletios/ai-software-auditor
cd ai-software-auditor
python -m venv .venv
.venv\Scripts\activate          # Linux, macOS: source .venv/bin/activate
pip install -e .
auditor setup
```

Phải cài bằng `pip install -e .` từ repo, vì `auditor setup` cần thư mục `docker/`.

| Lệnh | Khi nào chạy |
| --- | --- |
| `auditor setup` | Lần đầu, và sau khi cập nhật repo này |
| `auditor setup --live` | Như trên, thêm image để chạy thử ứng dụng |
| `auditor update` | Tải dữ liệu CVE mới, nên chạy trước mỗi lần quét quan trọng |

Mặc định auditor dùng tiếng Anh. Thêm `--lang vi` vào lệnh, hoặc đặt biến môi trường để luôn dùng tiếng Việt:

```
setx AUDITOR_LANG vi             # Windows, rồi mở cửa sổ lệnh mới
export AUDITOR_LANG=vi           # Linux, macOS, thêm vào ~/.bashrc để giữ lâu dài
```

Phần trợ giúp `--help`, script máy chủ và mô tả do Semgrep, Trivy, ZAP... viết vẫn là tiếng Anh. Các thông báo
trong tài liệu này là của bản tiếng Việt.

## 2. Lần quét đầu tiên

```
auditor scan samples/vulnerable-shop                   # dự án mẫu có lỗi cài sẵn
auditor scan C:\dev\du-an                              # thư mục
auditor scan source.zip                                # file ZIP
auditor scan https://github.com/chu-so-huu/ten-repo    # repo GitHub mà máy bạn tải được
```

Auditor chép source vào thư mục tạm rồi mới quét, nên thư mục gốc không bị thay đổi. Nó quét cả file chưa
commit. Nếu source thiếu commit của nhánh chính, báo cáo mở đầu bằng "Code cũ", nên hãy `git pull` trước.

Kết quả nằm trong `audit-results/<tên dự án>-<thời gian>/`:

| File | Dùng để |
| --- | --- |
| `report.html` | Đọc bằng trình duyệt |
| `findings.json` | Xử lý bằng script, và là đầu vào của `auditor review` |
| `findings.sarif` | Mở bằng VS Code hoặc đưa lên GitHub code scanning |

Các file này mô tả điểm yếu của dự án, hãy giữ riêng. Đổi nơi lưu bằng `-o <thư mục>`.

| Mã thoát | Nghĩa |
| --- | --- |
| `0` | Không bị chặn. Vẫn có thể là "Cần người xem" |
| `1` | Có lỗi Critical đã xác nhận |
| `2` | Không audit được, ví dụ Docker chưa chạy |

## 3. Đọc báo cáo

Đọc theo thứ tự này:

1. **Cổng release** ở đầu trang.

   | Kết quả | Khi nào |
   | --- | --- |
   | Chưa được release | Có lỗi Critical đã xác nhận |
   | Cần người xem trước khi release | Có lỗi Critical hoặc High, có công cụ chạy lỗi, thư viện thiếu phiên bản cố định, hoặc code cũ |
   | Không thấy lỗi chặn release | Không có các điều trên, trong phạm vi đã kiểm tra |

2. **Bảng phạm vi.** Mục ghi "Chưa" là chưa biết, không phải là đạt. Cột ghi chú nói vì sao.
3. **Lỗi cần xử lý.** Nặng nhất ở trên. Mỗi lỗi có vị trí, đoạn code, cách sửa và công cụ nào tìm ra.
4. **Bảng công cụ** ở cuối: công cụ nào chạy xong, lỗi hoặc bỏ qua.

| Mức | Nên làm |
| --- | --- |
| Critical | Sửa trước khi phát hành |
| High | Xem ngay. Khóa bị lộ thì thu hồi ở nhà cung cấp trước, rồi mới xóa khỏi code |
| Medium | Xem từng cái. Nhiều cái đúng, một số là báo sai |
| Low | Dọn dần, không cần sửa hết |

**Đã xác nhận** nghĩa là công cụ có bằng chứng, ví dụ thư viện đúng phiên bản có CVE, hoặc quy tắc bị vi phạm
khi chạy thử. **Nghi ngờ** nghĩa là cần người đọc code.

Điểm của mỗi nhóm bắt đầu từ 100. Mỗi lỗi Critical trừ 40, High trừ 15, Medium trừ 4, Low trừ 0,5, và mỗi
mức có trần. Nhóm chưa kiểm tra gì thì không có điểm.

## 4. Chạy thử ứng dụng

Cần `auditor setup --live` và một hồ sơ. Thử với cửa hàng mẫu trước:

```
auditor scan samples/live-shop --profile samples/live-shop/profile
```

Auditor dựng một bản sao trên máy bạn với database trống và tài khoản giả, trong mạng Docker không ra được
Internet, chạy bảy nhóm kiểm thử, rồi xóa bản sao. Báo cáo phải có đủ 8 lỗi ghi trong
[README của cửa hàng mẫu](../../samples/live-shop/README.md).

Viết hồ sơ cho dự án của bạn theo [hướng dẫn này](viet-ho-so.md), rồi:

```
auditor scan C:\dev\du-an --profile profiles/du-an
```

Hồ sơ có thể nằm ở bất kỳ thư mục nào, ví dụ một repo riêng tư. `name` trong hồ sơ phải trùng tên thư mục
source. **Bước này chạy code của dự án**, nên chỉ dùng với dự án bạn tin tưởng.

Số đo tải là của máy đang chạy audit, dùng để so giữa các lần quét, không phải tốc độ của máy chủ thật.

## 5. Kiểm tra máy chủ

Auditor không kết nối tới máy chủ. Quản trị viên đọc rồi tự chạy một script chỉ đọc trên máy chủ Linux:

```
sudo bash server_check.sh /opt/ung-dung > server-report.txt
```

Script nằm ở [`scripts/server_check.sh`](../../scripts/server_check.sh). Phần `/opt/ung-dung` là tùy chọn, để
kiểm tra quyền của file `.env` và khóa. Chép `server-report.txt` về máy chạy auditor:

```
auditor scan C:\dev\du-an --server-report server-report.txt
```

- File bị thiếu dòng thì bị từ chối. File quá 30 ngày thì mục này ghi "Chưa".
- Địa chỉ IP được thay bằng `[IP]` trong báo cáo.
- Script in tiếng Anh. Với `--lang vi`, báo cáo dịch các dòng cảnh báo của nó.
- Mục mà script không đọc được sẽ ghi "Script bỏ qua" trong bảng công cụ.

Bạn có thể viết script khác, miễn là theo đúng định dạng: dòng đầu có ngày giờ dạng `2026-12-24 03:49 UTC`,
mỗi mục mở đầu bằng `== Tên mục ==`, mỗi kết quả bắt đầu bằng `[OK]`, `[WARN]` hoặc `[FAIL]`, mục bị bỏ qua có
dòng bắt đầu bằng `Skipped`, và dòng cuối đếm đúng số kết quả dạng `FAIL: 0   WARN: 2   OK: 9`.
`[FAIL]` thành High, `[WARN]` thành Medium.

## 6. Cảnh báo đã xem xét

Khi một cảnh báo không cần sửa, ghi lại lý do để lần sau chỉ phải đọc cảnh báo mới:

```
auditor review audit-results/<lần quét>/findings.json reviewed/du-an.json <mã> --reason "..." --by <tên>
auditor confirm reviewed/du-an.json --by <tên>           # xác nhận mọi mục đang chờ
auditor confirm reviewed/du-an.json <mã> --by <tên>      # chỉ xác nhận mục này
auditor scan C:\dev\du-an --reviewed reviewed/du-an.json
```

- Mã nằm trong từng cảnh báo của báo cáo. Đánh giá mới luôn chờ xác nhận. `confirm` dành cho người có trách
  nhiệm, không giao cho AI.
- Cảnh báo Medium và Low đã đánh giá chuyển sang mục riêng. High và Critical luôn ở lại danh sách chính.
- File chứa cảnh báo thay đổi thì cảnh báo quay lại danh sách chính, kèm lý do cũ.
- Danh sách không đổi điểm và không đổi cổng release.

## 7. AI xác minh

AI tắt theo mặc định vì cần gửi code ra ngoài. Cài và bật:

```
pip install -e ".[ai]"
ant auth login   # hoặc đặt ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
auditor scan C:\dev\du-an --ai --ai-max-tokens 200000
```

- Chỉ gửi khoảng 15 dòng trước và sau mỗi cảnh báo còn nghi ngờ từ Medium trở lên, sau khi che secrets. Nếu
  Gitleaks lỗi thì AI không chạy, vì không chắc đã che hết.
- AI không có công cụ và không xóa được cảnh báo. Lỗi AI cho là báo sai vẫn nằm trong báo cáo. AI không mở
  được cổng release.
- Audit dừng gọi AI khi chạm trần token. Lượt gọi đang chạy vẫn hoàn tất nên có thể vượt trần một ít.
- Bạn trả phí API. Model mặc định là `claude-opus-5-6`, yêu cầu lưu dữ liệu 30 ngày ở Anthropic.

## 8. Dùng trong CI

Ví dụ cho GitHub Actions. Máy CI là Linux có sẵn Docker:

```yaml
name: Audit
on:
  schedule: [{cron: "0 20 * * 0"}]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: {path: du-an, fetch-depth: 0, persist-credentials: false}
      - uses: actions/checkout@v7
        with: {repository: Mockletios/ai-software-auditor, path: auditor, persist-credentials: false}
      - uses: actions/setup-python@v7
        with: {python-version: "3.13"}
      - run: pip install -e auditor
      - run: auditor setup
      - run: auditor scan du-an
      - uses: actions/upload-artifact@v7
        if: always()
        with: {name: audit, path: audit-results}
```

Bước `scan` làm job đỏ khi có lỗi Critical đã xác nhận. Với repo công khai, đừng tải báo cáo lên artifact vì
người khác xem được. Nên ghim auditor vào một commit cụ thể bằng `ref`.

## 9. Xử lý sự cố

| Thông báo | Cách xử lý |
| --- | --- |
| `auditor` không phải là lệnh | Bật lại môi trường: `.venv\Scripts\activate`, hoặc chạy `python -m auditor.cli` |
| Chưa cài Docker, Docker chưa chạy | Mở Docker Desktop, đợi `docker ps` chạy được |
| Chưa có image công cụ | Chạy `auditor setup` |
| Chưa có image kiểm thử | Chạy `auditor setup --live` |
| Source quá lớn, quá nhiều file | Giới hạn là 2 GB và 100.000 file. Dọn file build, hoặc quét từng phần |
| Quá 900 giây, đã dừng | Dự án quá lớn cho một công cụ. Quét từng thư mục con |
| Thư viện thiếu phiên bản cố định | Thêm file lock, ví dụ `package-lock.json`, `uv.lock`, hoặc `requirements.txt` dùng `==` |
| Hồ sơ này của dự án khác | `name` trong `profile.toml` phải trùng tên thư mục source |
| Không build được image của ứng dụng | Đọc lỗi trong bảng công cụ. Thường là file cần thiết chưa có trong `copy_files` |
| Ứng dụng không khởi động | Báo cáo kèm log cuối của ứng dụng. Thường là thiếu biến môi trường trong hồ sơ |

Phần chạy thử bị ngắt giữa chừng có thể để lại container. Xóa bằng:

```
docker ps -aq --filter label=security-audit-live      # xem trước
docker rm -f -v <mã container>
docker network ls --filter name=auditor-              # rồi docker network rm <tên>
```

Gỡ hẳn: xóa thư mục repo, các image `security-audit-tools:local`, `security-audit-live:local`, và volume
`security-audit-trivy`.
