# Viết hồ sơ chạy thử

[English](../../profiles/README.md) · **Tiếng Việt**

Hồ sơ cho auditor biết cách dựng một bản sao của ứng dụng và những điều phải luôn đúng. Để hồ sơ của bạn ở
`profiles/<tên dự án>/`, Git bỏ qua mọi thư mục ở đó, hoặc đặt ở một repo riêng tư rồi đưa đường dẫn vào
`--profile`.

- Chỉ dùng khóa, mật khẩu và dữ liệu giả.
- Đừng để hồ sơ trong chính source được audit, vì ai sửa source cũng sửa được bài kiểm tra.
- Hồ sơ chạy code của ứng dụng, nên chỉ viết cho dự án bạn tin tưởng.

## Ứng dụng của bạn cần có

- Mô tả OpenAPI, lấy được bằng một lệnh.
- Đăng nhập bằng `Authorization: Bearer <token>`. Phân quyền và quy tắc của bạn tự điều khiển cách gọi, nhưng
  ZAP và Schemathesis chỉ gửi Bearer token.
- Database PostgreSQL, hoặc không dùng database. Trường hợp sau vẫn phải khai báo `[database]`.
- Chạy được khi source chỉ đọc. Chỉ `/tmp` ghi được.

## Các file

| File | Việc | Bắt buộc |
| --- | --- | --- |
| `profile.toml` | Cách dựng bản sao, route mở có chủ ý, route admin | Có |
| `app.Dockerfile` | Môi trường chạy ứng dụng, chỉ cài thư viện | Có |
| `actors.py` | Hàm `tokens()` trả về token của `user`, và của tài khoản khác mà quy tắc của bạn cần | Có |
| `rules.py` | Quy tắc nghiệp vụ, gọi API | Nên có |
| `browser.py` | Luồng chạy bằng trình duyệt thật | Nên có |
| `load.js`, `load_check.py` | Thử tải, và quy tắc chạy ngay sau đó | Nên có |
| `seed.py`, `stubs.py` | Tạo tài khoản giả, giả lập dịch vụ ngoài | Tùy dự án |

Thiếu file "Nên có" nào thì nhóm kiểm thử đó ghi "Lỗi", và cổng release là "Cần người xem".

## Từng bước

Bắt đầu bằng cách chép [hồ sơ của cửa hàng mẫu](../../samples/live-shop/profile), rồi sửa từng file. Ví dụ dưới
đây là một ứng dụng FastAPI trong thư mục `du-an`.

### 1. `app.Dockerfile`

Chỉ cài thư viện. Source được gắn vào `/src` lúc chạy, không chép vào image.

```dockerfile
FROM python:3.13-slim-bookworm@sha256:...
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
```

### 2. `profile.toml`

```toml
name = "du-an"                        # trùng tên thư mục source

[app]
dockerfile = "app.Dockerfile"
copy_files = ["requirements.txt"]     # file của source mà Dockerfile cần, giữ nguyên đường dẫn
command = ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
port = 8000
ready = "/health"                     # trả 200 khi ứng dụng sẵn sàng
origin = "https://du-an.test"         # tên miền giả dùng cho trình duyệt
prepare = [                           # chạy theo thứ tự trước khi bật ứng dụng
  ["python", "scripts/migrate.py"],
  ["python", "/profile/seed.py"],
]
openapi = ["python", "-c", "import json, app.main as m; print(json.dumps(m.app.openapi()))"]

[app.env]                             # giá trị giả
SESSION_SECRET = "audit-only"
TRUSTED_PROXY = "{runner_ip}"         # được thay bằng địa chỉ của máy kiểm thử

[database]
image = "postgres:16-alpine@sha256:..."   # bắt buộc ghim digest
url_env = "DATABASE_URL"                  # biến nhận địa chỉ database

[stubs]                               # bỏ mục này nếu không gọi dịch vụ ngoài
script = "stubs.py"
hosts = ["api.email.example"]

[access]
whoami = "/api/me"                    # 200 khi đã đăng nhập, khác 200 khi chưa
admin = ["^/api/admin"]               # biểu thức chính quy
public = ["GET /health", "POST /api/login"]   # route mở có chủ ý, đúng như trong OpenAPI

[load]
users = 20                            # tối đa 200
seconds = 40                          # tối đa 600
p95_ms = 1000
error_rate = 0.01

[scan]
minutes = 1                           # thời gian tấn công thử của ZAP, tối đa 60

[fuzz]
seconds = 60                          # tối đa 1800
exclude = ["/logout"]                 # route kết thúc phiên đang dùng để thử
```

Lấy digest của image bằng `docker buildx imagetools inspect python:3.13-slim-bookworm`.

### 3. `actors.py`

```python
from functools import cache

from audit_kit import client, need


@cache
def tokens():
    return {"user": sign_in("an@example.com"), "other": sign_in("binh@example.com")}


def sign_in(email):
    body = {"email": email, "password": "Audit-Only-1"}  # tài khoản do seed.py tạo
    return need(client().post("/api/login", json=body)).json()["token"]
```

Ứng dụng không có tài khoản thì trả về chuỗi bất kỳ cho `user`, và nhóm phân quyền sẽ ghi "Lỗi".

### 4. `rules.py`

Mỗi hàm là một điều phải đúng:

```python
from actors import tokens
from audit_kit import client, expect, need, rule


@rule(
    "Không xem được đơn hàng của người khác", severity="critical", cwe="CWE-639", group="security"
)
def orders_are_private():
    mine = need(client(token=tokens()["user"]).post("/api/orders", json={"item": 1})).json()
    status = client(token=tokens()["other"]).get(f"/api/orders/{mine['id']}").status_code
    expect(status in (403, 404), f"Người khác nhận được {status}")
```

| Hàm | Việc |
| --- | --- |
| `@rule(tên, severity=, cwe=, group=, fix=)` | Đăng ký quy tắc. `severity` mặc định `high`. `group` là `workflow` (mặc định), `security`, `quality`, `performance` hoặc `infrastructure` |
| `expect(điều kiện, thông báo)` | Sai nghĩa là ứng dụng vi phạm quy tắc |
| `need(response, *mã)` | Bước chuẩn bị phải thành công. Hỏng nghĩa là chưa kiểm tra được, không phải vi phạm |
| `client(ip=, token=)` | Một thiết bị riêng, là `httpx.Client` trỏ vào ứng dụng |
| `stub(host)` | Kết nối tới dịch vụ giả lập, ví dụ để đọc email đã gửi |

Nên bắt đầu với: dữ liệu riêng của từng người, thanh toán thiếu tiền hoặc webhook giả, webhook gửi hai lần,
giới hạn số lần đoán mật khẩu, đổi mật khẩu làm hỏng phiên cũ.

Viết quy tắc xong, hãy thử cố ý làm sai ứng dụng một lần để chắc là quy tắc phát hiện được.

### 5. `browser.py`

```python
from actors import tokens
from audit_browser import browser_page
from audit_kit import expect, rule


@rule("Trang chủ không có lỗi", severity="medium")
def home_page_works():
    with browser_page() as page:  # trang của Playwright
        page.goto("/")
        expect(not page.problems, "; ".join(page.problems))  # lỗi JavaScript và lỗi 5xx
```

### 6. `load.js` và `load_check.py`

`load.js` là script k6. Dùng `options` của auditor để giữ giới hạn tải, và gọi `saved()` sau khi đọc lại dữ
liệu vừa ghi. `load_check.py` viết như `rules.py`, thường gửi 10 yêu cầu giống nhau cùng lúc rồi đếm số lần
thành công. Xem [`load.js`](../../samples/live-shop/profile/load.js) và
[`load_check.py`](../../samples/live-shop/profile/load_check.py) của cửa hàng mẫu.

### 7. `stubs.py`, nếu ứng dụng gọi dịch vụ ngoài

Một máy chủ HTTPS nghe ở cổng 443 với chứng chỉ `/work/stub.pem`. Mọi tên miền trong `hosts` trỏ vào nó. Ứng
dụng tin chứng chỉ này qua `SSL_CERT_FILE` và `REQUESTS_CA_BUNDLE`.

```python
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sent = []


class Handler(BaseHTTPRequestHandler):
    def reply(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # quy tắc gọi stub("api.email.example").get("/_audit/sent")
        self.reply(sent)

    def do_POST(self):  # ứng dụng gửi email
        sent.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.reply({"id": len(sent)})


server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/work/stub.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
```

### 8. Chạy và chỉnh

```
auditor scan C:\dev\du-an --profile profiles/du-an
```

Lần đầu thường báo nhiều route mở. Với mỗi route, quyết định: thêm vào `public` nếu mở có chủ ý, sửa ứng dụng
nếu không. Sau này route mới mở nhầm sẽ bị báo ngay.
