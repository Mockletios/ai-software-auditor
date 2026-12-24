# live-shop

Cửa hàng mẫu chạy được, chỉ dùng thư viện chuẩn của Python. Thư mục `profile/` là hồ sơ chạy thử của
nó và cũng là ví dụ ngắn nhất để viết hồ sơ mới.

Lỗi cài sẵn trong `shop.py`, đặt `FIXED=1` để tắt hết:

1. `/reports` không cần đăng nhập.
2. `/admin/users` không kiểm tra quyền admin.
3. `/orders/{id}` cho xem đơn hàng của người khác.
4. `/tax` trả về 500 khi số tiền không phải là số.
5. Trang chủ có lỗi JavaScript.
6. `/cart/{id}` thỉnh thoảng mất dữ liệu mà vẫn báo thành công.
7. `/redeem` cho dùng một mã nhiều lần nếu gọi cùng lúc.
8. `/search` có lỗi XSS.
