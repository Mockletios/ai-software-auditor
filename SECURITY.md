# Báo lỗ hổng

Đừng mở issue công khai. Hãy vào tab **Security** của repo và chọn **Report a vulnerability**. Chỉ người bảo
trì đọc được.

Những lỗi đáng báo nhất:

- source được audit thoát khỏi sandbox, dùng được mạng hoặc đọc được file của máy;
- source được audit tự tắt hoặc hạ mức được cảnh báo về chính nó;
- secrets lọt vào báo cáo hoặc nội dung gửi cho AI;
- báo cáo ghi "Đã kiểm tra" khi việc kiểm tra không chạy.

Kèm một dự án mẫu nhỏ nhất để tái hiện. Đừng gửi source hay khóa thật. Chỉ phiên bản mới nhất trên nhánh
`main` được vá.
