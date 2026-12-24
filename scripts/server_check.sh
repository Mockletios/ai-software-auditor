#!/usr/bin/env bash
# Kiểm tra cấu hình của một máy chủ Linux. Chỉ đọc, không thay đổi gì trên máy.
#
#   sudo bash server_check.sh > server-report.txt
#   sudo bash server_check.sh /opt/ung-dung > server-report.txt     # xem thêm quyền file ở đây
#
# Chép file kết quả về máy chạy auditor rồi dùng: auditor scan ... --server-report server-report.txt
# Script không in nội dung file .env, mật khẩu hay khóa. Đọc hết script trước khi chạy bằng sudo.

set -u
export LC_ALL=C.UTF-8

if [ "$(id -u)" -ne 0 ]; then
  echo "Cần sudo để đọc cấu hình SSH, tường lửa và quyền file: sudo bash $0" >&2
  exit 1
fi

FAILS=0
WARNS=0
OKS=0
section() { printf '\n== %s ==\n' "$1"; }
ok() { OKS=$((OKS + 1)); printf '[OK]   %s\n' "$1"; }
warn() { WARNS=$((WARNS + 1)); printf '[WARN] %s\n' "$1"; }
fail() { FAILS=$((FAILS + 1)); printf '[FAIL] %s\n' "$1"; }
info() { printf '       %s\n' "$1"; }
# Auditor ghi các mục có dòng "Skipped" là chưa kiểm tra.
skipped() { printf '       Skipped. %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
one_line() { tr '\n' ' ' | sed 's/ *$//'; }

echo "auditor server check - $(date -u '+%Y-%m-%d %H:%M UTC')"

section "1. Cập nhật hệ điều hành"
if have apt-get && pending=$(apt-get --simulate upgrade 2>/dev/null); then
  count=$(printf '%s\n' "$pending" | grep '^Inst' | grep -ci security)
  if [ "$count" -gt 0 ]; then
    fail "Có bản vá bảo mật chưa cài"
    info "$count gói. Danh sách tính theo lần apt update gần nhất"
  else
    ok "Không có bản vá bảo mật đang chờ, theo lần apt update gần nhất"
  fi
  if [ -f /var/run/reboot-required ]; then
    warn "Cần khởi động lại để dùng nhân hoặc thư viện đã vá"
  else
    ok "Không cần khởi động lại"
  fi
else
  skipped "Chỉ hỗ trợ Debian và Ubuntu"
fi

section "2. Tài khoản và sudo"
others=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd | one_line)
if [ -n "$others" ]; then fail "Có tài khoản khác root mang UID 0: $others"; else ok "Chỉ root có UID 0"; fi
empty=$(awk -F: '$2 == "" { print $1 }' /etc/shadow | one_line)
if [ -n "$empty" ]; then fail "Có tài khoản không đặt mật khẩu: $empty"; else ok "Không có tài khoản trống mật khẩu"; fi
if grep -rhsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/ >/dev/null; then
  warn "Có quy tắc sudo không cần mật khẩu (NOPASSWD)"
else
  ok "Không có quy tắc sudo NOPASSWD"
fi

section "3. SSH"
keys_only=no
if ! have sshd; then
  info "Máy không có SSH"
elif config=$(sshd -T 2>/dev/null); then
  value() { printf '%s\n' "$config" | awk -v name="$1" '$1 == name { print $2; exit }'; }
  if [ "$(value passwordauthentication)" = yes ]; then
    warn "SSH nhận mật khẩu (PasswordAuthentication yes), nên chỉ dùng khóa"
  else
    keys_only=yes
    ok "SSH chỉ nhận khóa"
  fi
  if [ "$(value permitrootlogin)" != yes ]; then
    ok "Root không đăng nhập SSH được bằng mật khẩu"
  elif [ "$keys_only" = yes ]; then
    warn "Root đăng nhập SSH được bằng khóa (PermitRootLogin yes), nên dùng tài khoản khác rồi sudo"
  else
    fail "Root đăng nhập SSH được bằng mật khẩu (PermitRootLogin yes)"
  fi
  if [ "$(value permitemptypasswords)" = yes ]; then
    fail "SSH nhận mật khẩu trống (PermitEmptyPasswords yes)"
  else
    ok "SSH không nhận mật khẩu trống"
  fi
  if [ "$(value x11forwarding)" = yes ]; then
    warn "X11Forwarding đang bật, máy chủ thường không cần"
  else
    ok "X11Forwarding đang tắt"
  fi
else
  skipped "Không đọc được cấu hình sshd: $(sshd -T 2>&1 | head -1)"
fi

section "4. Tường lửa và chống dò mật khẩu"
firewall=no
if have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
  firewall=yes
elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
  firewall=yes
elif have nft && nft list ruleset 2>/dev/null | grep -qE 'hook input .*policy drop'; then
  firewall=yes
elif have iptables && iptables -S INPUT 2>/dev/null | grep -qE '^-P INPUT DROP|-j (DROP|REJECT)'; then
  firewall=yes
fi
if [ "$firewall" = yes ]; then
  ok "Tường lửa trên máy đang bật"
else
  warn "Không thấy tường lửa trên máy, hãy chắc là nhà cung cấp máy chủ đã chặn cổng"
fi
if ! have sshd; then
  info "Máy không có SSH"
elif [ "$keys_only" = yes ] || { have systemctl && systemctl is-active --quiet fail2ban 2>/dev/null; }; then
  ok "Khó dò mật khẩu SSH: chỉ nhận khóa hoặc có fail2ban"
else
  warn "Chưa chống dò mật khẩu SSH (fail2ban không chạy)"
fi

section "5. Cổng mở ra ngoài"
if have ss; then
  # Bỏ địa chỉ chỉ nghe trong máy.
  ports=$(ss -Hltn | awk '{ print $4 }' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sed 's/.*://' | sort -nu)
  exposed=no
  for item in 5432:PostgreSQL 3306:MySQL 27017:MongoDB 6379:Redis 9200:Elasticsearch \
    11211:Memcached 2375:Docker; do
    printf '%s\n' "$ports" | grep -qx "${item%%:*}" || continue
    exposed=yes
    text="${item#*:} (cổng ${item%%:*}) nghe trên địa chỉ ngoài máy"
    if [ "$firewall" = yes ]; then warn "$text, chỉ còn tường lửa chặn"; else fail "$text"; fi
  done
  [ "$exposed" = no ] && ok "Database và Docker không nghe trên địa chỉ ngoài máy"
  info "Mọi cổng đang nghe trên địa chỉ ngoài máy: $(printf '%s\n' "$ports" | one_line)"
else
  skipped "Máy không có lệnh ss"
fi

section "6. Dịch vụ chạy bằng root"
if have systemctl && units=$(systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null); then
  rooted=""
  for unit in $(printf '%s\n' "$units" | awk '{ print $1 }'); do
    # Chỉ xét dịch vụ do quản trị viên tự thêm, không xét dịch vụ của hệ điều hành.
    case "$(systemctl show --property FragmentPath --value "$unit")" in
      /etc/systemd/system/*) ;;
      *) continue ;;
    esac
    user=$(systemctl show --property User --value "$unit")
    dynamic=$(systemctl show --property DynamicUser --value "$unit")
    if [ "$dynamic" != yes ] && { [ -z "$user" ] || [ "$user" = root ] || [ "$user" = 0 ]; }; then
      rooted="$rooted $unit"
    fi
  done
  if [ -n "$rooted" ]; then
    warn "Dịch vụ tự cài đang chạy bằng root:$rooted"
  else
    ok "Dịch vụ tự cài đang chạy đều có tài khoản riêng"
  fi
else
  skipped "Máy không dùng systemd"
fi

section "7. Docker"
if have docker && containers=$(docker ps --quiet 2>/dev/null); then
  risky=""
  for id in $containers; do
    # shellcheck disable=SC2016
    shown=$(docker inspect --format '{{.Name}} {{.HostConfig.Privileged}} {{range .Mounts}}{{.Source}} {{end}}' "$id")
    case "$shown" in
      *" true "* | *docker.sock*) name=${shown%% *}; risky="$risky ${name#/}" ;;
    esac
  done
  if [ -n "$risky" ]; then
    warn "Container có toàn quyền trên máy (privileged hoặc docker.sock):$risky"
  else
    ok "Không có container nào có toàn quyền trên máy"
  fi
else
  info "Không dùng Docker"
fi

section "8. Quyền file của ứng dụng"
if [ "$#" -eq 0 ]; then
  skipped "Thêm thư mục ứng dụng vào cuối lệnh để kiểm tra"
fi
for folder in "$@"; do
  if [ ! -d "$folder" ]; then
    skipped "Không có thư mục $folder"
    continue
  fi
  secrets=$(find "$folder" -xdev \( -name node_modules -o -name .venv -o -name venv \) -prune -o \
    -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name 'id_rsa' \) \
    ! -name '*.example' ! -name '*.sample' -perm -o=r -print 2>/dev/null | head -20 | one_line)
  if [ -n "$secrets" ]; then
    fail "Mọi tài khoản trên máy đọc được file bí mật: $secrets"
  else
    ok "File .env và khóa trong $folder không mở cho mọi tài khoản"
  fi
  writable=$(find "$folder" -xdev \( -type f -o -type d ! -perm -1000 \) -perm -o=w -print 2>/dev/null | head -5 | one_line)
  if [ -n "$writable" ]; then
    warn "Mọi tài khoản trên máy sửa được: $writable"
  else
    ok "Không có file nào trong $folder mà mọi tài khoản sửa được"
  fi
done

printf '\n== Tổng kết ==\n'
printf 'FAIL: %s   WARN: %s   OK: %s\n' "$FAILS" "$WARNS" "$OKS"
