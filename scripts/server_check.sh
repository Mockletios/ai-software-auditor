#!/usr/bin/env bash
# Checks the configuration of a Linux server. Read-only: it changes nothing on the machine.
#
#   sudo bash server_check.sh > server-report.txt
#   sudo bash server_check.sh /opt/my-app > server-report.txt     # also check file permissions there
#
# Copy the result to the machine that runs the auditor: auditor scan ... --server-report server-report.txt
# It never prints the content of .env files, passwords or keys. Read it all before running it with sudo.

set -u
export LC_ALL=C.UTF-8

if [ "$(id -u)" -ne 0 ]; then
  echo "sudo is needed to read the SSH, firewall and file settings: sudo bash $0" >&2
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
# The auditor reports sections with a "Skipped" line as not checked.
skipped() { printf '       Skipped. %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
one_line() { tr '\n' ' ' | sed 's/ *$//'; }

echo "auditor server check - $(date -u '+%Y-%m-%d %H:%M UTC')"

section "1. System updates"
if have apt-get && pending=$(apt-get --simulate upgrade 2>/dev/null); then
  count=$(printf '%s\n' "$pending" | grep '^Inst' | grep -ci security)
  if [ "$count" -gt 0 ]; then
    fail "Security updates are not installed"
    info "$count packages, according to the last apt update"
  else
    ok "No security updates are waiting, according to the last apt update"
  fi
  if [ -f /var/run/reboot-required ]; then
    warn "A reboot is needed to use the patched kernel or libraries"
  else
    ok "No reboot is needed"
  fi
else
  skipped "Only Debian and Ubuntu are supported"
fi

section "2. Accounts and sudo"
others=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd | one_line)
if [ -n "$others" ]; then fail "Accounts other than root have UID 0: $others"; else ok "Only root has UID 0"; fi
empty=$(awk -F: '$2 == "" { print $1 }' /etc/shadow | one_line)
if [ -n "$empty" ]; then fail "Accounts without a password: $empty"; else ok "No accounts without a password"; fi
if grep -rhsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/ >/dev/null; then
  warn "There are sudo rules without a password (NOPASSWD)"
else
  ok "No NOPASSWD sudo rules"
fi

section "3. SSH"
keys_only=no
if ! have sshd; then
  info "This machine has no SSH server"
elif config=$(sshd -T 2>/dev/null); then
  value() { printf '%s\n' "$config" | awk -v name="$1" '$1 == name { print $2; exit }'; }
  if [ "$(value passwordauthentication)" = yes ]; then
    warn "SSH accepts passwords (PasswordAuthentication yes), keys only is safer"
  else
    keys_only=yes
    ok "SSH accepts keys only"
  fi
  if [ "$(value permitrootlogin)" != yes ]; then
    ok "Root cannot log in over SSH with a password"
  elif [ "$keys_only" = yes ]; then
    warn "Root can log in over SSH with a key (PermitRootLogin yes), another account with sudo is safer"
  else
    fail "Root can log in over SSH with a password (PermitRootLogin yes)"
  fi
  if [ "$(value permitemptypasswords)" = yes ]; then
    fail "SSH accepts empty passwords (PermitEmptyPasswords yes)"
  else
    ok "SSH does not accept empty passwords"
  fi
  if [ "$(value x11forwarding)" = yes ]; then
    warn "X11Forwarding is on, servers rarely need it"
  else
    ok "X11Forwarding is off"
  fi
else
  skipped "Cannot read the sshd configuration: $(sshd -T 2>&1 | head -1)"
fi

section "4. Firewall and password guessing"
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
  ok "The firewall on this machine is on"
else
  warn "No firewall found on this machine, make sure that the hosting provider blocks ports"
fi
if ! have sshd; then
  info "This machine has no SSH server"
elif [ "$keys_only" = yes ] || { have systemctl && systemctl is-active --quiet fail2ban 2>/dev/null; }; then
  ok "SSH passwords are hard to guess: keys only, or fail2ban is running"
else
  warn "Nothing stops SSH password guessing (fail2ban is not running)"
fi

section "5. Open ports"
if have ss; then
  # Skip addresses that only listen on this machine.
  ports=$(ss -Hltn | awk '{ print $4 }' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sed 's/.*://' | sort -nu)
  exposed=no
  for item in 5432:PostgreSQL 3306:MySQL 27017:MongoDB 6379:Redis 9200:Elasticsearch \
    11211:Memcached 2375:Docker; do
    printf '%s\n' "$ports" | grep -qx "${item%%:*}" || continue
    exposed=yes
    text="${item#*:} (port ${item%%:*}) listens on a public address"
    if [ "$firewall" = yes ]; then warn "$text, only the firewall blocks it"; else fail "$text"; fi
  done
  [ "$exposed" = no ] && ok "Databases and Docker do not listen on a public address"
  info "All ports that listen on a public address: $(printf '%s\n' "$ports" | one_line)"
else
  skipped "This machine has no ss command"
fi

section "6. Services that run as root"
if have systemctl && units=$(systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null); then
  rooted=""
  for unit in $(printf '%s\n' "$units" | awk '{ print $1 }'); do
    # Only services added by the administrator, not those of the operating system.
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
    warn "Added services that run as root:$rooted"
  else
    ok "All running added services have their own account"
  fi
else
  skipped "This machine does not use systemd"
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
    warn "Containers with full control of this machine (privileged or docker.sock):$risky"
  else
    ok "No container has full control of this machine"
  fi
else
  info "Docker is not used"
fi

section "8. File permissions of the app"
if [ "$#" -eq 0 ]; then
  skipped "Add the app's folder at the end of the command to check it"
fi
for folder in "$@"; do
  if [ ! -d "$folder" ]; then
    skipped "There is no folder $folder"
    continue
  fi
  secrets=$(find "$folder" -xdev \( -name node_modules -o -name .venv -o -name venv \) -prune -o \
    -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name 'id_rsa' \) \
    ! -name '*.example' ! -name '*.sample' -perm -o=r -print 2>/dev/null | head -20 | one_line)
  if [ -n "$secrets" ]; then
    fail "Every account can read these secret files: $secrets"
  else
    ok ".env files and keys in $folder are not open to every account"
  fi
  writable=$(find "$folder" -xdev \( -type f -o -type d ! -perm -1000 \) -perm -o=w -print 2>/dev/null | head -5 | one_line)
  if [ -n "$writable" ]; then
    warn "Every account can change: $writable"
  else
    ok "No file in $folder can be changed by every account"
  fi
done

printf '\n== Summary ==\n'
printf 'FAIL: %s   WARN: %s   OK: %s\n' "$FAILS" "$WARNS" "$OKS"
