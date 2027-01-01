#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Cài Crewduva Scan bằng một lệnh. Chạy lại được: .env đã có thì giữ nguyên.
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null || { echo "Cần cài Docker trước." >&2; exit 1; }
docker compose version >/dev/null || { echo "Cần Docker Compose v2." >&2; exit 1; }

if [ ! -f .env ]; then
  email=${1:-}
  if [ -z "$email" ]; then
    printf 'Email quản trị: '
    read -r email
  fi
  random() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }
  umask 077
  cat >.env <<EOF
CREWDUVA_ADMIN_EMAIL=$email
CREWDUVA_ADMIN_PASSWORD=$(random 20)
POSTGRES_PASSWORD=$(random 32)
EOF
  echo "Đã tạo .env. Mật khẩu quản trị nằm trong file đó; đổi sau khi đăng nhập."
fi

docker compose up -d --build
port=$(sed -n 's/^CREWDUVA_PORT=//p' .env)
echo "Mở http://localhost:${CREWDUVA_PORT:-${port:-4200}}"
