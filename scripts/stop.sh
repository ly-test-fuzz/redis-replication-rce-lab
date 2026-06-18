#!/usr/bin/env bash
# 停止并移除容器
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose down
echo "[+] 已停止"
