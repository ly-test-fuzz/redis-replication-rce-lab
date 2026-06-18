#!/usr/bin/env bash
# 启动 Redis 主从复制测试环境
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose up -d
echo "[+] 等待实例就绪..."
sleep 4
bash scripts/verify.sh
