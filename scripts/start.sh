#!/bin/bash
# 启动 CVE-2022-0543 复现环境
set -e
cd "$(dirname "$0")/.."
docker compose up -d --build
echo "[+] 等待 Redis 启动..."
sleep 2
docker exec redis-cve-2022-0543 redis-cli PING
echo "[+] 环境已就绪: redis://127.0.0.1:6379"
