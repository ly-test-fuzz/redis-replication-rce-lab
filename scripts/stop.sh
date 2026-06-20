#!/bin/bash
# 停止 CVE-2022-0543 复现环境
cd "$(dirname "$0")/.."
docker compose down
echo "[+] 环境已停止"
