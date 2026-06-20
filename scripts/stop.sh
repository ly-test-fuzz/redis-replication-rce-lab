#!/bin/bash
cd "$(dirname "$0")/.."
docker compose down
echo "[+] 环境已停止"
