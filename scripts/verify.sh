#!/bin/bash
set -e
cd "$(dirname "$0")/.."
echo "[*] 检查 Redis 版本..."
docker exec redis-cve-2024-31449 redis-cli INFO server | grep redis_version | tr -d '\r'
echo "[*] 测试 bit 库可用性..."
docker exec redis-cve-2024-31449 redis-cli EVAL 'return bit.tohex(0xffffffff, 8)' 0
echo "[+] 环境就绪"
