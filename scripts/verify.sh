#!/bin/bash
# 验证 CVE-2022-0543 环境是否存在漏洞
set -e
cd "$(dirname "$0")/.."

echo "[*] 检查 Redis 版本与打包信息..."
docker exec redis-cve-2022-0543 redis-cli INFO server | grep -E "redis_version|os:" | tr -d '\r'

echo
echo "[*] 检查 liblua5.1 链接..."
docker exec redis-cve-2022-0543 ldd /usr/bin/redis-server | grep lua || echo "[-] 未找到 lua 动态链接"

echo
echo "[*] 检查 Lua package 变量可访问性..."
RESULT=$(docker exec redis-cve-2022-0543 redis-cli EVAL 'if package then return "VULNERABLE" else return "SAFE" end' 0)
echo "    结果: $RESULT"

if echo "$RESULT" | grep -q "VULNERABLE"; then
    echo
    echo "[+] 环境存在 CVE-2022-0543 漏洞！"
else
    echo
    echo "[-] 环境不受影响"
fi
