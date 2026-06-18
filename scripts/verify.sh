#!/usr/bin/env bash
# 验证主从复制状态
set -euo pipefail
echo "[master] $(docker exec redis-master redis-cli INFO replication 2>/dev/null | tr -d '\r' | grep -E '^(role|connected_slaves|slave0):' | tr '\n' ' ')"
echo "[slave ] $(docker exec redis-slave  redis-cli INFO replication 2>/dev/null | tr -d '\r' | grep -E '^(role|master_link_status|master_host):' | tr '\n' ' ')"
M_ROLE=$(docker exec redis-master redis-cli INFO replication 2>/dev/null | tr -d '\r' | grep '^role:' | cut -d: -f2)
S_STATUS=$(docker exec redis-slave  redis-cli INFO replication 2>/dev/null | tr -d '\r' | grep '^master_link_status:' | cut -d: -f2)
if [ "$M_ROLE" = "master" ] && [ "$S_STATUS" = "up" ]; then
  echo "[OK] 主从复制正常"
else
  echo "[FAIL] 主从复制异常 (master=$M_ROLE slave_link=$S_STATUS)" >&2
  exit 1
fi
