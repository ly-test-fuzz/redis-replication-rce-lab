#!/usr/bin/env bash
# 重置环境: 停止 + 重新启动
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose down -v 2>/dev/null || true
bash scripts/start.sh
