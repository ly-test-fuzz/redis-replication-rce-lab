# CVE-2024-31449 复现环境
# Redis 7.2.4 (修复前版本) — Lua bit 库栈缓冲区溢出
# 影响: Redis 2.6 ~ 6.2.15, 7.0.0 ~ 7.2.5, 7.3.0 ~ 7.4.0
# 修复: 6.2.16, 7.2.6, 7.4.1
FROM redis:7.2.4-bookworm

# 以无密码、关闭 protected-mode 启动
EXPOSE 6379
CMD ["redis-server", "--protected-mode", "no", "--bind", "0.0.0.0"]
