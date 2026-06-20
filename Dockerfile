# CVE-2022-0543 复现环境
#
# 漏洞根因：Debian 打包 Redis 时使用系统 liblua5.1.so（动态链接），
# 且在 Lua 解释器初始化阶段加载了 package 库但忘记清除 package 全局变量，
# 导致 package.loadlib 可用，可加载任意共享库实现沙箱逃逸 RCE。
#
# 本 Dockerfile 复现此漏洞：
# 1. 链接系统 liblua5.1.so（Debian 打包方式）
# 2. 启用 luaopen_package（模拟 Debian 忘记清除 package 的效果）

FROM debian:bullseye-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        wget \
        ca-certificates \
        liblua5.1-0-dev \
        libjemalloc-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN wget -q https://download.redis.io/releases/redis-6.0.16.tar.gz \
    && tar xzf redis-6.0.16.tar.gz

WORKDIR /build/redis-6.0.16

# 构建 deps（除 lua 外），lua 使用系统版本
RUN cd deps && make hiredis linenoise jemalloc -j$(nproc)

# 编译 Redis 特有的 Lua 扩展（cjson + 依赖, struct, cmsgpack, bit）
RUN cd deps/lua/src && \
    gcc -O2 -fPIC -I/usr/include/lua5.1 -DLUA_USE_LINUX -c \
        lua_cjson.c strbuf.c fpconv.c lua_struct.c lua_cmsgpack.c lua_bit.c && \
    ar rcs libredis_lua_ext.a \
        lua_cjson.o strbuf.o fpconv.o lua_struct.o lua_cmsgpack.o lua_bit.o

# 修改 src/Makefile：使用系统 liblua5.1 + Redis Lua 扩展
RUN sed -i 's|-I../deps/lua/src|-I/usr/include/lua5.1|g' src/Makefile && \
    sed -i 's|../deps/lua/src/liblua.a|-L../deps/lua/src -lredis_lua_ext -llua5.1|g' src/Makefile

# 关键：启用 luaopen_package 和 luaopen_os（模拟 CVE-2022-0543 漏洞状态）
# 原始 Redis 在 #if 0 中禁用了这些，Debian 打包时通过 lua_libs_debian.c 间接加载了 package
# 但忘记清除 package 全局变量，导致沙箱逃逸
RUN sed -i '/#if 0.*sandboxing concerns/c\#if 1' src/scripting.c

# 编译 Redis
RUN make -C src -j$(nproc) 2>&1 | tail -5

# 验证：确认链接了系统 liblua5.1
RUN echo "=== ldd ===" && ldd src/redis-server | grep lua && \
    echo "[+] Linked against system liblua5.1.so"

# 安装
RUN cp src/redis-server src/redis-cli /usr/local/bin/

# 清理
WORKDIR /
RUN rm -rf /build && \
    apt-get purge -y build-essential wget ca-certificates pkg-config && \
    apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

EXPOSE 6379
CMD ["redis-server", "--protected-mode", "no", "--bind", "0.0.0.0"]
