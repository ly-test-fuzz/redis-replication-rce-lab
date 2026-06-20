# CVE-2022-0543 漏洞成因分析

## 核心问题：动态链接 + 遗漏清理

### 上游 Redis 的做法（安全）

上游 Redis **静态链接** bundled Lua，并在 `luaLoadLibraries()` 中**不加载** `package` 和 `os` 库：

```c
void luaLoadLibraries(lua_State *lua) {
    luaLoadLib(lua, "", luaopen_base);
    luaLoadLib(lua, LUA_TABLIBNAME, luaopen_table);
    luaLoadLib(lua, LUA_STRLIBNAME, luaopen_string);
    luaLoadLib(lua, LUA_MATHLIBNAME, luaopen_math);
    luaLoadLib(lua, LUA_DBLIBNAME, luaopen_debug);
    luaLoadLib(lua, "cjson", luaopen_cjson);
    luaLoadLib(lua, "struct", luaopen_struct);
    luaLoadLib(lua, "cmsgpack", luaopen_cmsgpack);
    luaLoadLib(lua, "bit", luaopen_bit);

#if 0 /* Stuff that we don't load currently, for sandboxing concerns. */
    luaLoadLib(lua, LUA_LOADLIBNAME, luaopen_package);  // ← 禁用
    luaLoadLib(lua, LUA_OSLIBNAME, luaopen_os);          // ← 禁用
#endif
}
```

由于静态链接，`luaopen_package` 和 `luaopen_os` 的符号甚至**不存在于二进制中**。

### Debian 的做法（引入漏洞）

Debian 打包 Redis 时做了两件事：

1. **动态链接系统 liblua5.1.so**：`luaopen_package` 和 `luaopen_os` 作为共享库符号**始终可用**
2. **通过 `lua_libs_debian.c` 加载系统 Lua 模块**：在 Lua 解释器初始化阶段，加载了 `liblua5.1-cjson.so` 和 `liblua5.1-bitop.so`，此过程中 `package` 变量被引入全局环境

Debian 的补丁清除了 `module` 和 `require` 变量，但**遗漏了 `package`**。

### 漏洞触发链

```
1. Debian 链接系统 liblua5.1.so
   → luaopen_package 符号存在于进程中

2. Lua 解释器初始化时加载系统模块
   → package 全局变量被创建

3. Debian 补丁清除了 module、require，但遗漏 package
   → package.loadlib 可用

4. package.loadlib("/usr/lib/.../liblua5.1.so.0", "luaopen_io")
   → 加载 io 库

5. io.popen("任意命令")
   → RCE
```

## 为什么上游 Redis 不受影响

1. **静态链接**：`luaopen_package` / `luaopen_os` 符号不存在于二进制
2. **`#if 0` 禁用**：即使符号存在，也不会被加载
3. **无系统模块加载**：不加载 Debian 的 `lua_libs_debian.c`

## 修复方式

Debian 的修复是在 Lua 沙箱初始化代码中**清除 `package` 全局变量**：

```c
lua_pushnil(lua);
lua_setglobal(lua, "package");
```

这使得 `package.loadlib` 不可访问，阻断了利用链。
