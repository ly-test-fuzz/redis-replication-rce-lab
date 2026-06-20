# CVE-2022-0543 漏洞信息

## 基本信息

- **CVE**: CVE-2022-0543
- **CVSS**: 10.0 Critical
- **发现者**: Reginaldo Silva (ubercomp.com)
- **公开时间**: 2022-02-18 (Debian DSA-5081-1)
- **类型**: Lua 沙箱逃逸 → RCE

## 影响范围

仅影响 **Debian/Ubuntu 及其衍生发行版** 打包的 Redis，上游 Redis 不受影响。

| 发行版 | 受影响版本 | 修复版本 |
|---|---|---|
| Debian Bullseye (11) | redis-server 5:6.0.16-1+deb11u1 及之前 | 5:6.0.16-1+deb11u2 |
| Debian Buster (10) | redis-server 5:5.0.14-1+deb10u1 及之前 | 5:5.0.14-1+deb10u2 |
| Ubuntu 20.04 (focal) | 受影响 | USN-5316-1 |
| Ubuntu 21.10 (impish) | 受影响 | USN-5316-1 |

## 相关安全公告

- [Debian DSA-5081-1](https://www.debian.org/security/2021/dsa-5081)
- [Ubuntu USN-5316-1](https://ubuntu.com/security/notices/USN-5316-1)
- [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0543)

## 参考资料

- [原始研究报告 (ubercomp.com)](https://www.ubercomp.com/posts/2022-01-20_redis_on_debian_rce)
- [Debian Bug #1005787](https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1005787)
- [Redis 安全文档](https://redis.io/docs/latest/operate/oss_and_stack/management/security/)
