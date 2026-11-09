# libsodium 国密(SM2/SM3/SM4)算法支持 — 实施计划

## Context

OpenZiti 端到端加密数据面依赖 libsodium 软算法：X25519 密钥协商（`crypto_kx`/`crypto_scalarmult`）+ XChaCha20-Poly1305 AEAD（`crypto_aead_xchacha20poly1305` + `crypto_secretstream`）+ SHA/Blake2b 哈希。

本仓库即 libsodium（上游 master，`origin: jedisct1/libsodium`）。目标是**向该软算法库新增国密算法支持**，为 OpenZiti 国密改造提供底层原语：

| 现有原语 | 国密替代 | 标准 | 用途 |
|---|---|---|---|
| SHA-256/512、Blake2b | **SM3** | GB/T 32905-2016 | 哈希、HMAC、KDF |
| ChaCha20/AES/Salsa20 | **SM4** | GB/T 32907-2016 | 对称加密（CTR / GCM） |
| X25519 / `crypto_kx` / Ed25519 | **SM2** | GB/T 32918-2016 | 密钥协商（32918.3）+ 签名（32918.2） |

> 本计划只做 libsodium 层的国密原语；OpenZiti 侧把 `crypto_kx`/`secretstream`/`crypto_aead_xchacha20poly1305` 替换为 SM 版本属于下游仓库工作，但 API 设计需与 OpenZiti 调用方式对齐。

## 已确认决策

1. **范围**：SM2 + SM3 + SM4 全做。
2. **SM2 用途**：签名 + 密钥协商都做。
3. **编码**：libsodium 风格定长 raw，不用 ASN.1 DER。
4. **实现来源**：不重复造轮子 —— 移植 **GmSSL 3.x（Apache-2.0）** 的自包含 C 实现（`src/sm2_z256.c`、`src/sm2_alg.c`、`src/sm3.c`、`src/sm4.c`）；SM4-GCM 的可移植 GHASH 移植 **OpenSSL 3.x（Apache-2.0）`crypto/modes/gcm128.c`** 的 4-bit 查表实现。移植文件保留版权/许可声明。
5. **API 表面**：全量 —— hash / auth(hmac) / stream / aead / sign / scalarmult / kx / box / secretstream。
6. **交付顺序**：Phase 1（SM3）→ Phase 2（SM4）→ Phase 3（SM2）→ Phase 4（组合封装），每阶段独立编译/测试/合入。

## Approach

沿用 libsodium 既有模块化架构，每个算法新增 `crypto_*` 模块，完全复用现有目录/命名/构建约定（dispatch 文件 + `ref/` 实现 + 公共头 + `sodium.h` + `Makefile.am` + 符号表 + KAT 测试）。

### API 与常量（定长 raw 编码约定）

**SM3**（`crypto_hash_sm3` / `crypto_auth_hmacsm3`）
- `crypto_hash_sm3_BYTES = 32`；state = `{uint32_t state[8]; uint64_t count; uint8_t buf[64];}`
- 接口同 `crypto_hash_sha256`：`bytes/statebytes/init/update/final` + 一次性 `crypto_hash_sm3`
- `crypto_auth_hmacsm3_BYTES = 32`、`KEYBYTES = 32`，接口同 `crypto_auth_hmacsha256`

**SM4**（`crypto_stream_sm4` / `crypto_aead_sm4gcm`）
- `crypto_stream_sm4_KEYBYTES = 16`、`NONCEBYTES = 16`（128-bit 初始计数器）、`MESSAGEBYTES_MAX = SODIUM_SIZE_MAX`
- 接口同 `crypto_stream_salsa20`：`stream/xor/xor_ic/keygen`
- `crypto_aead_sm4gcm_KEYBYTES = 16`、`NSECBYTES = 0`、`NPUBBYTES = 12`、`ABYTES = 16`
- 接口同 `crypto_aead_aes256gcm`（无 `beforenm` 预计算接口，同 xchacha20poly1305 风格即可），`_is_available()` 恒为 1（纯软件）

**SM2**（`crypto_core_sm2` / `crypto_sign_sm2` / `crypto_scalarmult_sm2` / `crypto_kx_sm2`）
- `crypto_sign_sm2_BYTES = 64`（`r(32BE) || s(32BE)`）、`SEEDBYTES = 32`、`PUBLICKEYBYTES = 64`（`X(32BE) || Y(32BE)` 无前缀）、`SECRETKEYBYTES = 32`（标量 d）
- 接口同 `crypto_sign_ed25519`：`sign/open/detached/verify_detached/keypair/seed_keypair/sk_to_pk`
- `crypto_scalarmult_sm2_BYTES = 32`（共享点 x 坐标）、`SCALARBYTES = 32`；接口同 `crypto_scalarmult_curve25519`：`scalarmult/scalarmult_base`
- `crypto_kx_sm2_PUBLICKEYBYTES = 64`、`SECRETKEYBYTES = 32`、`SEEDBYTES = 32`、`SESSIONKEYBYTES = 32`、`PRIMITIVE = "sm2sm3"`；接口与 `crypto_kx` 完全对齐（ECDH + SM3 KDF 替代 blake2b KDF）
- SM2 签名按 GB/T 32918.2，`ZA = SM3(ENTLA || IDA || a || b || Gx || Gy || Px || Py)`，**IDA 取 GB/T 标准默认值 `"1234567812345678"`**（与 OpenSSL/GmSSL 默认一致，便于交叉验证）；`e = SM3(ZA || M)`，`r = (e + x1) mod n`，`s = ((1+d)⁻¹(k - r·d)) mod n`，`(r,s)` 各 32B 大端拼接

**组合封装**（Phase 4，对齐 OpenZiti 数据面）
- `crypto_box_sm2sm4gcm`：SM2 ECDH + SM3 KDF + SM4-GCM；`NONCEBYTES = 12`（= sm4gcm NPUB），`PUBLICKEYBYTES = 64`、`SECRETKEYBYTES = 32`；接口同 `crypto_box_curve25519xsalsa20poly1305`（easy/afternm/detached/keypair/beforenm）
- `crypto_secretstream_sm4gcm`：SM4-GCM + SM3 的 ratchet 流式加密；`HEADERBYTES = 12`（= sm4gcm NPUB）、`KEYBYTES = 16`、`ABYTES = 17`（16B GCM tag + 1B 消息 tag）；TAG_MESSAGE/PUSH/REKEY/FINAL 语义与 `crypto_secretstream_xchacha20poly1305` 一致

## Files to modify

### 公共头文件（新增，均需加入 `sodium.h`）
- `src/libsodium/include/sodium/crypto_hash_sm3.h`
- `src/libsodium/include/sodium/crypto_auth_hmacsm3.h`
- `src/libsodium/include/sodium/crypto_stream_sm4.h`
- `src/libsodium/include/sodium/crypto_aead_sm4gcm.h`
- `src/libsodium/include/sodium/crypto_core_sm2.h`
- `src/libsodium/include/sodium/crypto_sign_sm2.h`
- `src/libsodium/include/sodium/crypto_scalarmult_sm2.h`
- `src/libsodium/include/sodium/crypto_kx_sm2.h`
- `src/libsodium/include/sodium/crypto_box_sm2sm4gcm.h`
- `src/libsodium/include/sodium/crypto_secretstream_sm4gcm.h`
- `src/libsodium/include/sodium.h`（追加 include）

### 实现（新增）
- `src/libsodium/crypto_hash/sm3/hash_sm3.c` + `ref/hash_sm3_ref.c`
- `src/libsodium/crypto_auth/hmacsm3/auth_hmacsm3.c`
- `src/libsodium/crypto_stream/sm4/stream_sm4.c` + `ref/stream_sm4_ref.c` + `stream_sm4.h`
- `src/libsodium/crypto_aead/sm4gcm/aead_sm4gcm.c` + `ref/aead_sm4gcm_ref.c`（含可移植 GHASH）
- `src/libsodium/crypto_core/sm2/ref/fe.h`、`fe.c`、`ge.h`、`ge.c`（SM2 素域 p 快速约减 + 点运算）
- `src/libsodium/crypto_sign/sm2/sign_sm2.c` + `ref/sign_sm2_ref.c`
- `src/libsodium/crypto_scalarmult/sm2/scalarmult_sm2.c` + `ref/scalarmult_sm2_ref.c`
- `src/libsodium/crypto_kx/sm2/kx_sm2.c`
- `src/libsodium/crypto_box/sm2sm4gcm/box_sm2sm4gcm.c`
- `src/libsodium/crypto_secretstream/sm4gcm/secretstream_sm4gcm.c`

### 构建系统
- `src/libsodium/Makefile.am`（`libsodium_la_SOURCES` 加入上述 .c/.h）
- （后续可选）`builds/msvc/vs20xx/*.vcxproj*`、`build.zig` 同步登记文件

### 测试与符号
- `test/default/sm3.c`、`hmacsm3.c`、`sm4.c`、`sm4gcm.c`、`sm2_sign.c`、`sm2_scalarmult.c`、`sm2_kx.c`、`box_sm2sm4gcm.c`、`secretstream_sm4gcm.c` + 各自 `.exp`
- `test/default/Makefile.am`（EXTRA_DIST + 测试程序注册）
- `test/symbols/all-symbols.txt`（新增公共符号，字母序）
- KAT 向量可放 `test/vectors/`（参考现有 vectors 目录）

## Reuse

**libsodium 内部样板**
- `crypto_hash/sha256/`（dispatch + 实现分层）→ SM3
- `crypto_stream/salsa20/`（dispatch + `ref/`）→ SM4-CTR
- `crypto_aead/aes256gcm/`（AEAD 接口 + GCM 结构）→ SM4-GCM
- `crypto_sign/ed25519/`、`crypto_scalarmult/curve25519/`、`crypto_core/ed25519/`（ref10 组织）→ SM2
- `crypto_kx/crypto_kx.c`、`crypto_box/curve25519xsalsa20poly1305/`、`crypto_secretstream/xchacha20poly1305/` → Phase 4 组合封装
- 工具宏：`private/common.h` 的 `ROTL32`/`STORE32_BE`/`LOAD32_BE`/`sodium_memzero`/`COMPILER_ASSERT`/`sodium_misuse`；`utils.h`；`randombytes.h`
- 校验脚本：`test/constcheck.sh`（自动校验 `*_BYTES` 宏）、`test/rename-globals.sh`（符号前缀）、`test/symbols/all-symbols.txt`

**外部参考实现（移植源）**
- GmSSL 3.x（Apache-2.0）：`src/sm2_z256.c`（SM2 素域 256-bit 模运算，自包含）、`src/sm2_alg.c`（点运算）、`src/sm3.c`、`src/sm4.c`
- OpenSSL 3.x（Apache-2.0）：`crypto/modes/gcm128.c` 可移植 GHASH（4-bit 查表）
- 移植文件头保留原始版权 + Apache-2.0 声明，仓库根或 `THANKS`/新增 `THIRD_PARTY_NOTICES` 记录来源

## Steps

### Phase 1 — SM3 + HMAC-SM3
- [ ] 1. 新增 `crypto_hash_sm3.h`（32B 输出、state 结构、init/update/final/oneshot）。
- [ ] 2. 实现 `hash_sm3.c`（dispatch）+ `ref/hash_sm3_ref.c`（IV=`7380166f...b0fb0e4e`、消息扩展、压缩函数、padding，移植 GmSSL `sm3.c`）。
- [ ] 3. 新增 `crypto_auth_hmacsm3.h` + `auth_hmacsm3.c`（仿 hmacsha256）。
- [ ] 4. 注册 `sodium.h` / `Makefile.am` / `all-symbols.txt`。
- [ ] 5. KAT 测试：GB/T 32905 官方向量 + HMAC-SM3 向量（`sm3.c`、`hmacsm3.c`）。

### Phase 2 — SM4（CTR stream + GCM AEAD）
- [ ] 6. 新增 `crypto_stream_sm4.h` + `stream_sm4.c`/`ref/stream_sm4_ref.c`（SM4 分组、密钥扩展 32 轮、CTR，移植 GmSSL `sm4.c`）。
- [ ] 7. 新增 `crypto_aead_sm4gcm.h` + `aead_sm4gcm.c`/`ref/aead_sm4gcm_ref.c`（SM4-CTR + 可移植 GHASH，仿 aes256gcm 接口，`_is_available()`=1）。
- [ ] 8. 注册构建/符号；KAT：GB/T 32907 SM4 分组向量 + GM/T 0002 SM4-GCM 向量 + `openssl sm4-ctr/sm4-gcm` 交叉验证。

### Phase 3 — SM2（core + sign + scalarmult + kx）
- [ ] 9. 新增 `crypto_core_sm2`：移植 GmSSL `sm2_z256.c` 的素域 p=2²⁵⁶-2²²⁴-2⁹⁶+2⁶⁴-1 快速约减、模乘/模逆；实现点加/倍点/标量乘（仿 ed25519 ref10 组织）。
- [ ] 10. 新增 `crypto_sign_sm2.h` + 实现：keypair/seed_keypair、GB/T 32918.2 签名/验签（ZA + SM3，raw `r||s`），`sk_to_pk`。
- [ ] 11. 新增 `crypto_scalarmult_sm2.h` + 实现（ECDH 共享 x 坐标）；新增 `crypto_kx_sm2`（`crypto_kx` 语义 + SM3 KDF）。
- [ ] 12. 注册构建/符号；KAT：官方向量 + 与 OpenSSL/GmSSL 交叉验证（签名 r/s、ECDH 共享密钥）。

### Phase 4 — 组合封装（对齐 OpenZiti 数据面）
- [ ] 13. `crypto_box_sm2sm4gcm`：SM2 ECDH + SM3 KDF 派生 16B 密钥，SM4-GCM（NONCEBYTES=12）；接口仿 `crypto_box_curve25519xsalsa20poly1305`。
- [ ] 14. `crypto_secretstream_sm4gcm`：SM4-GCM + SM3 ratchet（HEADERBYTES=12、ABYTES=17）；语义对齐 `crypto_secretstream_xchacha20poly1305`。
- [ ] 15. 注册构建/符号；加往返 + 篡改检测 + rekey 测试。

## Verification

```bash
./autogen.sh && ./configure && make -j"$(nproc)"
make check                              # test/default 全部 .exp 对比（含新增 KAT）
test/constcheck.sh                      # 校验新增 *_BYTES 宏与函数一致
test/rename-globals.sh                  # 校验符号前缀/导出
# 交叉验证（Phase 2/3 必做）：
#   sm3:   openssl dgst -sm3
#   sm4:   openssl enc -sm4-ctr / -sm4-gcm
#   sm2:   openssl pkeyutl -sign/-verify 与 ECDH，或 GmSSL 工具链
```

## 风险与注意

- **常量时间**：移植 GmSSL `sm2_z256` 后需按 libsodium 标准审查标量乘与模逆是否常量时间（签名/ECDH 用）；必要时用 libsodium 现有 `sodium_memzero`/`ACQUIRE_FENCE` 模式加固。
- **许可**：Apache-2.0 移植代码需保留版权声明；与 ISC 项目混布可行但需正确标注（新增 NOTICE 文件）。
- **无前置互操作约束**：raw `r||s` / 64B 公钥编码为 libsodium 风格，与标准 DER/压缩点不互通；交叉验证时需在工具侧做编码转换。
- **MSVC/Zig 构建**：本计划优先 autotools（Linux）；跨平台工程文件登记列为后续可选项。
