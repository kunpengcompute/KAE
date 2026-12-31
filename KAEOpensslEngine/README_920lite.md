# 920Lite OpenSSL Engine 使用说明

应用通过 OpenSSL 1.1.1 的 ENGINE 接口加载 `kae.so`（引擎 ID 为 `kae`），再通过 EVP 等接口调用 920Lite 加速器。

## 支持的算法

| 算法 | 硬件加速范围 |
| --- | --- |
| AES | CBC、OFB、GCM 加解密，密钥长度为 128、192 或 256 位 |
| SM4 | CBC、OFB、GCM 加解密，密钥长度为 128 位 |
| SM3、SHA-256 | 消息摘要，支持一次性或分段输入 |
| HMAC-SM3 | 消息认证，密钥长度为 1～64 字节，使用单次 `EVP_DigestSign` 调用 |
| RSA | 密钥生成、加解密、签名和验签，密钥长度为 1024、2048 或 4096 位 |
| SM2 | 加解密、签名和验签 |
| ECDSA | P-256、P-384、P-521 曲线上的签名和验签 |

RSA 使用其他密钥长度（如 3072 位）或 ECDSA 使用其他曲线时，引擎回退到 OpenSSL 软件实现。EC 密钥生成和 ECDH 也由 OpenSSL 处理。

## 编译与产物

在 ARM64 Linux 构建机上安装 GCC、GNU Make、Autoconf、Automake、Libtool 和 pkg-config，准备启用 ENGINE 和 ASYNC 的 OpenSSL 1.1.1 开发包及 920Lite UADK v1 SDK。

在**仓库根目录**执行以下命令。示例中，UADK v1 SDK 安装在 `/opt/920lite`，OpenSSL 安装在 `/usr`。请按实际安装路径调整这两个变量的值。

```bash
UADK_PREFIX=/opt/920lite OPENSSL_PREFIX=/usr bash build.sh engine_920lite
```

脚本默认在 SDK 的 `include/uadk/v1/` 和 `lib/` 下查找头文件和库。如果目录不同，可分别用 `UADK_INCLUDEDIR` 和 `UADK_LIBDIR` 指定 `wd.h` 和 `libwd.so` 所在目录。

编译生成的引擎文件位于仓库根目录下的 **`kae_output/920lite/kae.so`**。脚本不会自动安装引擎。

## 调用约定

### 加载与释放引擎

1. 将 `OPENSSL_ENGINES` 设为 `kae.so` 所在目录，确保运行时能找到配套的 `libwd.so` 和 `libcrypto.so`。
2. 调用 `ENGINE_load_dynamic()`，通过 `ENGINE_by_id("kae")` 获取引擎指针 `e`。确认 `e` 非空且 `ENGINE_init(e)` 返回 1 后，再调用下列接口。
3. 释放所有使用该引擎的上下文和密钥后，依次调用 `ENGINE_finish(e)` 和 `ENGINE_free(e)`。

### AES 和 SM4

将 `e` 作为 `EVP_EncryptInit_ex` 或 `EVP_DecryptInit_ex` 的第三个参数。CBC 和 OFB 使用 16 字节的 IV。SM4-GCM 由引擎注册，需在引擎初始化成功后调用 `EVP_get_cipherbyname("SM4-GCM")` 获取算法。

AES-GCM 和 SM4-GCM 均使用 12 字节的 IV，硬件支持 8～16 字节的认证标签。

- **输入顺序** 如有附加认证数据（AAD），先将 `EVP_EncryptUpdate` 或 `EVP_DecryptUpdate` 的输出指针设为 `NULL`，提交全部 AAD，再分一次或多次提交正文。累计 AAD 超过 2032 字节时，引擎切换到软件实现。
- **加密** 在 `EVP_EncryptFinal_ex` 成功后，调用 `EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, taglen, tag)` 获取标签。
- **解密** 在提交正文前或最后一次 `EVP_DecryptUpdate` 后，调用 `EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, taglen, tag)` 设置标签。1～7 字节的标签须在提交正文前设置，此时使用软件实现。

**只有 `EVP_DecryptFinal_ex` 返回 1 后才能使用明文。** 缺少标签或认证失败时，丢弃本条消息的全部输出。

### 摘要和 HMAC-SM3

- **SM3、SHA-256** 使用 `EVP_DigestInit_ex(ctx, md, e)` 初始化，`md` 取 `EVP_sm3()` 或 `EVP_sha256()`。通过 `EVP_DigestUpdate` 输入数据，最后调用 `EVP_DigestFinal_ex` 获取摘要。
- **HMAC-SM3** 使用 `EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, key, keylen)` 创建密钥 `pkey`。调用 `EVP_DigestSignInit(ctx, NULL, EVP_sm3(), e, pkey)` 后，用 `EVP_DigestSign` 一次传入完整消息。密钥长度超出硬件支持范围或使用 `EVP_DigestSignUpdate` 和 `EVP_DigestSignFinal` 分段计算时，引擎回退到 OpenSSL 软件实现。

### RSA、SM2 和 ECDSA

- **RSA** 使用 `RSA_new_method(e)` 创建密钥对象。对已导入的密钥，可通过 `RSA_set_method(rsa, ENGINE_get_RSA(e))` 绑定引擎。
- **SM2** 使用 SM2 曲线的 EC 密钥时，先调用 `EVP_PKEY_set_alias_type(pkey, EVP_PKEY_SM2)`，再调用 `EVP_PKEY_CTX_new(pkey, e)`。签名和验签双方须使用相同的用户 ID。自定义 ID 时，在 `EVP_DigestSignInit` 或 `EVP_DigestVerifyInit` 前调用 `EVP_PKEY_CTX_set1_id` 设置 ID，并用 `EVP_MD_CTX_set_pkey_ctx` 关联上下文。
- **ECDSA** 使用 `EVP_PKEY_CTX_new(pkey, e)` 为已有密钥选择引擎，也可调用 `ENGINE_set_default_EC(e)` 为后续创建的 EC 密钥设置默认引擎。引擎会按曲线阶的位数截断过长的摘要。
