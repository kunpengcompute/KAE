# 920Lite Engine 性能测试

**在 ARM64 Linux 构建机上编译，将产物拷贝到 920Lite 模组后运行。** 模组无需编译器、开发包或 Python。

默认对下表每组配置先跑 920Lite 硬算，再跑 OpenSSL 1.1.1 软算。两次使用相同的操作、消息长度、并发数和计时时长。**同一操作的两组吞吐量和硬算加速比写在 CSV 的同一行。** 线程和进程两种模式分开计时。

| 加速器 | 算法 | 操作 | 线程数 | 进程数 |
| --- | --- | --- | --- | --- |
| HPRE | RSA-1024、2048、4096 | 密钥生成、公钥加密、私钥解密、签名、验签 | 1、4、8 | 1、4、8 |
| HPRE | SM2 | 加密、解密、签名、验签 | 1、4、8 | 1、4、8 |
| HPRE | ECDSA P-256、P-384、P-521 | 签名、验签 | 1、4、8 | 1、4、8 |
| SEC | AES-128、192、256 和 SM4 的 CBC、OFB、GCM | 加密、解密 | 1、4、8 | 1、4、8 |
| SEC | SM3、SHA-256、HMAC-SM3 | 摘要或消息认证 | 1、4、8 | 1、4、8 |

## 1. 在构建机上编译

构建机需与模组的 ARM64 Linux ABI 兼容。准备支持 GNU C11 的 GCC、GNU Make、Autoconf、Automake、Libtool、pkg-config、启用 ENGINE、ASYNC 和 SM4 的 OpenSSL 1.1.1 开发包，以及 920Lite UADK v1 SDK。

在 `kae2-920lite` 仓库根目录执行。按构建机实际安装路径修改前两行。

```bash
export UADK_PREFIX=/opt/920lite
export OPENSSL_PREFIX=/usr
bash build.sh engine_920lite &&
    sh KAEOpensslEngine/test/perf_test/920lite/run_perf.sh --build-only
```

第一条构建命令用当前源码重新生成 `kae.so`。第二条编译 `kae_perf` 并复制运行脚本，`--build-only` 会跳过性能测试。两步的产物都位于 `kae_output/920lite/`。从旧版升级时，请重新编译并一起更新模组上的 `kae_perf` 和 `run_perf.sh`。

默认从 `$UADK_PREFIX/include/uadk/v1/` 和 `$UADK_PREFIX/lib/` 读取 SDK。若目录不同，在编译前导出 `UADK_INCLUDEDIR`（包含 `wd.h`）、`UADK_LIBDIR`（包含 `libwd.so`）或 `OPENSSL_LIBDIR`（包含 `libcrypto.so`）。

## 2. 从构建机拷贝到模组

模组已有配套运行库时，从 `kae_output/920lite/` 拷贝以下三个文件到同一可写、可执行的目录。无需拷贝 `engine_smoke`、`kaetest` 或源码。运行脚本会根据同目录下是否存在 `perf.c` 判断是否需要编译，请将源码留在构建机上。

| 文件 | 用途 |
| --- | --- |
| `kae.so` | 920Lite OpenSSL 引擎 |
| `kae_perf` | 已编译的性能测试程序 |
| `run_perf.sh` | 一键执行测试并生成 CSV |

例如，模组支持 SSH 和 SCP 时，在构建机的仓库根目录执行以下命令，将 `BOARD` 替换为实际账号和地址。

```sh
BOARD='用户名@模组IP'
OUT=kae_output/920lite
ssh "$BOARD" 'mkdir -p /tmp/kae-perf' &&
    scp "$OUT/kae.so" "$OUT/kae_perf" "$OUT/run_perf.sh" "$BOARD:/tmp/kae-perf/"
```

模组需安装匹配的 920Lite 驱动，并能加载 UADK v1 的 `libwd` 和 OpenSSL 1.1.1 的 `libcrypto`。若缺少运行库，可在构建机上执行 `readelf -d kae_output/920lite/kae_perf kae_output/920lite/kae.so | grep NEEDED` 核对依赖名，将缺少的 ARM64 动态库实体及相应的版本链接一起放入模组的测试目录。

## 3. 在 920Lite 模组上运行

用有权访问 HPRE 和 SEC 设备的账号登录模组。以下示例假设 UADK 运行库位于 `/opt/920lite/lib`，OpenSSL 1.1.1 的 `libcrypto.so.1.1` 位于当前用户的主目录。请按模组上的实际路径设置 `UADK_LIBDIR` 和 `OPENSSL_LIBDIR`。

```sh
cd /tmp/kae-perf
chmod +x kae_perf
export OPENSSL_ENGINES="$PWD"
export UADK_LIBDIR=/opt/920lite/lib
export OPENSSL_LIBDIR="$HOME"
sh ./run_perf.sh
```

脚本设置 `OPENSSL_CONF=/dev/null`，并在测试前打印 glibc 解析出的 `libcrypto`、`libwd` 路径，检查引擎能否加载。按上述命令运行后，CSV 保存在模组的 `/tmp/kae-perf/` 下，脚本结束时会打印文件名。

### 选择和检查 OpenSSL 运行库

在模组上将 `OPENSSL_LIBDIR` 设为直接包含 `libcrypto.so.1.1` 的目录。脚本仅对 `kae_perf` 使用 `LD_PRELOAD`，在初始化检查和每组测试中直接加载 `$OPENSSL_LIBDIR/libcrypto.so.1.1`。目录名不能含空白或冒号。文件缺失、加载失败或解析到另一份同名库时，脚本在创建 CSV 前退出。无需修改系统库或重新编译。

若不指定 `OPENSSL_LIBDIR`，脚本会先检查显式设置的 `OPENSSL_PREFIX` 下的 `lib` 和 `lib64`，再按引擎目录、UADK 库目录、原有 `LD_LIBRARY_PATH` 和系统默认路径查找。

运行 `sh ./run_perf.sh --check` 可以单独检查加载路径、OpenSSL 的 SM4-ECB 和 SM3 支持以及引擎初始化。用 `PERF_BACKEND=sw sh ./run_perf.sh --check` 可跳过引擎检查。若路径正确但仍报 `undefined symbol: EVP_sm4_cbc`，可在构建机上用 `nm -D --defined-only /path/to/libcrypto.so.1.1 | grep -w EVP_sm4_cbc` 核对要部署的库是否导出该符号。引擎加载时就需要 SM4 接口。

## 参数与结果

- `sh run_perf.sh --dry-run` 列出测试组合和所选实现，无需编译或加载引擎。
- `PERF_BACKEND=both`（默认）对比硬算和软算。用 `PERF_BACKEND=hw sh run_perf.sh hw.csv` 或 `PERF_BACKEND=sw sh run_perf.sh sw.csv` 可单独测试一侧。仅测软算时无需 `kae.so` 和硬件设备，测试程序仍链接 `libwd`。
- 默认每种实现的每项操作计时 3000 毫秒，SEC 分别测试 1024、4096、65536 字节。全部成功时产生 636 行数据（HPRE 150 行，SEC 486 行）。两侧合计计时约 64 分钟，单侧约 32 分钟，另需预热并等待在途操作结束。RSA-4096 密钥生成可能明显延长用时。
- `SEC_BYTES` 指定完整消息长度。920Lite 引擎将 SM3、SHA-256 和 HMAC-SM3 的单次 UADK 请求限制为 4 KiB。引擎将 64 KiB 消息拆成 16 个 4 KiB 分片，依次下发 15 个 `DOING` 和 1 个 `END`。性能测试按整条消息计为一次操作。
- 例如 `PERF_MS=1000 SEC_BYTES="1024 4096" sh run_perf.sh result.csv` 可缩短计时并指定输出。消息长度需为 512～262144 字节且为 16 的倍数，以避开小包软件路径并满足 CBC 对齐要求。
- 默认输出到当前目录的 `kae_perf_920lite_年月日_时分秒.csv`，不会覆盖已有文件。通过启动检查后，某组的一侧失败时，脚本保留另一侧成功的结果并继续测试，最终返回非零退出码。失败或未选的一侧及加速比留空，两侧都失败时不写该组。

新版 CSV 将原来的 `ops_per_sec` 和 `MiB_per_sec` 两列加上 `hw_` 前缀，后面追加软算的两列和加速比。单独测试一侧时，列名和顺序不变。

| CSV 列 | 含义 |
| --- | --- |
| `algorithm`、`operation` | 算法及其规格、操作 |
| `bytes` | 明文或摘要的字节数。密钥生成留空，GCM 不计 AAD 和标签 |
| `mode`、`workers` | `thread` 或 `process`，以及执行该操作的线程数或进程数 |
| `hw_ops_per_sec`、`sw_ops_per_sec` | 硬算、软算所有执行者合计每秒完成的操作数 |
| `hw_MiB_per_sec`、`sw_MiB_per_sec` | 硬算、软算每秒处理的消息量，按 1 MiB = 1048576 字节计算。HPRE 留空 |
| `speedup` | 硬算每秒操作数除以软算每秒操作数，按未舍入的值计算。大于 1 表示硬算更快 |

两侧在独立的子进程中依次运行。硬算通过 OpenSSL 1.1.1 同步调用 `kae.so`，线程共享引擎，进程模式下每个执行者独立加载引擎。每次操作都必须观察到对应的 UADK v1 同步完成记录。软算不加载引擎，使用同一份 `libcrypto` 的默认实现，若观察到 UADK 完成记录则判为失败。标准 OpenSSL 1.1.1 没有内置 SM4-GCM，软算使用 OpenSSL 的通用 GCM 和 SM4-ECB 分组加密接口完成加解密和标签校验。

每个执行者使用自己的密钥、上下文和缓冲区，预热后统一开始。吞吐量按总完成次数除以从共同起点到最后一次完成的实际时间计算，使用单调时钟。

RSA 使用 PKCS#1 v1.5 填充，RSA 和 SM2 加密 32 字节消息。签验签直接使用预先准备的摘要，RSA 和 SM2 为 32 字节，ECDSA 按曲线分别为 32、48、64 字节。CBC 关闭填充，GCM 使用 12 字节 IV、16 字节 AAD 和 16 字节标签。HMAC-SM3 使用 32 字节密钥和单次 `EVP_DigestSign`。
