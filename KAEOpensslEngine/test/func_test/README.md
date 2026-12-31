# OpenSSL Engine 功能测试

两平台共用一套 GoogleTest。编译时用 `PLATFORM` 选择源文件和测试参数，运行时用 `--platform` 校验构建目标和实际加载的 `kae.so`。列出用例不需要设备或 Engine。

## 920lite 编译

在与模组 ABI 兼容的 ARM64 Linux 构建机上，从 `kae2-920lite` 仓库根目录执行。示例假设带 ENGINE、ASYNC 的 OpenSSL 1.1.1 安装在 `/usr`，920Lite UADK v1 SDK 安装在 `/opt/920lite`。需有匹配的 C/C++11 工具链和 GNU Make。

只运行 HPRE 或其他常规功能用例时，编译 `kaetest` 即可。`ALL=y` 选中 920lite 的全部功能套件，运行时再用 `--gtest_filter` 筛选。已有匹配的 `kae.so` 时无需重编 Engine。

```bash
export OPENSSL_PREFIX=/usr
PLATFORM=920lite sh KAEOpensslEngine/test/func_test/build.sh -j8 ALL=y
```

需要额外的 `kaetest_hw` 和 `kae-v1-test` 时，使用 `board` 目标。它同时构建相同的 `kaetest`，无需先执行上面的命令。下面的 `engine_920lite` 单独生成 `kae.so` 和 `engine_smoke`，需要 Autoconf、Automake 和 Libtool。

```bash
export UADK_PREFIX=/opt/920lite
export OPENSSL_PREFIX=/usr
bash build.sh engine_920lite
PLATFORM=920lite sh KAEOpensslEngine/test/func_test/build.sh -j8 ALL=y board
```

- 单独编译 `kaetest` 无需 UADK 开发包。编译 Engine 和 `board` 辅助程序时，默认读取 `$UADK_PREFIX/include/uadk/v1/wd.h` 及同目录头文件和 `$UADK_PREFIX/lib/libwd.so`。HPRE 头文件须支持 `bd_type` 和 `WCRYPTO_BD_HISI`。目录不同时，在编译前分别导出 `UADK_INCLUDEDIR`（直接包含 `wd.h`）、`UADK_LIBDIR` 和 `OPENSSL_LIBDIR`。
- 首次构建 UT 自动下载并校验 GoogleTest 1.11.0，需要 curl 或 wget、sha256sum 和 unzip。离线构建时可提前将原版 `googletest-release-1.11.0.zip` 放入 `KAEOpensslEngine/test/gtest-download/`，或将 `GTEST_DIR` 设为包含 `src/gtest-all.cc` 的绝对目录。
- 920lite 默认使用 `GLIBCXX_USE_CXX11_ABI=0`，让 GoogleTest、`kaetest` 和 `kaetest_hw` 使用与模组匹配的旧版 libstdc++ ABI。鲲鹏默认跟随编译器。可传 `0`、`1` 或 `default`，不同 ABI 的目标文件分开缓存。

如果旧版 `kaetest` 启动时报 `std::__cxx11::basic_string` 或 `_ZNSt7__cxx11...` 符号缺失，在构建机上重新编译并替换模组上的 `kaetest` 即可。仅修复测试程序的 C++ 依赖时无需重编 `kae.so`。

```sh
PLATFORM=920lite sh KAEOpensslEngine/test/func_test/build.sh -j8 ALL=y GLIBCXX_USE_CXX11_ABI=0
```

若模组仍缺少其他 `GLIBCXX` 或 `CXXABI` 符号，先用 `ldd ./kaetest` 确认实际加载的 `libstdc++.so.6`。若构建机有目标平台的静态 C++ 运行库，可给上面的命令追加 `LDFLAGS="-static-libstdc++ -static-libgcc"`。OpenSSL 和 glibc 仍动态链接。

## 传到模组

把 `kae_output/920lite/` 下需要的文件放到模组的同一可写目录，如 `/tmp/kae-ut`。可在构建机上打包后传输。

| 文件 | 用途 |
| --- | --- |
| `kae.so` | 本次编译的 920lite Engine |
| `engine_smoke` | 独立冒烟测试，含 SM4-GCM 标准向量 |
| `kaetest` | 常规功能、边界、互操作、异步、并发、fork 和队列测试 |
| `kaetest_hw` | 可选，复用 `Offload.*` 用例，核验真实 UADK 调用和完成情况 |
| `kae-v1-test` | 可选，在独立进程中运行 v1 故障注入和流式回归 |

```bash
tar -C kae_output/920lite -czf kae-ut-920lite.tar.gz \
    kae.so engine_smoke kaetest kaetest_hw kae-v1-test
```

只运行功能用例时，传输 `kae.so` 和 `kaetest` 即可，并执行 `chmod +x kaetest`。GoogleTest 已编入程序。模组需有匹配的 920Lite 驱动、UADK v1 运行库、OpenSSL 1.1.1 和 C++ 运行库。若依赖未安装，需一同部署对应架构的动态库及其 SONAME 链接，并将目录加入下方的 `LD_LIBRARY_PATH`。

## 在模组上运行

假设已将完整压缩包传到 `/tmp`。使用有设备访问权限的账号，按模组实际路径调整运行库目录。若已直接传入所需文件，可跳过解压，并只给已传入的程序添加执行权限。

```sh
mkdir -p /tmp/kae-ut
cd /tmp/kae-ut
tar -xzf /tmp/kae-ut-920lite.tar.gz
chmod +x engine_smoke kaetest kaetest_hw kae-v1-test
export OPENSSL_ENGINES="$PWD"
export OPENSSL_CONF=/dev/null
export LD_LIBRARY_PATH="/opt/920lite/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
./kaetest --platform 920lite --gtest_list_tests
```

### SEC 功能和队列测试

920lite 的 `kaetest` 默认用 **1 个线程**执行 SEC 压力用例。加上 `--sec-threads=10` 即可恢复原来的 10 线程并发，需留出 10 个可用 SEC 队列。该参数只接受 `1` 或 `10`，也可以写成 `--sec-threads 10`。两种模式的用例名和过滤器相同，HPRE 线程数不受影响。

```sh
# 只跑 SEC，默认单线程
./kaetest --platform 920lite --gtest_filter='-*Rsa*:*Sm2*:*Ecdsa*' \
    --gtest_output=xml:920lite-sec.xml
# 同一组用例，恢复 10 线程压力测试
./kaetest --platform 920lite --sec-threads=10 --gtest_filter='-*Rsa*:*Sm2*:*Ecdsa*' \
    --gtest_output=xml:920lite-sec-10.xml
# 只跑 SM3 和 SM4 队列测试
./kaetest --platform 920lite --gtest_filter='Sm3*QueueTestGroup.*:Sm4*QueueTestGroup.*'
```

设备需支持 UADK v1 的 `cipher`、`digest` 和 `aead`。**单线程下完整 SEC 测试仍需两条可用队列**。GCM 分段处理会同时占用一条 AEAD 和一条 Cipher 队列，摘要复制需要两条 Digest 队列。fork 用例仍分别在父子进程中申请和释放队列。

[QueueTest](src/queue_test.cpp) 在用例之间重建三个 SEC 队列池。压力用例按实际线程数预先取得队列，再放回当前算法的池供工作线程复用。取不齐时先归还已取得的队列，再报错退出该用例。XML 中的 `sec_threads` 记录压力和队列用例的线程数。

- SM3 和 SM4 的 `MultithreadQueueTestGroup` 各跑两轮，每轮每线程执行 100 次。原有单线程队列用例固定每轮执行 5 次。复用检查等待 3 秒，释放检查等待 8 秒后显式回收队列，再为第二轮申请队列。
- Cipher 和 Digest 压力用例按所选线程数执行。SM4 与 AES 混合用例始终覆盖 10 组输入，默认依次执行，开启并发后每个线程处理一组。短包、算法开关、超出硬件支持范围等用例仍会按预期走软件路径。硬件提交与完成情况用 `kaetest_hw` 的代表用例核验。
- 使用与 UT 匹配的 `kae.so`，需导出三个 SEC 队列池及其初始化、上下文释放函数，以及 `kae_get_node_from_pool`、`kae_put_node_to_pool`、`kae_queue_pool_check_and_release`。常规 `kaetest` 编译仍无需 UADK SDK。

### GCM 无 AAD 回归

有正文且 AAD 为空时，Engine 直接用 16 字节全零块初始化 `FIRST`，`END` 仍传真实的 AAD 长度 0。正文和 AAD 都为空时只提交一次 `BLOCK`。

```sh
./kaetest --platform 920lite --gtest_filter=Offload.GcmNoAad
```

`Offload.GcmNoAad` 覆盖 AES-128/192/256-GCM 和 SM4-GCM 的同步、异步加解密，核对密文和标签，包含 16 字节正文和跨 2048 字节分片的输入。运行 `./kaetest_hw --platform 920lite` 时，程序还会在提交给 libwd 前检查首包内容，并核对末包的 AAD 长度、请求数和完成情况。若日志出现 `invalid: first bd assoc bytes is 0!`，请核对实际加载的 `kae.so`。仅含 2032 字节 AAD 的 `BLOCK` 送包错误需单独排查。

### HPRE 功能和队列测试

只运行 HPRE 用例时，使用下面的过滤器选择 RSA、SM2、ECDSA 的功能和队列用例。过滤器区分大小写，单引号内的 `*` 无需转义。`kaetest` 启动时仍会核对整个 Engine 的注册信息。`engine_smoke` 和 `kaetest_hw` 都会执行 SEC 用例。

```sh
./kaetest --platform 920lite --gtest_filter='*Rsa*:*Sm2*:*Ecdsa*'
```

只运行三个算法的 6 个多线程队列用例时，可用以下命令。

```sh
./kaetest --platform 920lite \
    --gtest_filter='RsaMultithreadQueueTestGroup.*:Sm2MultithreadQueueTestGroup.*:EcdsaMultithreadQueueTestGroup.*'
```

每个用例运行两轮，每轮 10 个线程同时起跑，每线程执行 100 次。RSA 使用 2048 位密钥做加解密。SM2 和 ECDSA 各线程独立生成密钥并做签名、验签，ECDSA 在线程间分配 P-256、P-384 和 P-521 三种曲线。

三个算法共用 [QueueTest](src/queue_test.cpp)。UT 主线程在首轮前重建本进程的三个 HPRE 队列池，用例结束时重建本次使用的池。两轮之间的检查在所有工作线程退出后进行，不启动后台回收线程。

- 复用用例等待 3 秒，检查首轮队列仍在池中，并通过归还时间确认第二轮至少复用了一条原队列。
- 释放用例等待 8 秒，由主线程调用 `kae_queue_pool_check_and_release`，检查空闲队列已清空，再确认第二轮重新取得队列。这里验证显式触发的空闲回收，不验证后台定时回收。

请使用与 UT 队列池结构匹配的 `kae.so`。三个用例组需要 `wd_hpre_init_qnode_pool`、`wd_sm2_init_qnode_pool`、`hpre_ecdsa_init_pool` 和对应的池指针 `g_hpre_rsa_qnode_pool`、`g_hpre_sm2_qnode_pool`、`g_ecdsa_pool`。10 个线程实际占用的队列数取决于调度和设备余量。队列检查不能证明每次运算都走了硬件。

### 专项和全量验收

建议先跑专项，覆盖 AES、SM4、GCM、摘要、HMAC、RSA、SM2 和 ECDSA。全量功能测试已经包含专项，另有大数据多线程压力和长时间等待的队列用例。需要单独复现问题时可以按算法和长度筛选，例如 `--gtest_filter='*DigestAsyncTest.*/sha256_513'`。

```sh
./engine_smoke
./kaetest --platform 920lite \
    --gtest_filter='KAE920Lite/*:Offload.*:Sm2Test.*:RsaTestGroup.*' \
    --gtest_output=xml:920lite-quick.xml
./kaetest --platform 920lite --gtest_output=xml:920lite.xml
```

要把队列测试分开执行，可分别用 `--gtest_filter='-*Queue*'` 和 `--gtest_filter='*Queue*'`。仅功能结果一致时仍可能发生软件回退。完整验收还需单独执行以下两组。

```sh
./kaetest_hw --platform 920lite --gtest_output=xml:920lite-hw.xml
(
    for t in soft eio busy delayed stalled stream; do
        ./kae-v1-test "$t" || exit 1
    done
)
```

- `kaetest_hw` 固定执行整组 `Offload.*`，无需传过滤器。它转发调用至真实 libwd，输出每次操作的提交、成功回调、同步完成和失败计数。异步请求须全部成功回调，RSA 密钥生成核对同步完成，预期回退须无对应请求。缺少设备或回调证据会失败。
- `kae-v1-test` 每个参数单独启动一次，依次验证无设备注册、I/O 错误、队列忙、延迟完成、轮询停滞和 OFB 流式切换。六次均应输出对应的 `PASS`。这两个辅助程序的 UADK 拦截逻辑均未链接到常规 `kaetest`。
- 运行前核对 12 个 Cipher、SM3 和 SHA-256、RSA/SM2/HMAC/EC 四个 PKEY 接口及 DH 排除情况。错平台、错库、零匹配和用例失败返回非零。暂停的异步作业超过 30 秒仍未完成时，测试进程以失败退出。
- 出现加载失败时，在同一终端运行 `ldd ./kae.so` 和 `ldd ./kaetest_hw` 检查运行库路径。确保 `OPENSSL_ENGINES` 指向当前目录，`OPENSSL_CONF=/dev/null` 可避免系统配置把软件参考也绑定到 Engine。

## 鲲鹏与日常维护

```sh
PLATFORM=kunpeng sh KAEOpensslEngine/test/func_test/build.sh -j8 ALL=y
KAEOpensslEngine/test/func_test/src/kaetest --platform kunpeng
```

运行鲲鹏测试时将 `OPENSSL_ENGINES` 指向鲲鹏 Engine 所在目录。原有脚本可省略鲲鹏平台参数。两平台构建缓存相互隔离。

- 在 UT 构建命令中将目标换成 `check`，可在原生构建机上检查用例列表和通用测试辅助函数，不需要硬件。换工具链或库路径时先单独执行相同平台的 `clean`，再重新构建。
- 默认包含该平台的全部套件。省略 `ALL=y` 后可按需传入 `UTESTCONF_TEST_ASYNC_CIPHER=y UTESTCONF_TEST_ASYNC_DIGEST=y` 等开关。构建完整的板端辅助程序请使用 `ALL=y board`。
- 920lite 预期算法集和参数在 [testsuit_common.h](src/testsuit_common.h) 中维护。优先复用现有 Cipher、Digest、RSA 测试，GCM 在 [testsuit_aead.cpp](src/testsuit_aead.cpp)，SM2、ECDSA 在 [testsuit_pkey.cpp](src/testsuit_pkey.cpp)。硬件观察与故障注入代码独立放在 [test/v1](../v1/)。
