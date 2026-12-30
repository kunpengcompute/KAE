<!--Metadata
targetUser:"开发工程师、测试工程师等开发者"
keywords:"KAE,鲲鹏加速引擎,硬件加速引擎,快速入门,KAE2.0"
searchTitle:"如何使用KAE,KAE快速入门,KAE测试用例"
status:"stable"
-->
  
# 快速入门

本文档指导用户快速上手使用基于OpenSSL的KAE加解密库和KAEZlib压缩库。

## 特性简介

KAE（Kunpeng Accelerator Engine，鲲鹏加速引擎）是基于鲲鹏处理器提供的硬件加速解决方案，包含了KAE加解密和KAE解压缩。KAE加解密用于加速SSL（Secure Sockets Layer）/TLS（Transport Layer Security）应用，KAE解压缩用于加速数据压缩、解压缩，可以显著降低处理器消耗，提高处理器效率。此外，加速引擎对应用层屏蔽了其内部实现细节，用户通过OpenSSL、Tongsuo、BoringSSL、Zlib等标准接口即可实现快速迁移现有业务，为分布式存储、Web服务、数据库等场景提供高性能、低成本的加速方案，助力企业提升业务效率、降低成本并保障安全合规。

![note](./public_sys-resources/icon-note.gif) **说明**
>鲲鹏920处理器只支持KAEZlib库（提供Gzip和Zlib格式），本文只给出KAE加解密和KAEZlib的压缩库的快速入门。
>鲲鹏920新型号处理器和鲲鹏950处理器支持更多的KAE加解密和KAE压缩库，请参考《项目介绍》的[算法支持与规格](../../README.md#算法支持与规格)选择合适的算法。

## 环境部署

- 检查[环境要求](./installation_guide.md#环境要求)和[License](./installation_guide.md#获取license)，按[源码安装](./installation_guide.md#方式一源码安装)准备构建依赖。
- 执行以下命令，确认OpenSSL版本与[选择加解密接口](#选择加解密接口)中的要求一致。

    ```shell
    openssl version
    ```

    以OpenSSL 1.1.1a为例，回显如下。

    ```output
    OpenSSL 1.1.1a 20 Nov 2018
    ```

    上述版本适用于Engine。使用Provider时，回显中的版本应为OpenSSL 3.0.x。请安装与所选版本配套的开发头文件。以下示例使用系统OpenSSL。独立安装的OpenSSL请参见[设置OpenSSL环境变量](./installation_guide.md#openssl_install_path)。

- 安装需要管理员权限。验证硬件加速时，当前用户还需要有权访问相应的`/dev/hisi_sec2-*`或`/dev/hisi_hpre-*`设备。

## 选择加解密接口

下载本仓库的`kae2`分支后，按应用使用的OpenSSL接口选择Engine或Provider。

|应用使用的接口|OpenSSL版本|源码目录|加载的动态库|
|---|---|---|---|
|Engine，例如`ENGINE_by_id("kae")`|1.1.1x、3.0.x|`KAEOpensslEngine`|`kae.so`|
|Provider，例如`OSSL_PROVIDER_load(NULL, "kae_provider")`|3.0.x|`KAEOpensslProvider`|`kae_provider.so`|

两种模块可分别安装在各自的目录。已使用Engine的应用可以继续使用原有配置。通过OpenSSL 3.0.x的Provider接口调用KAE时，只需安装Provider模块。调用和配置示例见《用户指南》中的[使用KAE加解密库](./user_guide.md#使用kae加解密库)。

## 源码安装

按需选择[分步安装](#分步安装)或[一键安装](#一键安装)。如需了解更详细的安装步骤，请参见《[安装指南](./installation_guide.md)》。

### 分步安装

进入`kae2`分支的源码根目录。Engine和Provider共用驱动和UADK，已有可用版本时跳过相应的安装命令。

```shell
export KAE_PATH="$PWD"
sudo bash build.sh driver
sudo bash build.sh uadk
```

根据[选择加解密接口](#选择加解密接口)章节中的表格选择相应的安装命令。

```shell
# OpenSSL 1.1.1x Engine
sudo bash build.sh engine

# OpenSSL 3.0.x Engine
sudo bash build.sh engine3

# OpenSSL 3.0.x Provider
sudo bash build.sh ossl_provider
```

### 一键安装

使用OpenSSL 1.1.1x时，可执行`sudo bash build.sh all`一次安装驱动、UADK、Engine和默认压缩组件。此命令不安装Provider。以下示例使用root账号，省略`sudo`。

1. 使用远程登录工具，以root账号登录Linux服务器。
2. 获取KAE 2.0源码。以下以`/root/KAE`为例，`KAE_PATH`表示源码根目录的绝对路径。已下载源码时，直接将`KAE_PATH`设置为实际路径。

    ```shell
    cd /root
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    KAE_PATH=/root/KAE
    ```

3. 进入源码根目录，执行一键安装命令。

    ```shell
    cd "$KAE_PATH"
    bash build.sh all
    ```

4. 依次检查以下组件。若系统找不到UADK动态库，先执行`export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}`。回显仅列出关键内容，模块大小、引用计数和库版本以实际环境为准。

    1. 检查KAE内核驱动（KAEKernelDriver）。回显中应包含`hisi_qm`及已加载的加速器驱动。

        ```shell
        lsmod | grep hisi_qm
        ```

        回显信息如下所示。

        ```output
        hisi_qm               262144  3 hisi_sec2,hisi_zip,hisi_hpre
        uacce                 262144  1 hisi_qm
        ```

    2. 检查UADK框架。确认基础库、压缩库和加解密库均已安装。

        ```shell
        ls -1 /usr/local/lib/libwd*.so
        ```

        回显信息如下所示。

        ```output
        /usr/local/lib/libwd.so
        /usr/local/lib/libwd_comp.so
        /usr/local/lib/libwd_crypto.so
        ```

    3. 检查KAE Engine。确认OpenSSL 1.1.1x可以加载`kae.so`。

        ```shell
        export OPENSSL_ENGINES=/usr/local/lib/engines-1.1
        ls -1 "$OPENSSL_ENGINES"
        openssl engine -t kae
        ```

        回显信息如下所示。

        ```output
        kae.a
        kae.la
        kae.so
        kae.so.2
        kae.so.2.2.0
        (kae) uadk hardware engine support
             [ available ]
        ```

    4. 检查KAEZlib压缩库。确认安装目录中包含`libkaezip.so`和`libz.so`。

        ```shell
        ls -1 /usr/local/kaezip/lib/*.so
        ```

        回显信息如下所示。

        ```output
        /usr/local/kaezip/lib/libkaezip.so
        /usr/local/kaezip/lib/libz.so
        ```

    5. 检查KAEGzip工具。确认`libz.so.1`指向KAEZlib安装目录，且依赖库均未显示`not found`。

        ```shell
        ldd /usr/local/kaegzip/gzip
        ```

        回显信息如下所示。

        ```output
        libz.so.1 => /usr/local/kaezip/lib/libz.so.1 (0x0000ffff7fb50000)
        libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff7fae0000)
        libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffff7fa90000)
        libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff7f8a0000)
        ```

## 使用KAE加解密库

在运行应用或测速的终端按所选接口设置环境变量。如果系统找不到UADK动态库，执行`export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}`。

### Engine

以下示例使用OpenSSL 3.0.x。使用OpenSSL 1.1.1x时，将目录改为`/usr/local/lib/engines-1.1`。

```shell
export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
openssl engine -t kae
openssl speed -engine kae -evp aes-256-cbc
openssl speed -engine kae rsa2048
```

`openssl engine`输出`[ available ]`表示Engine可用。需要测试RSA异步性能时，执行`openssl speed -engine kae -async_jobs 36 rsa2048`。

### Provider

执行`openssl version -m`可查看OpenSSL的默认模块目录。如果它与`kae_provider.so`的安装目录不同，使用`OPENSSL_MODULES`指定安装目录。

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl list -provider kae_provider -providers
openssl speed -provider kae_provider -evp aes-256-cbc
openssl speed -provider kae_provider rsa2048
```

列表中`kae_provider`的状态为`active`表示模块已加载。在默认库上下文中，KAE会加载`default` Provider并优先选用KAE实现。加载失败时，请参见[KAE Provider加载失败](./faq.md#kae-provider加载失败)。

### 确认硬件参与计算

在另一个终端观察相应设备的`available_instances`。运行AES时查看SEC，运行RSA时查看HPRE。测试中可用队列数下降、进程退出后恢复，表示本次测试使用了硬件。命令和功能测试见[安装后测试](./installation_guide.md#安装后测试)。

## 使用KAE压缩库

以KAEZlib为例，对比使用KAEZlib和系统自带zlib的压缩、解压缩性能。若已执行[一键安装](#一键安装)，请跳过以下安装命令。否则，在KAE源码根目录编译安装KAEZlib。

```shell
sudo bash build.sh zlib
```

1. 进入性能测试目录。

    ```bash
    cd $KAE_PATH/KAEZlib/test/perftest
    ```

2. 编译性能测试工具，生成`zip_perf`和`kaezip_perf`。

    ```bash
    make
    ```

3. 生成解压缩性能测试的输入文件。

    ```bash
    ./zip_perf -f ../../../scripts/compressTestDataset/itemdata -o itemdata.zlib -m 1 -n 1
    ```

4. 测试压缩性能。

    - 使用系统自带zip库测试压缩性能。

        ```bash
        ./zip_perf -m 8 -l 10240 -n 1000
        ```

        显示结果如下。

        ```output
        kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000, windowBits : 15, level : 6
        input_size is 10485760B
        compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
        ...
        compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
        kaezip compress perf result:
             time used: 256539951 us, speed = 0.305 GB/s
        ```

    - 使用KAEZlib压缩库测试压缩性能。

        ```bash
        ./kaezip_perf -m 8 -l 10240 -n 1000
        ```

        显示结果如下。

        ```output
        kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000
        kaezip compress perf result:
             time used: 10631524 us, speed = 7.348 GB/s
        ```

    可以看到压缩速度从**0.305GB/s**提升到了**7.348GB/s**。

5. 测试解压缩性能。

    - 使用系统自带zip库测试解压缩性能。

        ```bash
        ./zip_perf -d -m 8 -f itemdata.zlib -n 1000
        ```

        显示结果如下。

        ```output
        kaezip perf parameter: multi process 8, stream length: 1024(KB), loop times: 1000, windowBits : 15, level : 6
        g_kae_device_num 2
        uncompress filename : itemdata.zlib
        input_size is 3539153B
        [169064]uncompress_size is 7316868B = 6.978MB
        ...
        [169065]uncompress_size is 7316868B = 6.978MB
        8 multi process kaezip decompress perf result:
                 time used: 36786657 us, speed = 1.482 GB/s
        ```

    - 使用KAEZlib压缩库测试解压缩性能。

        ```bash
        ./kaezip_perf -d -m 8 -f itemdata.zlib -n 1000
        ```

        显示结果如下。

        ```output
        kaezip perf parameter: multi process 8, stream length: 1024(KB), loop times: 1000, windowBits : 15, level : 6
        g_kae_device_num 2
        uncompress filename : itemdata.zlib
        input_size is 3539153B
        [168826]uncompress_size is 7316868B = 6.978MB
        ...
        [168824]uncompress_size is 7316868B = 6.978MB
        8 multi process kaezip decompress perf result:
                 time used: 5785818 us, speed = 9.422 GB/s
        ```

    可以看到解压缩速度从**1.482GB/s**提升到了**9.422GB/s**。

## 更多功能

如果你想了解更多的KAE加解密库和KAE压缩库使用样例，请参考《用户指南》的[使用KAE加解密库](./user_guide.md#使用kae加解密库)和[使用KAE压缩库](./user_guide.md#使用kae压缩库)的内容。
如果你想了解KAE常见问题和故障案例，请参考[《常见问题和故障案例》](./faq.md)。

## 修订记录

|文档版本|发布日期|修改说明|
|---|---|---|
|01|2026-12-30|第一次正式发布。|
