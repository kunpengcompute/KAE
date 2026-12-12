<!--Metadata
targetUser:"开发工程师、测试工程师等开发者"
keywords:"KAE,鲲鹏加速引擎,硬件加速引擎,快速入门,KAE2.0"
searchTitle:"如何使用KAE,KAE快速入门,KAE测试用例"
status:"stable"
-->
  
# 快速入门

下载本仓库的`kae2`分支后，按应用使用的OpenSSL接口选择Engine或Provider。本文以AES-256-CBC和RSA-2048为例，用`openssl speed`验证SEC和HPRE加速。

## 选择加解密接口

|应用使用的接口|OpenSSL版本|源码目录|加载的动态库|
|---|---|---|---|
|Engine，例如`ENGINE_by_id("kae")`|1.1.1x、3.0.x|`KAEOpensslEngine`|`kae.so`|
|Provider，例如`OSSL_PROVIDER_load(NULL, "kae_provider")`|3.0.x|`KAEOpensslProvider`|`kae_provider.so`|

两种模块可分别安装在各自的目录。已使用Engine的应用可以继续使用原有配置。通过OpenSSL 3.0.x的Provider接口调用KAE时，只需安装Provider模块。调用和配置示例见《用户指南》中的[使用KAE加解密库](./user_guide.md#使用kae加解密库)。

## 环境部署

- 检查[环境要求](./installation_guide.md#环境要求)和[License](./installation_guide.md#获取license)，按[源码安装](./installation_guide.md#方式一源码安装)准备构建依赖。
- 执行`openssl version`，确认OpenSSL版本与上表匹配，并安装对应的开发头文件。以下示例使用系统OpenSSL。独立安装的OpenSSL请参见[设置OpenSSL环境变量](./installation_guide.md#openssl_install_path)。
- 安装需要管理员权限。验证硬件加速时，当前用户还需要有权访问相应的`/dev/hisi_sec2-*`或`/dev/hisi_hpre-*`设备。

## 源码安装

进入`kae2`分支的源码根目录。Engine和Provider共用驱动和UADK，已有可用版本时跳过相应的安装命令。

```shell
export KAE_PATH="$PWD"
sudo bash build.sh driver
sudo bash build.sh uadk
```

根据上表选择一条编译安装命令。

```shell
# OpenSSL 1.1.1x Engine
sudo bash build.sh engine

# OpenSSL 3.0.x Engine
sudo bash build.sh engine3

# OpenSSL 3.0.x Provider
sudo bash build.sh ossl_provider
```

使用OpenSSL 1.1.1x时，也可直接执行`sudo bash build.sh all`一次安装驱动、UADK、Engine和默认压缩组件。此命令不安装Provider。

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

以KAEZlib为例，对比使用KAEZlib和系统自带zlib的压缩、解压缩性能。运行示例前，在KAE源码根目录编译安装KAEZlib。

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
|01|2026-12-30| 第一次正式发布。|
