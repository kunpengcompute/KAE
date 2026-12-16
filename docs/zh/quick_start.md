<!--Metadata
targetUser:"开发工程师、测试工程师等开发者"
keywords:"KAE,鲲鹏加速引擎,硬件加速引擎,快速入门,KAE2.0"
searchTitle:"如何使用KAE,KAE快速入门,KAE测试用例"
status:"stable"
-->
  
# 快速入门

本文档介绍如何在OpenSSL 3.0.x或3.5.x上安装KAE Provider，并用`openssl speed`验证SEC和HPRE加速。

## 特性简介

KAE Provider将鲲鹏硬件加速能力接入OpenSSL。应用通过OpenSSL的EVP接口调用KAE Provider。其中，SEC加速AES、SM4、SM3和MD5，HPRE加速RSA、SM2和DH。

## 环境部署

- 检查[环境要求](./installation_guide.md#环境要求)和[License](./installation_guide.md#获取license)。
- 安装OpenSSL 3.0.x或3.5.x及对应的开发头文件。驱动和构建依赖的完整说明请参见《安装指南》中的[源码安装](./installation_guide.md#方式一源码安装)章节。

## 源码安装

本节给出环境准备完成后安装KAE Provider和检查模块加载的命令。请在KAE源码根目录执行。已有可用的KAE驱动时，可以跳过驱动安装。

```shell
export KAE_PATH="$PWD"
sudo bash build.sh driver
sudo bash build.sh uadk
sudo bash build.sh ossl_provider
```

脚本默认使用`PATH`中的OpenSSL。使用独立安装的OpenSSL时，运行`sudo bash build.sh ossl_provider /path/to/openssl`，后续命令使用该目录下的`bin/openssl`及配套运行库。切换OpenSSL 3.0.x和3.5.x时须重新编译模块。

安装产物为`/usr/local/lib/provider/kae_provider.so`。当模块目录与`openssl version -m` 显示的默认目录不同时，设置 `OPENSSL_MODULES`。

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl list -provider kae_provider -providers
```

在`kae_provider`条目下，`version`显示模块版本，`status: active`表示模块已加载。若要查看编译模块时使用的OpenSSL版本，在上述`openssl list`命令末尾加上`-verbose`，查看`build info`。

## 使用KAE加解密库

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl speed -provider kae_provider -evp aes-256-cbc
openssl speed -provider kae_provider rsa2048
```

AES-256-CBC 测试SEC，RSA-2048测试HPRE。KAE Provider在默认上下文中加载`default` Provider，并优先使用KAE提供的算法。检查硬件队列和运行功能测试的方法见[安装后测试](./installation_guide.md#安装后测试)。模块加载失败时，请参见[KAE Provider 加载失败](./faq.md#kae-provider加载失败)查看解决办法。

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
