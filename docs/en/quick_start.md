<!--Metadata
targetUser:"Developers, test engineers, and other developers"
keywords:"KAE, Kunpeng Accelerator Engine, hardware accelerator engine, quick start, KAE 2.0"
searchTitle:"How to use KAE, KAE quick start, KAE test cases"
status:"stable"
-->
  
# Quick Start

<!-- md-trans-meta sourceCommit=2497a7ea8b14e4b728c7a45cfd2afa9ba9ea7d62 translatedAt=2026-12-22T08:58:34.403Z pushedAt=2026-12-23T01:07:09.483Z -->

This document uses AES-256-CBC and RSA-2048 as examples to guide you through verifying SEC and HPRE acceleration using `openssl speed`.

## Selecting the Encryption/Decryption Interface

After downloading the `kae2` branch of this repository, select the Engine or Provider according to the OpenSSL interface used by your application.

|Interface Used by the Application|OpenSSL Version|Source Code Directory|Dynamic Library to Load|
|---|---|---|---|
|Engine, for example `ENGINE_by_id("kae")`|1.1.1x, 3.0.x|`KAEOpensslEngine`|`kae.so`|
|Provider, for example `OSSL_PROVIDER_load(NULL, "kae_provider")`|3.0.x|`KAEOpensslProvider`|`kae_provider.so`|

The two modules can be installed in their respective directories. Applications that already use the Engine can continue to use their existing configurations. To call KAE through the OpenSSL 3.0.x Provider interface, you only need to install the Provider module. For calling and configuration examples, see [Using the KAE Encryption and Decryption Library](./user_guide.md#using-the-kae-encryption-and-decryption-library) in the *User Guide*.

## Environment Deployment

- Check the [Environment Requirements](./installation_guide.md#environment-requirements) and the [License](./installation_guide.md#obtaining-the-license), and prepare the build dependencies according to [Source Code Installation](./installation_guide.md#method-1-source-code-installation).
- Run the following command to confirm that the OpenSSL version matches the requirements in [Selecting the Encryption/Decryption Interface](#selecting-the-encryptiondecryption-interface).

    ```shell
    openssl version
    ```

    Using OpenSSL 1.1.1a as an example, the output is as follows.

    ```output
    OpenSSL 1.1.1a 20 Nov 2018
    ```

    The preceding version is applicable to the Engine. For the Provider, the version in the output must be OpenSSL 3.0.x. Install the development header files that match the selected version. The following examples use the system OpenSSL. For a separately installed OpenSSL, see [Setting the OpenSSL Environment Variable](./installation_guide.md#openssl_install_path).

- Installation requires administrator permissions. When verifying hardware acceleration, the current user must also have permission to access the corresponding `/dev/hisi_sec2-*` or `/dev/hisi_hpre-*` devices.

## Source Code Installation

Select [Step-by-Step Installation](#step-by-step-installation) or [One-Click Installation](#one-click-installation) as needed. For detailed installation steps, see [Installation Guide](./installation_guide.md).

### Step-by-Step Installation

Go to the source root directory of the `kae2` branch. The Engine and Provider share the driver and UADK. Skip the corresponding installation commands if an available version is ready.

```shell
export KAE_PATH="$PWD"
sudo bash build.sh driver
sudo bash build.sh uadk
```

Select the corresponding installation command according to the table in [Selecting the Encryption/Decryption Interface](#selecting-the-encryptiondecryption-interface).

```shell
# OpenSSL 1.1.1x Engine
sudo bash build.sh engine

# OpenSSL 3.0.x Engine
sudo bash build.sh engine3

# OpenSSL 3.0.x Provider
sudo bash build.sh ossl_provider
```

### One-Click Installation

When using OpenSSL 1.1.1x, you can run `sudo bash build.sh all` to install the driver, UADK, Engine, and default compression components at once. This command does not install the Provider. The following examples use the `root` account, so `sudo` is omitted.

1. Use a remote login tool to log in to the Linux server as the `root` user.
2. Obtain the KAE 2.0 source code. The following example uses `/root/KAE`, and `KAE_PATH` represents the absolute path of the source root directory. If the source code is already downloaded, set `KAE_PATH` to the actual path.

    ```shell
    cd /root
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    KAE_PATH=/root/KAE
    ```

3. Go to the source root directory and run the one-click installation command.

    ```shell
    cd "$KAE_PATH"
    bash build.sh all
    ```

4. Check the following components in sequence. If the UADK dynamic library cannot be found, run `export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}` first. The output lists only the key content, and the module size, reference count, and library version depend on the actual environment.

    1. Check the KAE kernel driver (KAEKernelDriver). The output should contain `hisi_qm` and the loaded accelerator driver.

        ```shell
        lsmod | grep hisi_qm
        ```

        The output is as follows.

        ```output
        hisi_qm               262144  3 hisi_sec2,hisi_zip,hisi_hpre
        uacce                 262144  1 hisi_qm
        ```

    2. Check the UADK framework. Confirm that the basic library, compression library, and encryption/decryption library are all installed.

        ```shell
        ls -1 /usr/local/lib/libwd*.so
        ```

        The output is as follows.

        ```output
        /usr/local/lib/libwd.so
        /usr/local/lib/libwd_comp.so
        /usr/local/lib/libwd_crypto.so
        ```

    3. Check the KAE Engine. Confirm that OpenSSL 1.1.1x can load `kae.so`.

        ```shell
        export OPENSSL_ENGINES=/usr/local/lib/engines-1.1
        ls -1 "$OPENSSL_ENGINES"
        openssl engine -t kae
        ```

        The output is as follows.

        ```output
        kae.a
        kae.la
        kae.so
        kae.so.2
        kae.so.2.2.0
        (kae) uadk hardware engine support
             [ available ]
        ```

    4. Check the KAEZlib compression library. Confirm that the installation directory contains `libkaezip.so` and `libz.so`.

        ```shell
        ls -1 /usr/local/kaezip/lib/*.so
        ```

        The output is as follows.

        ```output
        /usr/local/kaezip/lib/libkaezip.so
        /usr/local/kaezip/lib/libz.so
        ```

    5. Check the KAEGzip tool. Confirm that `libz.so.1` points to the KAEZlib installation directory and that none of the dependency libraries show `not found`.

        ```shell
        ldd /usr/local/kaegzip/gzip
        ```

        The output is as follows.

        ```output
        libz.so.1 => /usr/local/kaezip/lib/libz.so.1 (0x0000ffff7fb50000)
        libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff7fae0000)
        libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffff7fa90000)
        libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff7f8a0000)
        ```

## Using the KAE Encryption and Decryption Library

In the terminal where you run the application or benchmark, set the environment variables according to the selected interface. If the UADK dynamic library cannot be found, run `export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}`.

### Engine

The following example uses OpenSSL 3.0.x. When using OpenSSL 1.1.1x, change the directory to `/usr/local/lib/engines-1.1`.

```shell
export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
openssl engine -t kae
openssl speed -engine kae -evp aes-256-cbc
openssl speed -engine kae rsa2048
```

The `openssl engine` output showing `[ available ]` indicates that the Engine is available. To test RSA asynchronous performance, run `openssl speed -engine kae -async_jobs 36 rsa2048`.

### Provider

Run `openssl version -m` to view the default module directory of OpenSSL. If it differs from the installation directory of `kae_provider.so`, use `OPENSSL_MODULES` to specify the installation directory.

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl list -provider kae_provider -providers
openssl speed -provider kae_provider -evp aes-256-cbc
openssl speed -provider kae_provider rsa2048
```

In the list, a status of `active` for `kae_provider` indicates that the module is loaded. In the default library context, KAE loads the `default` Provider and prioritizes the KAE implementation. If loading fails, see [KAE Provider Loading Failure](./faq.md#kae-provider-loading-failure).

### Confirming Hardware Participation in Computing

In another terminal, observe the `available_instances` of the corresponding device. Check SEC when running AES and HPRE when running RSA. If the number of available queues decreases during the test and recovers after the process exits, hardware computing is used in this test. For the commands and functional tests, see [Testing After Installation](./installation_guide.md#testing-after-installation).

## Using the KAE Compression Library

The KAEZlib compression library is used as an example. The compression and decompression performance of KAEZlib is compared with that of the built-in zlib library to show the performance improvement. If [One-Click Installation](#one-click-installation) has been performed, skip the following installation commands. Otherwise, compile and install KAEZlib in the KAE source root directory.

```shell
sudo bash build.sh zlib
```

1. Go to the performance test directory.

    ```bash
    cd $KAE_PATH/KAEZlib/test/perftest
    ```

2. Compile the performance test tools to generate `zip_perf` and `kaezip_perf`.

    ```bash
    make
    ```

3. Generate an input file for the decompression performance test.

    ```bash
    ./zip_perf -f ../../../scripts/compressTestDataset/itemdata -o itemdata.zlib -m 1 -n 1
    ```

4. Test the compression performance.

    - Using the built-in ZIP library

        ```bash
        ./zip_perf -m 8 -l 10240 -n 1000
        ```

        Command output:

        ```output
        kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000, windowBits : 15, level : 6
        input_size is 10485760B
        compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
        ...
        compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
        kaezip compress perf result:
             time used: 256539951 us, speed = 0.305 GB/s
        ```

    - Using the KAEZlib library

        ```bash
        ./kaezip_perf -m 8 -l 10240 -n 1000
        ```

        Command output:

        ```output
        kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000
        kaezip compress perf result:
             time used: 10631524 us, speed = 7.348 GB/s
        ```

    It shows that the compression speed rises from **0.305 GB/s** to **7.348 GB/s**.

5. Test the decompression performance.

    - Test the decompression performance using the built-in ZIP library.

        ```bash
        ./zip_perf -d -m 8 -f itemdata.zlib -n 1000
        ```

        Command output:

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

    - Test the decompression performance using the KAEZlib library.

        ```bash
        ./kaezip_perf -d -m 8 -f itemdata.zlib -n 1000
        ```

        Command output:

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

    It shows that the decompression speed rises from **1.482 GB/s** to **9.422 GB/s**.

## More Features

For more usage examples of the KAE encryption/decryption library and the KAE compression library, see [Using the KAE Encryption and Decryption Library](./user_guide.md#using-the-kae-encryption-and-decryption-library) and [Using the KAE Compression Library](./user_guide.md#using-the-kae-compression-library) in the *User Guide*.
For frequently asked questions and troubleshooting cases of KAE, see [FAQs and Troubleshooting Cases](./faq.md).

## Change History

|Version|Date|Description|
|---|---|---|
|01|2026-12-30| This is the first official release.|
