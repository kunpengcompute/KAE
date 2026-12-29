<!--Metadata
targetUser:"Developers, test engineers, and other developers"
keywords:"KAE, Kunpeng Accelerator Engine, hardware accelerator engine, installation guide, KAE 2.0"
searchTitle:"How to install KAE, KAE installation guide, installing KAE"
status:"stable"
-->

# Installation Guide

<!-- md-trans-meta sourceCommit=85a9a1c1dafe596bf510ec7a7322a25c5406801e translatedAt=2026-12-22T08:58:34.403Z pushedAt=2026-12-24T01:07:09.483Z -->

This document describes KAE 2.0 deployment (kernel driver, UADK framework, OpenSSL or Tongsuo Engine, OpenSSL 3.0.x Provider, KAEZlib, KAEZstd, KAELz4, and KAESnappy compression libraries), testing after installation, and uninstallation. It is applicable to the Kunpeng 920 processor, the new Kunpeng 920 processor model, and the Kunpeng 950 processor.

## Environment Deployment

### Environment Requirements

Before installation, ensure that the environment meets the verified hardware and software requirements of KAE. Read this section carefully to understand the compatibility information.

**Hardware Requirements<a name="section1158372015342"></a>**

**Table 1** Hardware requirements<a id="hardware-requirements"></a>

|Item|Description|
|--|--|
|Server|Kunpeng server (with KAE enabled)|
|Processor|Kunpeng 920 processor, new Kunpeng 920 processor model, or Kunpeng 950 processor|
|iBMC|V365 or later|
|BIOS|V105 or later|

>![note](public_sys-resources/icon-note.gif) **NOTE**
>
>- To use the accelerator in the non-virtualization scenario, you need to disable SMMU. Enabling SMMU will affect the accelerator performance. For details, see [BIOS Parameter Reference (Kunpeng 920 Processor)](https://support.huawei.com/enterprise/en/doc/EDOC1100088647/ff9304b9/misc-config).
>- KAEZstd, KAELz4, and KAESnappy can be used only on the new Kunpeng 920 processor model and Kunpeng 950 processors. Encryption and compression algorithms vary with processor models. For details, see "Supported Algorithms and Specifications" in [README_EN](../../README_EN.md#supported-algorithms-and-specifications).
>- Kunpeng 950 processors support only KAE 2.0.

**Obtaining and Verifying Software Packages<a name="section1796432494313"></a>**

**Table 2** Obtaining and verifying KAE software packages<a id="obtaining-and-verifying-kae-software-packages"></a>

|Package Type|Applicable OS|Applicable OpenSSL Version|How to Obtain|
|--|--|--|--|
|Source package|<ul><li>openEuler 22.03 LTS SP1/SP2/SP3/SP4</li><li>openEuler 24.03 LTS SP1/SP2/SP3</li><li>EulerOS V2.0 SP12</li><li>TencentOS 5.4</li><li>Kernel 4.19 (userspace only)</li></ul>|<ul><li>OpenSSL 1.1.1x</li><li>OpenSSL 3.0.x</li><li>Tongsuo 8.4.0</li><li>BoringSSL</li></ul>|[Download source package](https://gitcode.com/boostkit/KAE)|
|Pre-built RPM package|openEuler 22.03 LTS SP1/SP2/SP3/SP4|OpenSSL 1.1.1x|Select a version that matches the OS and kernel from [Releases](https://gitcode.com/boostkit/KAE/releases).|
|Self-built RPM package|openEuler 22.03 LTS SP4 (AArch64)|OpenSSL 1.1.1x Engine|[Building an RPM Package](#building-an-rpm-package)|
|Self-built RPM package|openEuler 24.03 (AArch64)|OpenSSL 3.0.x Engine or Provider|[Building an RPM Package](#building-an-rpm-package)|

>![](public_sys-resources/icon-note.gif) **NOTE**
>
>- openEuler 22.03 LTS SP1 supports only KAE v2.0.3 and earlier versions.
>- Under kernel 4.19, KAE 2.0 supports usage only through userspace interfaces such as UADK, OpenSSL/Tongsuo/BoringSSL, zlib, zstd, LZ4, Snappy, and gzip. It does not support kernel-space interfaces such as the encryption/decryption and compression/decompression interfaces in the Linux kernel crypto API, dm-crypt, and SM4-XTS.
>- You can obtain the software packages of earlier versions from [Releases](https://gitcode.com/boostkit/KAE/releases).

**Other Requirements<a name="section0733155717512"></a>**

- An SSH remote login tool has been installed on the local PC.
- The root account is required for KAE installation.
- Both root and non-root accounts can run KAE.

### Obtaining the License

Since KAE is a hardware-targeted acceleration solution, ensure that the corresponding license is properly installed before installing KAE. The OS can recognize the accelerator devices only after the license is successfully installed.

>![note](public_sys-resources/icon-note.gif) **NOTE**
>
>- KAE is enabled by default on Kunpeng K series servers. You do not need to apply for a license.
>- The new Kunpeng 920 processor model can use KAE without a license after the BIOS is upgraded to 21.23 or later.

1. For details about how to apply for and install a license, see [Huawei Server iBMC License User Guide](https://support.huawei.com/enterprise/en/management-software/ibmc-pid-8060757?category=operation-maintenance) corresponding to your actual scenario.

2. After the license is installed, run the `lspci` command to check whether the OS has accelerator devices.

    >![note](public_sys-resources/icon-note.gif) **NOTE:**
    >The accelerator description returned by the `lspci` command varies depending on the OS. In addition to filtering by keywords, you can also check whether the SBDF information of specific accelerators such as HPRE, SEC, and ZIP exists.

    1. Check whether the high-performance RSA accelerator engine HPRE exists.

        ```bash
        lspci | grep HPRE
        ```

        If the following information is displayed, HPRE exists:

        ```output
        79:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon HPRE Engine (rev 21)
        b9:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon HPRE Engine (rev 21)
        ```

    2. Check whether the Security Engine (SEC) exists.

        ```bash
        lspci | grep SEC
        ```

        If the following information is displayed, SEC exists:

        ```output
        76:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon SEC Engine (rev 21)
        b6:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon SEC Engine (rev 21)
        ```

    3. Check whether the ZIP compression acceleration engine exists.

        ```bash
        lspci | grep ZIP
        ```

        If the following information is displayed, ZIP exists:

        ```output
        75:00.0 Processing accelerators: Huawei Technologies Co., Ltd. HiSilicon ZIP Engine (rev 21)
        b5:00.0 Processing accelerators: Huawei Technologies Co., Ltd. HiSilicon ZIP Engine (rev 21)
        ```

    If no command output is displayed, no KAE accelerator device exists in the OS. Check whether the license has been installed.

### Installing OpenSSL/Tongsuo

OpenSSL 1.1.1x and Tongsuo 8.4.0 use the Engine. OpenSSL 3.0.x can use either the Engine or the Provider to call KAE. Both interfaces are provided in the `kae2` branch.

>![note](public_sys-resources/icon-note.gif) **NOTE**
>
>If you need to use an OpenSSL/Tongsuo version that is not built in the system, specify the installation path during OpenSSL/Tongsuo installation, and pass the path in step 6 of the subsequent [source code installation](#method-1-source-code-installation).

**Prerequisites<a name="zh-cn_topic_0200576865_section17733210143520"></a>**

- The **kernel-devel** package matching your OS version has been installed.

    Query the current kernel version.

    ```bash
    uname -r
    ```

- Perl and bzip2 have been installed.

    Query the Perl and bzip2 versions.

    ```bash
    perl --version
    bzip2 --version
    ```

- The GCC and Make tools have been installed. The performance varies depending on the GCC version. Recommended versions are GCC 7.4.1 or later and Make 3.82 or later.

    Query the GCC and Make versions.

    ```bash
    gcc --version
    make --version
    ```

- Automake, Autoconf, and libtool have been installed.

    Query the Automake, Autoconf, and libtool versions.

    ```bash
    automake --version
    autoconf --version
    libtool --version
    ```

For software that has not been installed, use the command-line tool of the OS to install it. For example, use Yum for CentOS/EulerOS/openEuler and Zypper for SUSE.

**Installation Procedure<a name="section1426493710530"></a>**

>![note](public_sys-resources/icon-note.gif) **NOTE**
>
>Run the `openssl version` command to confirm the version. If the version supported by the selected interface and the corresponding development header files already exist, you can skip the OpenSSL installation.

1. Use an SSH remote login tool to copy the OpenSSL/Tongsuo source package to a custom directory.

    Download the OpenSSL source package: [1.1.1x](https://openssl-library.org/source/old/1.1.1/index.html), [3.0.x](https://openssl-library.org/source/old/3.0/index.html), or [Tongsuo 8.4.0](https://github.com/Tongsuo-Project/Tongsuo/tags).

    >![note](public_sys-resources/icon-note.gif) **NOTE**
    >
    >If Tongsuo calls a custom engine by running the `speed` command, related resources cannot be released after the encryption and decryption tasks are complete, and a segmentation fault is reported. An [issue](https://github.com/Tongsuo-Project/Tongsuo/issues/688) has been submitted to the upstream community for tracking. Before using Tongsuo, you need to apply the patch and then compile it.

2. Compile and install OpenSSL/Tongsuo in the OpenSSL/Tongsuo source code directory.

    If the installed OpenSSL/Tongsuo version is different from the default OpenSSL version of the OS, you are advised to specify another directory, for example, `/usr/local/ssl3_0_14`, to prevent version conflicts.

    - Use the default installation path `/usr/local`.

        ```bash
        ./config
        ```

    - Specify another installation path.
        - OpenSSL

            ```bash
            ./config --prefix=/usr/local/ssl3_0
            ```

        - Tongsuo

            ```bash
            ./config --prefix=/opt/tongsuo
            ```

    >![note](public_sys-resources/icon-note.gif) **NOTE**
    >
    >This step automatically generates a Makefile based on the compilation platform and environment. You can run `./config --prefix` to specify the installation path and run `-Wl` and `-rpath` to specify the paths to the libcrypto and libssl libraries that OpenSSL depends on at runtime.

    ```bash
    make
    make install
    ```

**Post-installation Check<a name="section17265037195318"></a>**

- Set the `PATH` environment variable to enable the global use of the `openssl` command.

    ```bash
    export PATH=/usr/local/bin:$PATH
    ```

- Check the OpenSSL version.

    ```bash
    openssl version
    ```

    The command output should match the selected version. The following example uses OpenSSL 3.0.16.

    ```output
    OpenSSL 3.0.16 11 Feb 2025 (Library: OpenSSL 3.0.16 11 Feb 2025)
    ```

### Deployment Using Container Images

KAE provides a pre-built container image based on openEuler 22.03 LTS SP3. The image contains all dependencies required for KAE source code compilation and testing, so you can quickly set up the compilation environment using the container image. You can obtain the image in either of the following ways:

- Method 1: Pull the pre-built image from the Huawei Cloud image repository (recommended).
- Method 2: Build an image from the Dockerfile.

#### Method 1: Pulling the Pre-built Image

1. Pull the image.

    ```bash
    docker pull swr.cn-north-4.myhuaweicloud.com/cloud_boostkit/openeuler22.03_lts_sp3:kae_26.3.0.02
    ```

2. Create and start a container. `/path/to/KAE` indicates the KAE source code directory on the host. Replace it with the actual path.

    ```bash
    docker run -itd --name kae_container -v /path/to/KAE:/workspace swr.cn-north-4.myhuaweicloud.com/cloud_boostkit/openeuler22.03_lts_sp3:kae_26.3.0.02
    ```

3. Enter the container.

    ```bash
    docker exec -it kae_container bash
    ```

#### Method 2: Building an Image from the Dockerfile

You can quickly build an image using the Dockerfile. The [Dockerfile](../../.gitcode/dockerfiles/Dockerfile) is stored in the `.gitcode/dockerfiles` directory of the code repository. You can modify the path parameters in the Dockerfile based on actual requirements.

1. Obtain the KAE source code of the `kae2` branch and go to the repository root directory.

    ```bash
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    cd KAE
    ```

2. Build the image in the source root directory.

    ```bash
    docker build -f .gitcode/dockerfiles/Dockerfile -t your_image_name:your_image_tag .
    ```

3. Create and enter a container.

    ```bash
    docker run -itd --name kae_container -v /path/to/KAE:/workspace your_image_name:your_image_tag
    docker exec -it kae_container bash
    ```

>![note](public_sys-resources/icon-note.gif) **NOTE**
>
>- The image has built-in compilation dependencies such as gcc, make, cmake, kernel-devel, libtool, numactl-devel, openssl-devel, lz4-devel, zstd-devel, libunwind-devel, and chrpath (all installed in the system default directories), and includes preinstalled Googletest 1.11.0 source code in the `/opt/gtest` directory.
>- Both the pre-built image and the Dockerfile are based on openEuler 22.03 LTS SP3. To set up the compilation environment on another OS supported for source code installation (see [Obtaining and verifying KAE software packages](#obtaining-and-verifying-kae-software-packages)), you can build your own image: replace the base image in the FROM instruction of the Dockerfile with that of the target OS, adjust the dependency installation commands based on the software sources of the target OS, and then build and use the image by following the steps in this section.
>- The kernel version soft link required for kernel module compilation has been created and ldconfig has been executed during image build. After entering the container, you can compile the code directly without installing dependencies again.
>- The image does not have KAE source code preinstalled. Use the `-v` parameter to mount the KAE source code directory from the host to the `/workspace` directory in the container.
>- After entering the container, compile and install KAE by referring to [Method 1: Source Code Installation](#method-1-source-code-installation).

## Installation Methods

KAE2.0 is the currently maintained version and supports two installation methods: source code installation and RPM package installation. Before installation, select the appropriate installation method based on the OS in use.

**Table 1** Installation methods and OSs supported by KAE 2.0<a id="installation-methods-and-oss-supported-by-kae-2.0"></a>

|Installation Method|Description|Supported OSs|Advantage and Disadvantage|
|--|--|--|--|
|Source code installation|Use the `build.sh` script to install KAE.|<ul><li>openEuler 22.03 LTS SP1/SP2/SP3/SP4</li><li>openEuler 24.03 LTS SP1/SP2/SP3</li><li>EulerOS-V2.0 SP12</li><li>TencentOS 5.4</li><li>Kernel 4.19 (userspace only)</li></ul>|Advantage: The source code can be modified for compilation and installation.<br>Disadvantage: The operation is complex and extra configuration is required.|
|Pre-built RPM package installation|Install a pre-built RPM package that matches the target OS and kernel version.|<ul><li>openEuler 22.03 LTS SP1/SP2/SP3/SP4</li><li>EulerOS-V2.0 SP12</li></ul>|Advantage: After installation, you can use KAE directly without compilation or installation operations.<br>Disadvantage: The supported scope is limited, and only specific OSs are supported.|
|Self-built RPM package installation|Use the `kae2` branch source code to [build an RPM package](#building-an-rpm-package).|openEuler 22.03 LTS SP4 and openEuler 24.03 (AArch64) are used as examples.|You need to prepare the build dependencies. In the OpenSSL 3.0.x environment, the Engine and Provider can be installed separately.|

## Method 1: Source Code Installation

The KAE 2.0 source package contains the KAE kernel driver, UADK framework, KAEOpensslEngine, KAEOpensslProvider, KAEZlib, KAEZstd, KAELz4, and KAESnappy. The KAE kernel driver and UADK are mandatory, and the other modules are optional. To upgrade KAE, uninstall the old version based on [Uninstalling KAE](#uninstalling-kae) before installing the new version.

**Prerequisites<a name="section14710172717351"></a>**

- Before installation, the system environment has met the requirements described in [Environment Requirements](#environment-requirements).
- Run `openssl version` to check the version, and prepare the selected version and the matching development header files by referring to [Installing OpenSSL/Tongsuo](#installing-openssltongsuo).
- Run the following command to install the dependencies.

    ```bash
    yum install -y make kernel-devel-`uname -r` libtool numactl-devel openssl-devel lz4-devel libzstd-devel chrpath cmake libunwind-devel patch
    ```

- If the system cannot find the UADK dynamic library, set the library search path in the terminal where the application runs.

    ```shell
    export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    ```

**Installation Procedure<a name="section1415911025615"></a>**

1. Use a remote login tool to log in to the Linux CLI as the `root` user.
2. Obtain the source code of the `kae2` branch of this repository and go to the source root directory. If the source code has been downloaded, set `KAE_PATH` directly in that directory. The following example uses the main repository address. If you use a personal repository, replace the address with the HTTPS clone address of that repository.

    ```shell
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    cd KAE
    ```

    Confirm that the directory contains `KAEOpensslEngine` and `KAEOpensslProvider`, and record the source code directory.

    ```shell
    KAE_PATH="$PWD"
    ```

    If OpenSSL 1.1.1x is used, run `bash build.sh all` to install the driver, UADK, Engine, and default compression components at one time, and then directly perform the post-installation check. If OpenSSL 3.0.x is used or only specific components need to be installed, continue with the following steps.

3. (Optional) When using an independently installed OpenSSL, add its `bin` to `PATH` and use the dynamic libraries in the same installation directory.<a name="openssl_install_path"></a>

    Replace `/path/to/openssl` with the installation directory of the target OpenSSL. If the target version is already in `PATH`, run the following command to view the actual path of the executable file.

    ```shell
    readlink -f "$(command -v openssl)"
    ```

    Remove `/bin/openssl` at the end of the output to obtain the installation directory. The installation directory corresponding to the following output is `/usr/local/ssl3_0`.

    ```output
    /usr/local/ssl3_0/bin/openssl
    ```

    If the target version has not been added to `PATH`, use the directory specified by `./config --prefix` when installing OpenSSL.

    ```shell
    export PATH=/path/to/openssl/bin:$PATH
    export LD_LIBRARY_PATH=/path/to/openssl/lib:/path/to/openssl/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    ```

4. Install the kernel driver. If a usable driver and UADK have been installed, you can directly skip to step 6.
    1. Go to the KAE source package directory and run the installation script.

        ```bash
        cd $KAE_PATH
        sh build.sh driver
        ```

        Accelerator driver compilation generates `uacce.ko`, `hisi_qm.ko`, `hisi_sec2.ko`, `hisi_hpre.ko`, and `hisi_zip.ko`, with the installation path being **/lib/modules/\`uname -r\`/extra**.

    2. Check whether the driver is installed.

        - Check whether the accelerator engine file system exists in `/sys/class/uacce`.

            ```bash
            ll /sys/class/uacce/
            ```

            If the following information is displayed, the driver has been installed:

            ```output
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec2-0
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec2-1
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-4 -> ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-4
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-5 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-5
            ```

        - Run `lsmod` to check whether the driver has been installed.

            ```bash
            lsmod | grep hisi_qm
            ```

            If the following information is displayed, the driver has been installed:

            ```output
            hisi_qm               262144  3 hisi_sec2,hisi_zip,hisi_hpre
            uacce                 262144  1 hisi_qm
            ```

        >![note](public_sys-resources/icon-note.gif) **NOTE**
        >
        >- If no device file is found after a driver is installed or the device is restarted, a possible cause is that the OS has a built-in accelerator driver. You can unload the installed driver and then reload it. Alternatively, add the command for reloading the driver to the startup script `rc.local` to ensure that the accelerator driver can be properly loaded after the device is restarted.
        >- The following commands use **hisi\_sec2** as an example:
        >
        > ```bash
        > rmmod hisi_sec2
        > modprobe hisi_sec2
        > ```
        >
        >- On a Kunpeng 920 server, if no device file is found after the `sh build.sh cleanup` command is executed and a driver is reinstalled, check whether the license has been installed. If no license is available, the driver installation fails. For details, see [Obtaining the License](#obtaining-the-license).
        >- In KAE 2.0, both the encryption and decryption driver and the decompression driver are installed by default. You can manually uninstall unnecessary driver files.

5. Install the UADK framework.
    1. Run the script command to install the UADK framework.

        ```bash
        sh build.sh uadk
        ```

        The UADK framework includes userspace drivers. The userspace driver dynamic library files are `libwd.so`, `libwd_crypto.so`, etc. The default UADK installation path is `/usr/include/uadk`, and the dynamic library files are under `/usr/local/lib`.

        >![note](public_sys-resources/icon-note.gif) **NOTE**
        >
        >If the UADK installation fails and a message is displayed indicating that header files are missing, install the related dependency packages and run the installation command again.

    2. Check whether the UADK framework has been installed.

        ```bash
        ll /usr/local/lib/libwd*
        ```

        If the following information is displayed, the installation is successful:

        ```output
        -rwxr-xr-x. 1 root root     961 Aug 22 17:23 /usr/local/lib/libwd_comp.la
        lrwxrwxrwx. 1 root root      19 Aug 22 17:23 /usr/local/lib/libwd_comp.so -> libwd_comp.so.2.5.0
        lrwxrwxrwx. 1 root root      19 Aug 22 17:23 /usr/local/lib/libwd_comp.so.2 -> libwd_comp.so.2.5.0
        -rwxr-xr-x. 1 root root  377872 Aug 22 17:23 /usr/local/lib/libwd_comp.so.2.5.0
        -rwxr-xr-x. 1 root root     973 Aug 22 17:23 /usr/local/lib/libwd_crypto.la
        lrwxrwxrwx. 1 root root      21 Aug 22 17:23 /usr/local/lib/libwd_crypto.so -> libwd_crypto.so.2.5.0
        lrwxrwxrwx. 1 root root      21 Aug 22 17:23 /usr/local/lib/libwd_crypto.so.2 -> libwd_crypto.so.2.5.0
        -rwxr-xr-x. 1 root root  715616 Aug 22 17:23 /usr/local/lib/libwd_crypto.so.2.5.0
        -rwxr-xr-x. 1 root root     907 Aug 22 17:23 /usr/local/lib/libwd.la
        lrwxrwxrwx. 1 root root      14 Aug 22 17:23 /usr/local/lib/libwd.so -> libwd.so.2.5.0
        lrwxrwxrwx. 1 root root      14 Aug 22 17:23 /usr/local/lib/libwd.so.2 -> libwd.so.2.5.0
        -rwxr-xr-x. 1 root root 1342080 Aug 22 17:23 /usr/local/lib/libwd.so.2.5.0
        ```

6. Select and install the encryption/decryption module. The commands in the following table are all executed in the source root directory. When the system OpenSSL is used, the script selects `openssl` in `PATH` by default. If you need only the encryption/decryption feature, you can directly perform [Testing After Installation](#testing-after-installation) after step 7.

    |Encryption/Decryption Interface|Compilation and Installation Command|Installation Location|
    |---|---|---|
    |OpenSSL 1.1.1x Engine|`bash build.sh engine`|`/usr/local/lib/engines-1.1/kae.so`|
    |OpenSSL 3.0.x Engine|`bash build.sh engine3`|`/usr/local/lib/engines-3.0/kae.so`|
    |OpenSSL 3.0.x Provider|`bash build.sh ossl_provider`|`/usr/local/lib/provider/kae_provider.so`|
    |Tongsuo 8.4.0 Engine|`bash build.sh engine3_tongsuo /opt/tongsuo`|`/usr/local/tongsuo/lib/engines-3.0/kae.so`|

    For an independently installed OpenSSL, specify the installation directory queried in [step 3](#openssl_install_path) at the end of the command. Select one of the following commands as required. `/path/to/openssl` is the installation directory. The `/opt/tongsuo` in the Tongsuo example also needs to be replaced with the actual path.

    ```shell
    bash build.sh engine /path/to/openssl
    bash build.sh engine3 /path/to/openssl
    bash build.sh ossl_provider /path/to/openssl
    ```

    The Engine and Provider can be compiled and installed separately. The compilation artifacts are `KAEOpensslEngine/src/.libs/kae.so` and `KAEOpensslProvider/src/.libs/kae_provider.so` respectively. They use different installation directories, and you do not need to compile one module before compiling the other.

7. Use the OpenSSL selected during compilation to check whether the module can be loaded. Set the corresponding environment variables in the terminal where the application or benchmark runs.

    - The Engine searches for `kae.so` through `OPENSSL_ENGINES`. The following example uses OpenSSL 3.0.x. If OpenSSL 1.1.1x is used, change the directory to `/usr/local/lib/engines-1.1`. If Tongsuo is used, change the directory to `/usr/local/tongsuo/lib/engines-3.0`.

        ```shell
        export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
        openssl engine -t kae
        ```

        If the output contains `[ available ]`, the Engine is available.

    - The Provider searches for `kae_provider.so` through `OPENSSL_MODULES`. Run `openssl version -m` to view the default module directory of OpenSSL. If the actual installation directory is different from the default directory, specify the directory where the module is located.

        ```shell
        export OPENSSL_MODULES=/usr/local/lib/provider
        openssl list -provider kae_provider -providers
        ```

        If the status of `kae_provider` in the list is `active`, the Provider has been loaded. For details about how to check the hardware queues, see [Testing After Installation](#testing-after-installation).

8. Compile and install the KAEZlib library.

    >![note](./public_sys-resources/icon-note.gif) **NOTE:**
    >After installing KAEZlib, you can compile and install the KAEGzip decompression tool as required. The tool integrates the KAE hardware-based acceleration API, enabling you to compress and decompress files more conveniently.

    1. Perform compilation and installation.

        ```bash
        sh build.sh zlib
        ```

        The zlib library is installed in `/usr/local/kaezip`.

    2. Check whether the zlib compression library has been installed.

        ```bash
        ll /usr/local/kaezip/lib/
        ```

        If the following information is displayed, the installation is successful:

        ```output
        lrwxrwxrwx. 1 root root     40 Aug 29 10:20 libkaezip.so -> /usr/local/kaezip/lib/libkaezip.so.2.0.0
        lrwxrwxrwx. 1 root root     40 Aug 29 10:20 libkaezip.so.0 -> /usr/local/kaezip/lib/libkaezip.so.2.0.0
        -rwxr-xr-x. 1 root root 148096 Aug 29 10:20 libkaezip.so.2.0.0
        -rw-r--r--. 1 root root 145674 Aug 29 10:20 libz.a
        lrwxrwxrwx. 1 root root     14 Aug 29 10:20 libz.so -> libz.so.1.2.11
        lrwxrwxrwx. 1 root root     14 Aug 29 10:20 libz.so.1 -> libz.so.1.2.11
        -rwxr-xr-x. 1 root root 144784 Aug 29 10:20 libz.so.1.2.11
        drwxr-xr-x. 2 root root   4096 Aug 29 10:20 pkgconfig
        ```

    3. <a name="li20414340916"></a>Compile and install the KAEGzip decompression tool.

        ```bash
        sh build.sh gzip
        ```

        The tool is installed in `/usr/local/kaegzip`.

    4. <a name="li5793114715813"></a>Check whether the KAEGzip decompression tool has been installed.

        ```bash
        ldd /usr/local/kaegzip/gzip
        ```

        If the following information is displayed, the installation is successful:

        ```output
        [root@localhost /]# ldd /usr/local/kaegzip/gzip 
         linux-vdso.so.1 (0x0000ffff7fbc1000)
         libz.so.1 => /usr/local/kaezip/lib/libz.so.1 (0x0000ffff7fb50000)
         libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff7fae0000)
         libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffff7fa90000)
         libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff7f8e0000)
         /lib/ld-linux-aarch64.so.1 (0x0000ffff7fb84000)
         libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff7f8a0000)
         libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff7f870000)
        ```

9. Compile and install the KAEZstd library.
    1. Perform compilation and installation.

        ```bash
        sh build.sh zstd
        ```

        The KAEZstd library is installed in `/usr/local/kaezstd`.

    2. Check whether the installation is successful.

        ```bash
        ll /usr/local/kaezstd/lib/
        ```

        If the following information is displayed, the installation is successful:

        ```output
        -rwxr-xr-x. 1 root root  82688 Aug 29 10:40 libkaezstd.a
        lrwxrwxrwx. 1 root root     42 Aug 29 10:40 libkaezstd.so -> /usr/local/kaezstd/lib/libkaezstd.so.2.0.0
        lrwxrwxrwx. 1 root root     42 Aug 29 10:40 libkaezstd.so.0 -> /usr/local/kaezstd/lib/libkaezstd.so.2.0.0
        -rwxr-xr-x. 1 root root  76880 Aug 29 10:40 libkaezstd.so.2.0.0
        -rw-r--r--. 1 root root 996750 Aug 29 10:40 libzstd.a
        lrwxrwxrwx. 1 root root     16 Aug 29 10:40 libzstd.so -> libzstd.so.1.5.2
        lrwxrwxrwx. 1 root root     16 Aug 29 10:40 libzstd.so.1 -> libzstd.so.1.5.2
        -rwxr-xr-x. 1 root root 908616 Aug 29 10:40 libzstd.so.1.5.2
        drwxr-xr-x. 2 root root   4096 Aug 29 10:40 pkgconfig
        ```

10. Compile and install the KAELz4 library.
    1. Perform compilation and installation.

        ```bash
        sh build.sh lz4
        ```

        The KAELz4 library is installed in `/usr/local/kaelz4`.

    2. Check whether the installation is successful.

        ```bash
        ll /usr/local/kaelz4/lib/
        ```

        If the following information is displayed, the installation is successful:

        ```output
        -rwxr-xr-x 1 root root 208716 Oct 24 14:26 libkaelz4.a
        lrwxrwxrwx 1 root root     40 Oct 24 14:26 libkaelz4.so -> /usr/local/kaelz4/lib/libkaelz4.so.1.0.0
        lrwxrwxrwx 1 root root     40 Oct 24 14:26 libkaelz4.so.0 -> /usr/local/kaelz4/lib/libkaelz4.so.1.0.0
        -rwxr-xr-x 1 root root 145296 Oct 24 14:26 libkaelz4.so.1.0.0
        -rw-r--r-- 1 root root 318592 Oct 24 14:27 liblz4.a
        lrwxrwxrwx 1 root root     15 Oct 24 14:27 liblz4.so -> liblz4.so.1.9.4
        lrwxrwxrwx 1 root root     15 Oct 24 14:27 liblz4.so.1 -> liblz4.so.1.9.4
        -rwxr-xr-x 1 root root 276320 Oct 24 14:27 liblz4.so.1.9.4
        drwxr-xr-x 2 root root   4096 Oct 24 14:27 pkgconfig
        ```

11. Compile and install the KAESnappy library.
    1. Perform compilation and installation.

        ```bash
        sh build.sh snappy
        ```

        The KAESnappy library is installed in `/usr/local/kaesnappy`.

    2. Check whether the installation is successful.

        ```bash
        ll /usr/local/kaesnappy/lib/
        ```

        If the following information is displayed, the installation is successful:

        ```output
        -rwxr-xr-x 1 root root 142918 Oct 24 14:26 libkaesnappy.a
        lrwxrwxrwx 1 root root     46 Oct 24 14:26 libkaesnappy.so -> /usr/local/kaesnappy/lib/libkaesnappy.so.2.0.4
        lrwxrwxrwx 1 root root     46 Oct 24 14:26 libkaesnappy.so.0 -> /usr/local/kaesnappy/lib/libkaesnappy.so.2.0.4
        -rwxr-xr-x 1 root root  77472 Oct 24 14:26 libkaesnappy.so.2.0.4
        lrwxrwxrwx 1 root root     14 Oct 24 14:27 libsnappy.so -> libsnappy.so.1
        lrwxrwxrwx 1 root root     19 Oct 24 14:27 libsnappy.so.1 -> libsnappy.so.1.1.10
        -rwxr-xr-x 1 root root  78568 Oct 24 14:27 libsnappy.so.1.1.10
        ```

**Post-installation Check<a name="section196217415295"></a>**

1. Run the AES and RSA commands in [Testing After Installation](#testing-after-installation) to check the SEC and HPRE hardware queues respectively.

2. Check whether the accelerator engine of the KAEZlib library takes effect. Run the `ldd` command to check whether the KAEZlib library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaezip/lib/libz.so.1.2.11
    ```

    If the following information is displayed, KAEZlib has been installed. Similarly, you can run the `ldd` command to check whether the user process uses the libwd library.

    ```output
     linux-vdso.so.1 (0x0000ffffa631d000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffa6110000)
     libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffffa60df000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffffa607e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffffa605d000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffffa62e0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffffa6038000)
    ```

3. Check whether the accelerator engine of the KAEZstd library takes effect. Run the `ldd` command to check whether the KAEZstd library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaezstd/lib/libkaezstd.so
    ```

    If the following information is displayed, KAEZstd has been installed:

    ```output
        linux-vdso.so.1 (0x0000ffff89774000)
        libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff896b5000)
        libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff89684000)
        libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff894d5000)
        /lib/ld-linux-aarch64.so.1 (0x0000ffff89737000)
        libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff894b0000)
    ```

4. Check whether the accelerator engine of the KAELz4 library takes effect. Run the `ldd` command to check whether the KAELz4 library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaelz4/lib/libkaelz4.so
    ```

    If the following information is displayed, KAELz4 has been installed:

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

5. Check whether the accelerator engine of the KAESnappy library takes effect. Run the `ldd` command to check whether the KAESnappy library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaesnappy/lib/libkaesnappy.so
    ```

    If the following information is displayed, KAESnappy has been installed:

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

## Method 2: RPM Package Installation

`kae-driver` provides the public driver and UADK. Install `kae-openssl` (Engine) or `kae-provider` (Provider) based on the application interface, and use `kae-zip` for compression. Before upgrading, uninstall the old version by referring to [Uninstalling KAE](#uninstalling-kae).

- When using a pre-built package, check the release version, OS, and kernel in [Releases](https://gitcode.com/boostkit/KAE/releases). Place the RPM packages of the same version in a separate directory and refer to [Installing the OpenSSL 1.1.1x Engine](#installing-the-openssl-111x-engine).
- If no matching pre-built package is available or the Provider is required, build the package by following the steps below. The build and installation examples use the `root` account.

### Building an RPM Package

The build script selects the spec file under `scripts/specFile` based on the `kernel-devel` version. The following example uses openEuler on the AArch64 architecture. Build the package in an environment whose OS, kernel version, and OpenSSL version are consistent with those of the target machine.

|OS|Kernel Version|Spec File|Encryption/Decryption Module|
|---|---|---|---|
|openEuler 22.03 LTS SP4|5.10.x|`kae.spec`|OpenSSL 1.1.1x Engine|
|openEuler 24.03 LTS|6.6.x or 6.8.x|`kae_openeuler2403.spec`|OpenSSL 3.0.x Engine and Provider|

1. Install `rpm-build` (which provides the `rpmbuild` command) and the build dependencies of the two spec files. The following example packages the currently running kernel.

    ```shell
    yum install -y git rpm-build gcc gcc-c++ make cmake "kernel-devel-$(uname -r)" \
        libtool autoconf automake pkgconfig patch numactl-devel openssl openssl-devel chrpath lz4-devel
    ```

2. Check the kernel and OpenSSL versions. If multiple `kernel-devel` packages are installed, the build script uses the first one in the query result. Confirm that it matches the target kernel. When building the OpenSSL 3 encryption/decryption module, the output of both `openssl version` and `pkg-config --modversion libcrypto` should be 3.0.x.

    ```shell
    uname -r
    rpm -q kernel-devel
    openssl version
    pkg-config --modversion libcrypto
    ```

3. Obtain the `kae2` branch source code, package it in the source root directory, and view the names of the generated files. If the source code already exists, directly go to the source root directory to run the packaging and query commands.

    ```shell
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    cd KAE
    bash build.sh rpmpack
    ls -1 kae_build/kae-*.aarch64.rpm
    ```

    The package version is obtained from `VERSION` in the source root directory, and the release number is obtained from `Release` in the spec file. For example, when the version is `2.2.0` and the release number is `1`, the sub-packages generated using `kae.spec` are as follows.

    ```output
    kae_build/kae-driver-2.2.0-1.aarch64.rpm
    kae_build/kae-openssl-2.2.0-1.aarch64.rpm
    kae_build/kae-zip-2.2.0-1.aarch64.rpm
    ```

    Using `kae_openeuler2403.spec` also generates `kae-provider-2.2.0-1.aarch64.rpm`.

4. Go to the RPM directory of this build, and then install the [OpenSSL 1.1.1x Engine](#installing-the-openssl-111x-engine) or [OpenSSL 3 encryption/decryption module](#installing-the-openssl-3-encryptiondecryption-module) as required. The `*` in the subsequent commands matches the actual version number and release number.

    ```shell
    cd kae_build
    ```

    If `kae_build/` contains artifacts of multiple builds, search for `RPM build tree and packages` in the build log and use the `RPMS/aarch64/` subdirectory shown in that line instead, to ensure that each package name matches only one file.

### Checking the Kernel Version of the Driver Package

On the target machine, go to the directory where the RPM packages are stored and confirm that there is only one `kae-driver` package in the directory. The first command displays the driver installation directory of the currently running kernel, and the second command lists the installation path of each kernel module in the driver package.

```shell
echo "/lib/modules/$(uname -r)/extra/"
rpm -qpl ./kae-driver-*.aarch64.rpm | grep '\.ko$'
```

All `.ko` files should be located in the directory displayed by the first command. If the query fails, no `.ko` file is listed, or the directories are inconsistent, stop the installation and reselect or rebuild a driver package that matches the running kernel of the target machine.

### Installing the OpenSSL 1.1.1x Engine

The following commands apply to both pre-built and self-built packages. The installation and check outputs use the pre-built package of the historical version `v2.0.1` as an example. For a self-built package, use the version generated in `kae_build/` this time.

**Prerequisites<a name="section9968616173616"></a>**

- Run `openssl version` to confirm that the system uses OpenSSL 1.1.1x. For details about how to install it, see [Installing OpenSSL/Tongsuo](#installing-openssltongsuo).
- Set the OpenSSL environment variable `OPENSSL_ENGINES` to the directory where the KAE dynamic library is stored so that OpenSSL can detect KAE.

    ```bash
    export OPENSSL_ENGINES=/usr/local/lib/engines-1.1
    ```

- Set the `LD_LIBRARY_PATH` environment variable so that KAE can detect the UADK driver dynamic library.

    ```bash
    export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    ```

**Installation Procedure<a name="section954494455617"></a>**

1. Use the `root` account to go to the directory where the pre-built packages are stored or the RPM directory selected when [building an RPM package](#building-an-rpm-package).
2. Confirm that each sub-package to be installed has only one file, and that the version numbers and release numbers are consistent.

    ```shell
    ls -1 kae-*.aarch64.rpm
    ```

3. [Check the kernel version of the driver package](#checking-the-kernel-version-of-the-driver-package). After confirming that it matches, install `kae-driver`.

    ```shell
    rpm -ivh ./kae-driver-*.aarch64.rpm
    ```

    If the following information is displayed, the installation is successful:

    ```output
    Verifying...                          ################################# [100%]
    Preparing...                          ################################# [100%]
    Preprocessing before installing the driver
    checking installed modules
    uacce modules start to install
    checking installed modules
    hisi_sec2 modules start to install
    checking installed modules
    hisi_hpre modules start to install
    checking installed modules
    hisi_zip modules start to install
    Updating / installing...
       1:kae-driver-2.0.1-1               ################################# [100%]
    installing driver...
    uacce modules installed
    hisi_sec2 modules installed
    hisi_hpre modules installed
    hisi_zip modules installed
    ```

    >![note](public_sys-resources/icon-note.gif) **NOTE:**
    >If no device file is found after a driver is installed or the device is restarted, a possible cause is that the OS has a built-in accelerator driver. You can unload the installed driver and then reload it. Alternatively, add the command for reloading the driver to the startup script `rc.local` to ensure that the accelerator driver can be properly loaded after the device is restarted. The following commands use **hisi\_sec2** as an example:
    >
    >```bash
    >rmmod hisi_sec2
    >modprobe hisi_sec2
    >```

4. Install the engine library RPM package `kae-openssl`.

    ```shell
    rpm -ivh ./kae-openssl-*.aarch64.rpm
    ```

    If the following information is displayed, the installation is successful:

    ```output
    Verifying...                          ################################# [100%]
    Preparing...                          ################################# [100%]
    Updating / installing...
       1:kae-openssl-2.0.1-1              ################################# [100%]
    installing openssl engine...
    ```

5. If the compression feature is required, install `kae-zip`. If only the Engine is used, skip this step and the subsequent compression component checks.

    ```shell
    rpm -ivh ./kae-zip-*.aarch64.rpm
    ```

    If the following information is displayed, the installation is successful:

    ```output
    Verifying...                          ################################# [100%]
    Preparing...                          ################################# [100%]
    installing pre zip...
    Updating / installing...
       1:kae-zip-2.0.1-1                  ################################# [100%]
    installing post zip...
    ```

6. Check whether related software has been installed in the system.
    1. Check whether the driver is installed.
        - Check whether the accelerator engine file system exists in `/sys/class/uacce`.

            ```bash
            ll /sys/class/uacce/
            ```

            If the following information is displayed, the driver has been installed:

            ```output
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec2-0
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec2-1
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-4 -> ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-4
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-5 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-5
            ```

        - Run `lsmod` to check whether the driver has been installed.

            ```bash
            lsmod | grep uacce
            ```

            If the following information is displayed, the driver has been installed:

            ```output
            uacce                  32768  3 hisi_sec2,hisi_qm,hisi_zip
            ```

    2. Check whether the UADK framework has been installed.

        ```bash
        ll /usr/local/lib/libwd*
        ```

        If the following information is displayed, the installation is successful:

        ```output
        -rwxr-xr-x. 1 root root     961 Aug 22 17:23 /usr/local/lib/libwd_comp.la
        lrwxrwxrwx. 1 root root      19 Aug 22 17:23 /usr/local/lib/libwd_comp.so -> libwd_comp.so.2.5.0
        lrwxrwxrwx. 1 root root      19 Aug 22 17:23 /usr/local/lib/libwd_comp.so.2 -> libwd_comp.so.2.5.0
        -rwxr-xr-x. 1 root root  377872 Aug 22 17:23 /usr/local/lib/libwd_comp.so.2.5.0
        -rwxr-xr-x. 1 root root     973 Aug 22 17:23 /usr/local/lib/libwd_crypto.la
        lrwxrwxrwx. 1 root root      21 Aug 22 17:23 /usr/local/lib/libwd_crypto.so -> libwd_crypto.so.2.5.0
        lrwxrwxrwx. 1 root root      21 Aug 22 17:23 /usr/local/lib/libwd_crypto.so.2 -> libwd_crypto.so.2.5.0
        -rwxr-xr-x. 1 root root  715616 Aug 22 17:23 /usr/local/lib/libwd_crypto.so.2.5.0
        -rwxr-xr-x. 1 root root     907 Aug 22 17:23 /usr/local/lib/libwd.la
        lrwxrwxrwx. 1 root root      14 Aug 22 17:23 /usr/local/lib/libwd.so -> libwd.so.2.5.0
        lrwxrwxrwx. 1 root root      14 Aug 22 17:23 /usr/local/lib/libwd.so.2 -> libwd.so.2.5.0
        -rwxr-xr-x. 1 root root 1342080 Aug 22 17:23 /usr/local/lib/libwd.so.2.5.0
        ```

    3. Check whether KAE has been installed.

        ```bash
         ll /usr/local/lib/engines-1.1
        ```

        If the following information is displayed, the installation is successful:

        ```output
        total 5644
        -rw-r--r--. 1 root root 3846524 Aug 22 17:28 kae.a
        -rwxr-xr-x. 1 root root     995 Aug 22 17:28 kae.la
        lrwxrwxrwx. 1 root root      12 Aug 22 17:28 kae.so -> kae.so.2.0.0
        lrwxrwxrwx. 1 root root      12 Aug 22 17:28 kae.so.2 -> kae.so.2.0.0
        -rwxr-xr-x. 1 root root 1967736 Aug 22 17:28 kae.so.2.0.0
        ```

    4. Check whether the KAEZip decompression module has been installed.

        ```bash
        ll /usr/local/kaezip/lib
        ```

        If the following information is displayed, the installation is successful:

        ```output
        total 440
        lrwxrwxrwx. 1 root root     40 Jan 12  2024 libkaezip.so -> /usr/local/kaezip/lib/libkaezip.so.2.0.1
        lrwxrwxrwx. 1 root root     40 Jan 12  2024 libkaezip.so.0 -> /usr/local/kaezip/lib/libkaezip.so.2.0.1
        -rwxr-xr-x. 1 root root 148096 Jan 12  2024 libkaezip.so.2.0.1
        -rwxr-xr-x. 1 root root 146306 Jan 12  2024 libz.a
        lrwxrwxrwx. 1 root root     14 Jan 12  2024 libz.so -> libz.so.1.2.11
        lrwxrwxrwx. 1 root root     14 Jan 12  2024 libz.so.1 -> libz.so.1.2.11
        -rwxr-xr-x. 1 root root 143656 Jan 12  2024 libz.so.1.2.11
        drwxr-xr-x. 2 root root   4096 Dec  5 18:48 pkgconfig
        ```

**Post-installation Check<a name="section13545944105612"></a>**

1. Check the installed KAE RPM packages. If the compression component is not installed, remove `kae-zip` from the command.

    ```shell
    rpm -q kae-driver kae-openssl kae-zip
    ```

    If the following information is displayed, the installation is successful:

    ```output
    kae-openssl-2.0.1-1.aarch64
    kae-driver-2.0.1-1.aarch64
    kae-zip-2.0.1-1.aarch64
    ```

2. Check the accelerator devices in the virtual file system.

    ```bash
    ls -al /sys/class/uacce/
    ```

    The command output is as follows:

    ```output
    total 0
    lrwxrwxrwx. 1 root root 0 Nov 14 03:45 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
    lrwxrwxrwx. 1 root root 0 Nov 14 03:45 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
    lrwxrwxrwx. 1 root root 0 Nov 14 08:39 hisi_sec-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec-0
    lrwxrwxrwx. 1 root root 0 Nov 14 08:39 hisi_sec-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec-1
    lrwxrwxrwx.  1 root root 0 Dec  5 18:59 hisi_zip-4 -> ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-4
    lrwxrwxrwx.  1 root root 0 Dec  5 18:59 hisi_zip-5 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-5
    ```

3. Run `openssl speed -engine kae rsa2048` to verify the OpenSSL 1.1.1x Engine RPM package, and check the HPRE queues while it is running.

    ```shell
    watch -n 0.1 cat /sys/class/uacce/hisi_hpre-*/available_instances
    ```

4. Check whether the accelerator engine of the KAEZip library takes effect. Run the `ldd` command to check whether the KAEZip library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaezip/lib/libz.so.1.2.11
    ```

    If the following information is displayed, the KAEZlib library has been installed. Similarly, you can run the `ldd` command to check whether the user process uses the libwd library.

    ```output
    linux-vdso.so.1 (0x0000ffffa631d000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffa6110000)
     libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffffa60df000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffffa607e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffffa605d000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffffa62e0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffffa6038000)
    ```

5. Check whether the accelerator engine of the KAEZstd library takes effect. Run the `ldd` command to check whether the KAEZstd library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaezstd/lib/libkaezstd.so
    ```

    If the following information is displayed, the KAEZstd library has been installed:

    ```output
            linux-vdso.so.1 (0x0000ffff89774000)
            libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff896b5000)
            libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff89684000)
            libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff894d5000)
            /lib/ld-linux-aarch64.so.1 (0x0000ffff89737000)
            libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff894b0000)
    ```

6. Check whether the accelerator engine of the KAELz4 library takes effect. Run the `ldd` command to check whether the KAELz4 library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaelz4/lib/libkaelz4.so
    ```

    If the following information is displayed, the KAELz4 library has been installed:

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

7. Check whether the accelerator engine of the KAESnappy library takes effect. Run the `ldd` command to check whether the KAESnappy library is linked to the libwd library.

    ```bash
    ldd /usr/local/kaesnappy/lib/libkaesnappy.so
    ```

    If the following information is displayed, the KAESnappy library has been installed:

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

### Installing the OpenSSL 3 Encryption/Decryption Module

1. Build the package on openEuler 24.03 by following the steps in [Building an RPM Package](#building-an-rpm-package), and go to the RPM directory generated this time. [Check the kernel version of the driver package](#checking-the-kernel-version-of-the-driver-package). After confirming that it matches, check the content of the two encryption/decryption packages.

    ```shell
    rpm -qpl ./kae-openssl-*.aarch64.rpm
    rpm -qpl ./kae-provider-*.aarch64.rpm
    ```

    The Engine package should contain `/usr/local/lib/engines-3.0/kae.so`, and the Provider package should contain `/usr/local/lib/provider/kae_provider.so`.

2. Select an installation method and verify it. Both modules use `kae-driver`. Install one of the modules as required. The following example uses the system OpenSSL.

    - Engine

        ```shell
        dnf install ./kae-driver-*.aarch64.rpm ./kae-openssl-*.aarch64.rpm
        export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
        /usr/bin/openssl engine -t kae
        ```

    - Provider

        ```shell
        dnf install ./kae-driver-*.aarch64.rpm ./kae-provider-*.aarch64.rpm
        export OPENSSL_MODULES=/usr/local/lib/provider
        /usr/bin/openssl list -provider kae_provider -providers
        ```

    If the UADK dynamic library cannot be found during loading, run `export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}` and retry.

## Testing After Installation

### Testing the KAE Encryption and Decryption Library

#### Function Test

The Engine uses `openssl engine -t -c kae` to check whether it is available and the registered algorithms. Set `OPENSSL_ENGINES` by referring to step 7 of [Source Code Installation](#method-1-source-code-installation).

The Provider uses the following scripts for the function test. Execute them in the source root directory. Set `OPENSSL_PREFIX` to the installation directory of the OpenSSL used to compile the Provider. For example, if `/usr/bin/openssl` is used, enter `/usr`. To check the directory, see [Setting the OpenSSL Environment Variable](#openssl_install_path).

```shell
export OPENSSL_PREFIX=/path/to/openssl
export OPENSSL_MODULES=/usr/local/lib/provider
bash KAEOpensslProvider/test/func/run_cipher_stream.sh
bash KAEOpensslProvider/test/func/run_digest_stream.sh
bash KAEOpensslProvider/test/func/run_rsa_compat.sh
bash KAEOpensslProvider/test/func/run_sm2_dh_compat.sh
bash KAEOpensslProvider/test/func/run_provider_lifecycle.sh
bash KAEOpensslProvider/test/func/run_provider_parallel.sh
```

The scripts cover the Cipher and Digest streaming APIs, RSA and SM2/DH compatibility, the Provider loading lifecycle, and concurrency scenarios.

#### Performance Test

Use the OpenSSL selected when compiling the module. Hardware testing requires the current account to have access permission to the corresponding device. The following uses OpenSSL 3.0.x as an example; choose between the two sets of commands as needed.

**Engine**

For OpenSSL 1.1.1x, change the directory to `/usr/local/lib/engines-1.1`. For Tongsuo, use its matching command-line tools and Engine directory.

```shell
export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
openssl speed -engine kae -evp aes-256-cbc
openssl speed -engine kae rsa2048
```

**Provider**

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl speed -provider kae_provider -evp aes-256-cbc
openssl speed -provider kae_provider rsa2048
```

When the KAE Provider is loaded in the default library context, the module loads `default` and preferentially selects the KAE implementation. You do not need to specify `-provider default` in the preceding commands. To test the software baseline, run `openssl speed -evp aes-256-cbc` or `openssl speed rsa2048` in an environment where KAE is not automatically loaded.

**Other Test Examples**

|Test Item|Engine|Provider|
|---|---|---|
|Asynchronous RSA|`openssl speed -engine kae -async_jobs 36 rsa2048`|`openssl speed -provider kae_provider -async_jobs 36 rsa2048`|
|SM4-CBC|`openssl speed -engine kae -evp sm4-cbc`|`openssl speed -provider kae_provider -evp sm4-cbc`|
|SM3|`openssl speed -engine kae -evp sm3`|`openssl speed -provider kae_provider -evp sm3`|
|Asynchronous AES-CBC|`openssl speed -engine kae -async_jobs 4 -evp aes-128-cbc`|`openssl speed -provider kae_provider -async_jobs 4 -evp aes-128-cbc`|

In another terminal, select one command based on the algorithm to observe the queues. Check the SEC device for AES, SM4, SM3, and MD5, and the HPRE device for RSA, SM2, and DH.

```shell
watch -n 0.1 cat /sys/class/uacce/hisi_sec2-*/available_instances
watch -n 0.1 cat /sys/class/uacce/hisi_hpre-*/available_instances
```

If the number of available queues decreases during the test, the hardware device has participated in the computation.

### Testing the KAEZlib Compression Library

After installing KAEZlib, you can test the compression library functions and performance by following the operations provided in this section.

>![note](./public_sys-resources/icon-note.gif) **NOTE**
>Perform the test procedure in the source code directory. If KAE is installed using RPM packages, download and decompress the KAE source package before the test.

1. Go to the test directory.

    ```bash
    cd $KAE_PATH/KAEZlib/test/gtest/
    ```

2. Test the KAEZlib library functions.

    ```bash
    sh build.sh
    ./kaezlibtest --gtest_filter=*Case*
    ```

    In the command output, if the execution results of both SmallCase and LargeCase are **passed**, the KAEZlib library functions are normal.

    ```output
    [==========] Running 2 tests from 1 test suite.
    [----------] Global test environment set-up.
    [----------] 2 tests from ZlibTest
    [ RUN      ] ZlibTest.CompressAndDecompress_SmallCase
    [       OK ] ZlibTest.CompressAndDecompress_SmallCase (116 ms)
    [ RUN      ] ZlibTest.CompressAndDecompress_LargeCase
    [       OK ] ZlibTest.CompressAndDecompress_LargeCase (89915 ms)
    [----------] 2 tests from ZlibTest (90031 ms total)
    
    [----------] Global test environment tear-down
    [==========] 2 tests from 1 test suite ran. (90031 ms total)
    [  PASSED  ] 2 tests.
    ```

3. Test the performance.
    1. Go to the performance test directory.

        ```bash
        cd $KAE_PATH/KAEZlib/test/perftest
        ```

    2. Compile the performance test tool.

       ```bash
       make
       ```

    3. Generate an input file for the decompression performance test.

        ```bash
        ./zip_perf -f ../../../scripts/compressTestDataset/itemdata -o itemdata.zlib -m 1 -n 1
        ```

    4. Test the compression performance.

        - Test the compression performance using ZIP

            ```bash
            ./zip_perf -m 8 -l 10240 -n 1000
            ```

            The command output is as follows:

            ```output
            kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000, windowBits : 15, level : 6
            input_size is 10485760B
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            compress_size is 10488786B = 10.003MB, compress_rate is 100.029%
            kaezip compress perf result:
                 time used: 256539951 us, speed = 0.305 GB/s
            ```

        - Test the compression performance using KAEZip

            ```bash
            ./kaezip_perf -m 8 -l 10240 -n 1000
            ```

            The command output is as follows:

            ```output
            kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000
            kaezip compress perf result:
                 time used: 10631524 us, speed = 7.348 GB/s
            ```

        It shows that the compression speed rises from 0.305 GB/s to 7.348 GB/s.

    5. Test the decompression performance.

        - Test the decompression performance using ZIP

            ```bash
            ./zip_perf -d -m 8 -f itemdata.zlib -n 1000
            ```

            The command output is as follows:

            ```output
            kaezip perf parameter: multi process 8, stream length: 1024(KB), loop times: 1000, windowBits : 15, level : 6
            uncompress filename : itemdata.zlib
            input_size is 3539153B
            [169064]uncompress_size is 7316868B = 6.978MB
            [169063]uncompress_size is 7316868B = 6.978MB
            [169061]uncompress_size is 7316868B = 6.978MB
            [169062]uncompress_size is 7316868B = 6.978MB
            [169060]uncompress_size is 7316868B = 6.978MB
            [169058]uncompress_size is 7316868B = 6.978MB
            [169059]uncompress_size is 7316868B = 6.978MB
            [169065]uncompress_size is 7316868B = 6.978MB
            8 multi process kaezip decompress perf result:
                     time used: 36786657 us, speed = 1.482 GB/s
            ```

        - Test the decompression performance using KAEZip

            ```bash
            ./kaezip_perf -d -m 8 -f itemdata.zlib -n 1000
            ```

            The command output is as follows:

            ```output
            kaezip perf parameter: multi process 8, stream length: 1024(KB), loop times: 1000, windowBits : 15, level : 6
            uncompress filename : itemdata.zlib
            input_size is 3539153B
            [168826]uncompress_size is 7316868B = 6.978MB
            [168825]uncompress_size is 7316868B = 6.978MB
            [168830]uncompress_size is 7316868B = 6.978MB
            [168827]uncompress_size is 7316868B = 6.978MB
            [168823]uncompress_size is 7316868B = 6.978MB
            [168829]uncompress_size is 7316868B = 6.978MB
            [168828]uncompress_size is 7316868B = 6.978MB
            [168824]uncompress_size is 7316868B = 6.978MB
            8 multi process kaezip decompress perf result:
                     time used: 5785818 us, speed = 9.422 GB/s
            ```

        It shows that the decompression speed rises from 1.482 GB/s to 9.422 GB/s.

4. If the KAEGzip decompression tool is installed, perform the following steps to verify its functions and performance.

    1. Obtain help information.

        ```bash
        /usr/local/kaegzip/gzip -h
        ```

    2. Test the functions.

        1. Use KAEGzip to compress the **itemdata** file into **itemdata.gz** while retaining the original file **itemdata**.

            ```bash
            /usr/local/kaegzip/gzip -k itemdata
            ```

        2. Rename the original file **itemdata** to **itemdata.orig**.

            ```bash
            mv itemdata itemdata.orig
            ```

        3. Use KAEGzip to decompress the **itemdata.gz** file.

            ```bash
            /usr/local/kaegzip/gzip -d itemdata.gz 
            ```

        4. Compare the file generated after decompression with the original file **itemdata.orig**.

            ```bash
            diff itemdata itemdata.orig 
            ```

        If no command output is displayed, KAEGzip has correctly compressed and decompressed the file.

    3. Test the compression performance.

        - Using gzip

            ```bash
            time gzip itemdata
            ```

            The command output is as follows:

            ```output
            real 0m0.348s
            user 0m0.343s
            sys 0m0.004s
            ```

        - Using KAEGzip

            ```bash
            time /usr/local/kaegzip/gzip itemdata
            ```

            The command output is as follows:

            ```output
            real 0m0.016s
            user 0m0.005s
            sys 0m0.010s
            ```

        Compared with the built-in gzip, the compression time using KAEGzip is significantly reduced.

    4. Test the decompression performance.

        - Using gzip

            ```bash
            time gzip -d itemdata.gz 
            ```

            The command output is as follows:

            ```output
            real 0m0.038s
            user 0m0.031s
            sys 0m0.008s
            ```

        - Using KAEGzip

            ```bash
            time /usr/local/kaegzip/gzip -d itemdata.gz
            ```

            The command output is as follows:

            ```output
            real 0m0.017s
            user 0m0.004s
            sys 0m0.012s
            ```

        Compared with the built-in gzip, the decompression time using KAEGzip is significantly reduced.

5. For details about how to use and test the asynchronous APIs, refer to [README_EN](../../KAEZlib/README_EN.md) in the KAEZlib directory.

### Testing the KAEZstd Compression Library

After installing the KAEZstd library, you can test the KAEZstd compression library functions and performance by following the operations provided in this section.

1. Test the functions of the zstd compression library.

    ```bash
    cd $KAE_PATH/KAEZstd/test/gtest
    mkdir build && cd build
    cmake ..
    make
    ./zstd_functest
    ```

2. Test the performance.
    - Use the built-in zstd compression library for the test.

        ```bash
        zstd -b3 $KAE_PATH/scripts/compressTestDataset/itemdata
        ```

        The command output is as follows:

        ```output
        3#itemdata   :  7316868   ->  1977124 (x3.701),  201.7 MB/s, 845.0 MB/s
        ```

    - Use the KAEZstd compression library for the test.

        ```bash
        /usr/local/kaezstd/bin/zstd -b3 $KAE_PATH/scripts/compressTestDataset/itemdata
        ```

        The command output is as follows:

        ```output
        3#itemdata   :  7316868   ->  2158294 (x3.390), 438.5 MB/s, 1233.2 MB/s
        ```

        As shown above, the compression speed increases from 201.7 MB/s to 438.5 MB/s when KAEZstd is used, demonstrating a clear performance improvement.

### Testing the KAELz4 Compression Library

After installing the KAELz4 library, you can test the KAELz4 compression library functions and performance by following the operations provided in this section.

**Synchronization Test<a name="section371134572320"></a>**

After installing the KAELz4 library, use the test script of the open-source compression algorithm stored in **$KAE_PATH/KAELz4/open\_source/lz4-1.9.4/test** and the kunpeng-lzbench test tool to test the synchronization function and performance of the KAELz4 compression library.

1. Obtain lzbench source code from [Gitee](https://gitee.com/kunpeng_compute/lzbench) and run the `make` command in the source code path to compile the source code to generate a binary tool.

2. Test the functions of the LZ4 compression library.

    ```bash
    cd $KAE_PATH/KAELz4/open_source/lz4-1.9.4/tests
    make
    ./fullbench datagen
    ```

3. Test the performance.
    1. Go to the lzbench source code path and check the algorithm library used by the test tool.

        ```bash
        ldd lzbench
        ```

        If the following information is displayed, the open-source Lz4 algorithm library is used:

        ```output
         linux-vdso.so.1 (0x0000ffffae181000)
         libz.so.1 => /usr/lib64/libz.so.1 (0x0000ffffae113000)
         libzstd.so.1 => /usr/lib64/libzstd.so.1 (0x0000ffffae012000)
         liblz4.so.1 => /usr/lib64/liblz4.so.1 (0x0000ffffadfe1000)
         libsnappy.so.1 => /usr/lib64/libsnappy.so.1 (0x0000ffffad7ad000)
         libstdc++.so.6 => /usr/lib64/libstdc++.so.6 (0x0000ffffaddeb000)
         libm.so.6 => /usr/lib64/libm.so.6 (0x0000ffffadd4a000)
         libgcc_s.so.1 => /usr/lib64/libgcc_s.so.1 (0x0000ffffadd19000)
         libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffadb6a000)
         /lib/ld-linux-aarch64.so.1 (0x0000ffffae144000)
        ```

    2. Test the decompression performance using the open-source Lz4 algorithm library. The test file is stored in **$KAE_PATH/scripts/compressTestDataset**.

        ```bash
        taskset -c 1 ./lzbench -relz4 -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        The command output is as follows:

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26722 MB/s 27211 MB/s   102760022    102760022 100.00 8 files
        lz4 1.9.4                 472 MB/s  2900 MB/s   102760022     61462487  59.81 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

    3. Set the environment variable **LD\_LIBRARY\_PATH** to enable the KAELz4 library, and check the algorithm library used by the test tool.

        ```bash
        export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
        ldd lzbench
        ```

        If the following information is displayed, the KAELz4 algorithm library is used:

        ```output
        linux-vdso.so.1 (0x0000ffffac665000)
        libz.so.1 => /usr/lib64/libz.so.1 (0x0000ffffac5f7000)
        libzstd.so.1 => /usr/lib64/libzstd.so.1 (0x0000ffffac4f6000)
        liblz4.so.1 => /usr/local/kaelz4/lib/liblz4.so.1 (0x0000ffffac4b5000)
        libsnappy.so.1 => /usr/lib64/libsnappy.so.1 (0x0000ffffad7ad000)
        libstdc++.so.6 => /usr/lib64/libstdc++.so.6 (0x0000ffffac2bf000)
        libm.so.6 => /usr/lib64/libm.so.6 (0x0000ffffac21e000)
        libgcc_s.so.1 => /usr/lib64/libgcc_s.so.1 (0x0000ffffac1ed000)
        libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffac03e000)
        /lib/ld-linux-aarch64.so.1 (0x0000ffffac628000)
        libkaelz4.so.2.0.4 => /usr/local/kaelz4/lib/libkaelz4.so.2.0.4 (0x0000ffffac00b000)
        libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffffabfaa000)
        libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffffabf79000)
        libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffffabf54000)
        ```

    4. Test the decompression performance using the KAELz4 library.

        ```bash
        taskset -c 1 ./lzbench -relz4 -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        The command output is as follows:

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26929 MB/s 26177 MB/s   102760022    102760022 100.00 8 files
        lz4 1.9.4                 840 MB/s  3030 MB/s   102760022     58783964  57.21 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

4. Test the compression bandwidth.
    1. Set the environment variable **LD\_LIBRARY\_PATH** and enable the LZ4 library.

        ```bash
        export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
        ```

    2. Compile the bandwidth test tool in the **$KAE_PATH/KAELz4/test/perftest** directory.

        ```bash
        cd $KAE_PATH/KAELz4/test/perftest
        make
        ```

    3. Test the compression bandwidth using the LZ4 library.

        ```bash
        ./kaelz4_perf -m 80 -b 32 -l 640000
        ```

        The command output is as follows:

        ```output
        kaelz4 perf parameter: multi process 64, stream length: 640000(KB), block size: 32(KB), compress level: 1, compress function: 0, loop times: 1, g_threadnum: 15, core sequence: 0 ~ 63
        kaelz4 compress perf result:
             time used: 82891615 us, speed = 7.069 GB/s
        ```

**Asynchronous Test<a name="section3413841245"></a>**

After installing the KAELz4 library, use the test script stored in **$KAE_PATH/scripts/perftest/kzip** to test the asynchronous function and performance of the KAELz4 library.

1. Test the functions of the asynchronous APIs of KAELz4.

    ```bash
    cd $KAE_PATH/scripts/perftest/kzip
    sh scripts/runFunc.sh
    ```

2. Enable the fast mode of the driver and set a specific valid compression window length to achieve the maximum performance.

    ```bash
    rmmod hisi_zip  
    modprobe hisi_zip perf_mode=1 uacce_mode=2 pf_q_num=256
    export KAE_LZ4_WINTYPE=8 
    export KAE_LZ4_COMP_TYPE=8
    ```

3. Test the performance of the asynchronous APIs of KAELz4.
    1. Test the performance of the asynchronous APIs for the 8 KB block.

        ```bash
        cd $KAE_PATH/scripts/perftest/kzip
        sh runPerf.sh -A kaelz4async_block -m 1 -n 270000 -s 8
        ```

        The command output is as follows:

        ```output
        kzip perf parameter: algorithm: kaelz4async_block, multi process 1, threadNum 1, stream length: 1024(KB), loop times: 270000, window_bits : 15, level : 6, chunk: 8
        compress filename : ../../../scripts/compressTestDataset/calgary
        kaelz4async_block compress perf result when loop 270000 times: file:../../../scripts/compressTestDataset/calgary. chunk 8 kb. time used: 58649811 us, speed = 13.941 GB/s iops = 1827.627k, compress latency avg = 0.547us, latency avg per io = 35.018us
        compress_size is 495878498755B = 472906.594MB, compress_rate is 1.770
        ```

    2. Test the performance of the asynchronous APIs for the 8 KB frame.

        ```bash
        cd $KAE_PATH/scripts/perftest/kzip
        sh runPerf.sh -A kaelz4async_frame -m 1 -n 270000 -s 8
        ```

        The command output is as follows:

        ```output
        kzip perf parameter: algorithm: kaelz4async_frame, multi process 1, threadNum 1, stream length: 1024(KB), loop times: 270000, window_bits : 15, level : 6, chunk: 8
        compress filename : ../../../scripts/compressTestDataset/calgary
        kaelz4async_frame compress perf result when loop 270000 times: file:../../../scripts/compressTestDataset/calgary. chunk 8 kb. time used: 58952173 us, speed = 13.869 GB/s iops = 1818.254k, compress latency avg = 0.550us, latency avg per io = 35.199us
        compress_size is 497489513676B = 474442.969MB, compress_rate is 1.765
        ```

### Testing the KAESnappy Compression Library

After installing the KAESnappy library, you can test the KAESnappy compression library performance by following the operations provided in this section.

1. Obtain lzbench source code from [Gitee](https://gitee.com/kunpeng_compute/lzbench) and run the `make` command in the source code path to compile the source code to generate a binary tool.

2. Test the performance.
    1. Go to the lzbench source code path and check the algorithm library used by the test tool.

        ```bash
        ldd lzbench
        ```

        If the following information is displayed, the open-source Snappy algorithm library is used:

        ```output
         linux-vdso.so.1 (0x0000ffffae181000)
         libz.so.1 => /usr/lib64/libz.so.1 (0x0000ffffae113000)
         libzstd.so.1 => /usr/lib64/libzstd.so.1 (0x0000ffffae012000)
         liblz4.so.1 => /usr/lib64/liblz4.so.1 (0x0000ffffadfe1000)
         libsnappy.so.1 => /usr/lib64/libsnappy.so.1 (0x0000ffffad7ad000)
         libstdc++.so.6 => /usr/lib64/libstdc++.so.6 (0x0000ffffaddeb000)
         libm.so.6 => /usr/lib64/libm.so.6 (0x0000ffffadd4a000)
         libgcc_s.so.1 => /usr/lib64/libgcc_s.so.1 (0x0000ffffadd19000)
         libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffadb6a000)
         /lib/ld-linux-aarch64.so.1 (0x0000ffffae144000)
        ```

    2. Test the decompression performance using the open-source Snappy algorithm library. The test file is stored in **$KAE_PATH/scripts/compressTestDataset**.

        ```bash
        taskset -c 1 ./lzbench -resnappy -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        The command output is as follows:

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26722 MB/s 27211 MB/s   102760022    102760022 100.00 8 files
        snappy 2020-07-11         475 MB/s  1518 MB/s   102760022     61338103  59.69 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

    3. Set the environment variable **LD\_LIBRARY\_PATH** to enable the KAESnappy library, and check the algorithm library used by the test tool.

        ```bash
        export LD_LIBRARY_PATH=/usr/local/kaesnappy/lib:$LD_LIBRARY_PATH
        ldd lzbench
        ```

        If the following information is displayed, the KAESnappy algorithm library is used:

        ```output
        linux-vdso.so.1 (0x0000ffffac665000)
        libz.so.1 => /usr/lib64/libz.so.1 (0x0000ffffac5f7000)
        libzstd.so.1 => /usr/lib64/libzstd.so.1 (0x0000ffffac4f6000)
        liblz4.so.1 => /usr/lib64/liblz4.so.1 (0x0000ffffadfe1000)
        libsnappy.so.1 => /usr/local/kaesnappy/lib/libsnappy.so.1 (0x0000ffffac4b5000)
        libstdc++.so.6 => /usr/lib64/libstdc++.so.6 (0x0000ffffac2bf000)
        libm.so.6 => /usr/lib64/libm.so.6 (0x0000ffffac21e000)
        libgcc_s.so.1 => /usr/lib64/libgcc_s.so.1 (0x0000ffffac1ed000)
        libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffac03e000)
        /lib/ld-linux-aarch64.so.1 (0x0000ffffac628000)
        libkaesnappy.so.2.0.4 => /usr/local/kaesnappy/lib/libkaesnappy.so.2.0.4 (0x0000ffffac00b000)
        libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffffabfaa000)
        libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffffabf79000)
        libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffffabf54000)
        ```

    4. Test the decompression performance using the KAESnappy library.

        ```bash
        taskset -c 1 ./lzbench -resnappy -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        The command output is as follows:

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26929 MB/s 26177 MB/s   102760022    102760022 100.00 8 files
        snappy 2020-07-11         738 MB/s  1570 MB/s   102760022     57612940  56.07 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

## Uninstalling KAE

When you no longer use KAE or need to install a new version of KAE, uninstall KAE by referring to this section.

**Uninstalling KAE 2.0 Installed from Source Code<a name="section126341424597"></a>**

1. Use an SSH remote login tool to log in to the Linux CLI as the `root` user.

2. For installation from source code, use either of the following two uninstallation methods:

   - Method 1: One-click uninstallation

     Run `bash build.sh cleanup` in the source code build directory to uninstall and clean up the KAE components installed from source code, including the Provider. The Provider modules managed by RPM are not uninstalled by this command.

   - Method 2: One-by-one uninstallation

     Go to the source code build directory and stop the applications that use the modules to be uninstalled. If you uninstall only the Engine or Provider, run only the corresponding cleanup command. When other modules are still in use, keep the shared UADK and driver.

     ```bash
     cd "$KAE_PATH"
     ```

     1. Uninstall the KAE encryption/decryption library.

        - OpenSSL 1.1.1x Engine

          ```bash
          bash build.sh engine clean
          ```

        - OpenSSL 3.0.x Engine

          ```shell
          bash build.sh engine3 clean
          ```

        - OpenSSL 3.0.x Provider

          ```shell
          bash build.sh ossl_provider clean
          ```

        - Tongsuo 8.4.0

          ```bash
          bash build.sh engine3_tongsuo clean
          ```

     2. Uninstall KAEZlib.

        ```bash
        sh build.sh zlib clean
        ```

        If the KAEGzip decompression tool has been installed, run the following command to uninstall it:

        ```bash
        sh build.sh gzip clean
        ```

     3. Uninstall KAEZstd.

        ```bash
        sh build.sh zstd clean
        ```

     4. Uninstall KAELz4.

        ```bash
        sh build.sh lz4 clean
        ```

     5. Uninstall KAESnappy.

        ```bash
        sh build.sh snappy clean
        ```

     6. Uninstall UADK.

        ```bash
        sh build.sh uadk clean
        ```

     7. Uninstall the driver.

        ```bash
        sh build.sh driver clean
        ```

**Uninstalling KAE 2.0 Installed Using RPM Packages<a name="section963562418918"></a>**

First stop the applications that use the modules to be uninstalled. When uninstalling only one interface, run `rpm -e kae-openssl` for the Engine or `rpm -e kae-provider` for the Provider. Uninstall the driver package only after confirming that all components that depend on `kae-driver` have been uninstalled.

1. Use an SSH remote login tool to log in to the Linux CLI as the `root` user.

2. Uninstall the KAE software packages and check the uninstallation result.
    1. For a complete uninstallation, run only the commands for the installed software packages.

        ```shell
        rpm -e kae-openssl
        rpm -e kae-provider
        rpm -e kae-zip
        rpm -e kae-driver
        ```

    2. Check whether the RPM packages have been uninstalled.

        Run the `rpm -qa | grep software_package_name` command.

        ```bash
        rpm -qa | grep kae-openssl
        rpm -qa | grep kae-provider
        rpm -qa | grep kae-driver
        rpm -qa | grep kae-zip
        ```

3. Check whether KAE has been uninstalled.
    1. Check the uninstalled encryption/decryption module. Select the corresponding command based on the original installation directory and confirm that the module files have been removed.

        ```shell
        ls -l /usr/local/lib/engines-1.1/kae.so
        ls -l /usr/local/lib/engines-3.0/kae.so
        ls -l /usr/local/lib/provider/kae_provider.so
        ```

    2. Check whether the KAEZip library has been uninstalled. If `No such file or directory` is displayed, the uninstallation is successful.

        ```bash
        ll /usr/local/kaezip/lib
        ```

    3. Check whether the KAE driver has been uninstalled. If no command output is displayed, the uninstallation is successful.

        ```bash
        lsmod | grep uacce
        ```

## More Features

To learn more about how to use KAE, see [Quick Start](./quick_start.md), [User Guide](./user_guide.md), and [Best Practices](./best_practices.md).
For issues encountered during installation, see [FAQs and Troubleshooting Cases](./faq.md).

## Change History

|Version|Date|Description|
|---|---|---|
|01|2026-12-30|This is the first official release.|
