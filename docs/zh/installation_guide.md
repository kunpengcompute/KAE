<!--Metadata
targetUser:"开发工程师、测试工程师等开发者"
keywords:"KAE,鲲鹏加速引擎,硬件加速引擎,安装指南,KAE2.0"
searchTitle:"如何安装KAE,KAE安装指南,安装KAE"
status:"stable"
-->

# 安装指南

本文介绍KAE2.0全栈部署（内核驱动、UADK框架、OpenSSL或Tongsuo Engine、OpenSSL 3.0.x Provider、KAEZlib、KAEZstd、KAELz4、KAESnappy压缩库）、安装后测试、卸载等内容，覆盖鲲鹏920处理器、鲲鹏920新型号处理器、鲲鹏950处理器三类处理器。

## 环境部署

### 环境要求

安装前请确保使用的环境满足KAE支持的已验证软硬件环境。请仔细阅读本章节内容了解适配信息。

**硬件要求<a name="section1158372015342"></a>**

**表 1** 硬件要求<a id="硬件要求"></a>

|项目|说明|
|--|--|
|服务器|鲲鹏服务器（开启KAE功能）|
|处理器|鲲鹏920处理器、鲲鹏920新型号处理器、鲲鹏950处理器|
|iBMC|V365及以上版本|
|BIOS|V105及以上版本|

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>- 非虚拟化场景使用加速器建议关闭SMMU，开启SMMU会影响加速器性能，具体操作请参考《[BIOS参数参考（鲲鹏920处理器）](https://support.huawei.com/enterprise/zh/doc/EDOC1100088653/ca8d53c6)》。
>- KAEZstd、KAELz4和KAESnappy目前仅支持在鲲鹏920新型号处理器及鲲鹏950处理器上使用。不同处理器型号支持的加密/压缩算法存在不同，详情请参考《项目介绍》中的“[算法支持与规格](../../README.md#算法支持与规格)”内容。
>- 鲲鹏950处理器仅支持使用KAE2.0。

**软件包的获取与已验证环境<a name="section1796432494313"></a>**

**表 2** KAE软件包的获取与已验证环境<a id="KAE软件包的获取与已验证环境"></a>

|软件包类型|适配的OS|适配的OpenSSL版本|获取方式|
|--|--|--|--|
|源码包|<ul><li>openEuler 22.03 LTS SP1/SP2/SP3/SP4</li><li>openEuler 24.03 LTS SP1/SP2/SP3</li><li>EulerOS-V2.0 SP12</li><li>TencentOS 5.4</li><li>4.19内核（仅支持用户态使用）</li></ul>|<ul><li>OpenSSL 1.1.1x系列</li><li>OpenSSL 3.0.x系列</li><li>Tongsuo 8.4.0</li><li>BoringSSL</li></ul>|[KAE源码包下载链接](https://gitcode.com/boostkit/KAE)|
|预构建RPM包|openEuler 22.03 LTS SP1/SP2/SP3/SP4|OpenSSL 1.1.1x系列|在[KAE 发布网页](https://gitcode.com/boostkit/KAE/releases)中选择与操作系统和内核匹配的版本。|
|自行构建的RPM包|openEuler 22.03 LTS SP4（AArch64）|OpenSSL 1.1.1x Engine|[自行构建RPM包](#自行构建rpm包)|
|自行构建的RPM包|openEuler 24.03（AArch64）|OpenSSL 3.0.x Engine或Provider|[自行构建RPM包](#自行构建rpm包)|

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>- openEuler 22.03 LTS SP1仅支持KAE v2.0.3及以前版本。
>- KAE2.0在4.19内核下仅支持通过UADK、OpenSSL/Tongsuo/BoringSSL、Zlib、ZSTD、LZ4、Snappy、Gzip等用户态接口使用，不支持Linux内核crypto API中的加解密及压缩/解压缩接口、dm-crypt、SM4-XTS等内核态接口。
>- 历史版本软件包请通过[KAE 发布网页](https://gitcode.com/boostkit/KAE/releases)获取。

**其他要求<a name="section0733155717512"></a>**

- 远程SSH登录工具已经在本地安装。
- KAE安装权限：root账户。
- KAE使用权限：root账户与非root账户。

### 获取License

由于KAE是针对硬件的加速解决方案，因此安装KAE前请正确安装相应的License，License安装成功之后，操作系统才能识别到加速器设备。

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>- 鲲鹏服务器K系列硬件KAE加速引擎已默认开启，无需申请License。
>- 鲲鹏920新型号处理器在BIOS升级至21.23及更新版本的情况下，可实现免License使用KAE加速引擎。

1. License申请和安装操作，请根据实际场景选择对应版本的《[华为服务器iBMC许可证 使用指导书](https://support.huawei.com/enterprise/zh/management-software/ibmc-pid-8060757?category=operation-maintenance)》。

2. 安装成功后，通过**lspci**命令查看操作系统是否有加速器设备，如下所示。

    >![note](public_sys-resources/icon-note.gif) **说明：**
    >不同的操作系统**lspci**查到的加速器描述信息可能不同，除了通过关键字进行过滤，用户还可以查看是否存在HPRE/SEC/ZIP等具体型号加速器的sbdf号信息。

    1. 查看是否存在高性能RSA加速引擎HPRE。

        ```bash
        lspci | grep HPRE
        ```

        回显如下所示，说明HPRE存在。

        ```output
        79:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon HPRE Engine (rev 21)
        b9:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon HPRE Engine (rev 21)
        ```

    2. 查看是否存在安全加速引擎SEC。

        ```bash
        lspci | grep SEC
        ```

        回显如下信息，说明SEC存在。

        ```output
        76:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon SEC Engine (rev 21)
        b6:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon SEC Engine (rev 21)
        ```

    3. 查看是否存在压缩加速引擎ZIP。

        ```bash
        lspci | grep ZIP
        ```

        回显如下所示，说明ZIP存在。

        ```output
        75:00.0 Processing accelerators: Huawei Technologies Co., Ltd. HiSilicon ZIP Engine (rev 21)
        b5:00.0 Processing accelerators: Huawei Technologies Co., Ltd. HiSilicon ZIP Engine (rev 21)
        ```

    若执行以上命令后没有任何回显信息打印，说明操作系统中没有KAE加速器设备，请检查License是否安装成功。

### 安装OpenSSL/Tongsuo

OpenSSL 1.1.1x和Tongsuo 8.4.0使用Engine。OpenSSL 3.0.x既可使用Engine，也可通过Provider调用KAE。两种接口均在`kae2`分支中提供。

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>若需使用非系统自带的OpenSSL/Tongsuo，请在OpenSSL/Tongsuo安装步骤中指定安装路径，并在后续源码安装的“[6](#方式一源码安装)”步骤传入该路径。

**前提条件<a name="zh-cn_topic_0200576865_section17733210143520"></a>**

- 已安装与系统版本对应的kernel-devel。

    查询当前内核版本号。

    ```bash
    uname -r
    ```

- 已安装perl、bzip2。

    查询perl、bzip2的版本号。

    ```bash
    perl --version
    bzip2 --version
    ```

- 已安装GCC、make工具，不同GCC版本下呈现出的性能数据存在差异，推荐使用7.4.1及以上版本，make推荐使用3.82及以上版本。

    查询GCC、make的版本号。

    ```bash
    gcc --version
    make --version
    ```

- 已安装automake、autoconf、libtool相关软件。

    查询automake、autoconf、libtool的版本号。

    ```bash
    automake --version
    autoconf --version
    libtool --version
    ```

尚未安装的软件请自行通过对应系统的命令行工具（例如CentOS、EulerOS和openEuler使用Yum工具，SUSE使用zypper工具）进行安装。

**安装步骤<a name="section1426493710530"></a>**

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>执行`openssl version`确认版本。已有所选接口支持的版本和对应开发头文件时，可以跳过OpenSSL安装。

1. 使用SSH远程登录工具，将OpenSSL/Tongsuo源码包拷贝到自定义路径下。

    OpenSSL源码包下载：[1.1.1x系列](https://openssl-library.org/source/old/1.1.1/index.html)、[3.0.x系列](https://openssl-library.org/source/old/3.0/index.html)、[Tongsuo 8.4.0](https://github.com/Tongsuo-Project/Tongsuo/tags)。

    >![note](public_sys-resources/icon-note.gif) **说明：**
    >
    >Tongsuo通过**speed**命令调用自定义Engine时，在完成加解密任务后，无法释放相关资源，报段错误。该问题已在上游社区提[issue](https://github.com/Tongsuo-Project/Tongsuo/issues/688)，使用时需先合入补丁再编译。

2. 在下载好的OpenSSL/Tongsuo源码目录下，编译安装OpenSSL/Tongsuo。

    若安装的OpenSSL/Tongsuo和OS默认的OpenSSL版本不一致，建议指定到其他目录，如“/usr/local/ssl3\_0\_14”，以防止使用过程出现版本冲突。

    - 默认路径安装配置，默认路径为“/usr/local”。

        ```bash
        ./config
        ```

    - 指定路径安装配置。
        - OpenSSL

            ```bash
            ./config --prefix=/usr/local/ssl3_0
            ```

        - Tongsuo

            ```bash
            ./config --prefix=/opt/tongsuo
            ```

    >![note](public_sys-resources/icon-note.gif) **说明：**
    >
    >该步骤会根据编译平台及环境自动生成Makefile文件，可以通过“./config --prefix”指定安装路径，“-Wl,-rpath”参数指定OpenSSL运行时依赖libcrypto、libssl库的路径。

    ```bash
    make
    make install
    ```

**安装后检查<a name="section17265037195318"></a>**

- 设置PATH环境变量使**openssl**命令在全局范围使用。

    ```bash
    export PATH=/usr/local/bin:$PATH
    ```

- 查看OpenSSL版本信息。

    ```bash
    openssl version
    ```

    回显应与选用的版本一致。以下以OpenSSL 3.0.16为例。

    ```output
    OpenSSL 3.0.16 11 Feb 2025 (Library: OpenSSL 3.0.16 11 Feb 2025)
    ```

### 镜像方式部署

KAE提供基于openEuler 22.03 LTS SP3的预构建容器镜像，镜像内已包含KAE源码编译与测试所需的全部依赖，可通过容器镜像快速搭建编译环境。获取镜像有以下两种方式：

- 方式一：从华为云镜像仓库拉取预构建镜像（推荐）。
- 方式二：从Dockerfile构建镜像。

#### 方式一：拉取预构建镜像

1. 拉取镜像。

    ```bash
    docker pull swr.cn-north-4.myhuaweicloud.com/cloud_boostkit/openeuler22.03_lts_sp3:kae_26.3.0.02
    ```

2. 创建并启动容器。其中“/path/to/KAE”为宿主机上KAE源码目录，请根据实际路径替换。

    ```bash
    docker run -itd --name kae_container -v /path/to/KAE:/workspace swr.cn-north-4.myhuaweicloud.com/cloud_boostkit/openeuler22.03_lts_sp3:kae_26.3.0.02
    ```

3. 进入容器。

    ```bash
    docker exec -it kae_container bash
    ```

#### 方式二：从Dockerfile构建镜像

通过Dockerfile可快速构建镜像。[Dockerfile](../../.gitcode/dockerfiles/Dockerfile)位于代码仓的“.gitcode/dockerfiles”目录下，用户可根据实际需求修改Dockerfile中的路径参数。

1. 获取`kae2`分支的KAE源码，并进入仓库根目录。

    ```bash
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    cd KAE
    ```

2. 在源码根目录构建镜像。

    ```bash
    docker build -f .gitcode/dockerfiles/Dockerfile -t your_image_name:your_image_tag .
    ```

3. 创建并进入容器。

    ```bash
    docker run -itd --name kae_container -v /path/to/KAE:/workspace your_image_name:your_image_tag
    docker exec -it kae_container bash
    ```

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>- 镜像内已内置gcc、make、cmake、kernel-devel、libtool、numactl-devel、openssl-devel、lz4-devel、zstd-devel、libunwind-devel、chrpath等编译依赖（均安装于系统默认目录），并预置了位于/opt/gtest目录的Googletest 1.11.0源码。
>- 预构建镜像与Dockerfile均基于openEuler 22.03 LTS SP3制作。若需在源码安装支持的其他OS（请参见[KAE软件包的获取与已验证环境](#KAE软件包的获取与已验证环境)）上搭建编译环境，可自行制作镜像：将Dockerfile中FROM指令的基础镜像替换为目标OS的基础镜像，并根据目标OS的软件源调整依赖安装命令，随后按照本节步骤构建和使用镜像即可。
>- 镜像构建时已创建内核模块编译所需的内核版本软链接并执行ldconfig，进入容器后无需再安装依赖，可直接进行编译。
>- 镜像内未预置KAE源码，请通过-v参数将宿主机上的KAE源码目录挂载至容器的/workspace目录。
>- 进入容器后，请参考[方式一：源码安装](#方式一源码安装)章节完成编译与安装。

## 安装方式说明

KAE2.0为当前维护版本，支持源码安装和RPM包安装两种方式，安装前请根据实际使用操作系统选择合适的安装方式。

**表 1** KAE2.0支持的安装方式与操作系统说明<a id="KAE2.0支持的安装方式与操作系统说明"></a>

|安装方式|安装说明|当前支持系统|优缺点|
|--|--|--|--|
|源码安装|使用build.sh脚本进行安装。|<ul><li>openEuler 22.03 LTS SP1/SP2/SP3/SP4</li><li>openEuler 24.03 LTS SP1/SP2/SP3</li><li>EulerOS-V2.0 SP12</li><li>TencentOS 5.4</li><li>4.19内核（仅支持用户态使用）</li></ul>|优点：支持修改源码进行编译及安装。<br>缺点：操作复杂，需要做一些额外的配置。|
|预构建RPM安装|安装与目标操作系统和内核版本匹配的预构建RPM包。|<ul><li>openEuler 22.03 LTS SP1/SP2/SP3/SP4</li><li>EulerOS-V2.0 SP12</li></ul>|优点：安装后可以直接使用，不需要做编译及安装等操作。<br>缺点：支持范围有限，仅适用于指定的操作系统。|
|自行构建RPM安装|使用`kae2`分支源码[自行构建RPM包](#自行构建rpm包)。|以openEuler 22.03 LTS SP4和openEuler 24.03（AArch64）为例|需准备构建依赖。OpenSSL 3.0.x环境可分别安装Engine和Provider。|

## 方式一：源码安装

KAE2.0源码包中包含KAEKernelDriver内核驱动、UADK框架、KAEOpensslEngine、KAEOpensslProvider和KAEZlib、KAEZstd、KAELz4、KAESnappy模块，其中KAEKernelDriver内核驱动与UADK为必选项，其他模块按实际需求选择安装。若需要升级KAE版本，请先参考[卸载KAE](#卸载kae)章节卸载旧版本再进行新版本的安装。

**前提条件<a name="section14710172717351"></a>**

- 安装前系统环境已满足[环境要求](#环境要求)中的要求。
- 执行`openssl version`检查版本，按[安装OpenSSL/Tongsuo](#安装openssltongsuo)准备所选版本和配套开发头文件。
- 使用以下命令安装相关依赖。

    ```bash
    yum install -y make kernel-devel-`uname -r` libtool numactl-devel openssl-devel lz4-devel libzstd-devel chrpath cmake libunwind-devel patch
    ```

- 如果系统找不到UADK动态库，请在运行应用的终端设置库搜索路径。

    ```shell
    export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    ```

**安装步骤<a name="section1415911025615"></a>**

>![note](public_sys-resources/icon-note.gif) **说明：**
>
>以下回显中的库版本号仅为示例，请以实际安装版本为准。执行`ldd`命令时，请使用安装目录中的实际库文件名。

1. 使用远程登录工具，以root账号进入Linux操作系统命令行界面。
2. 获取本仓库`kae2`分支的源码，进入源码根目录。已下载源码时直接在该目录设置`KAE_PATH`。以下以主仓地址为例，使用个人仓库时将地址换成当前仓库的HTTPS克隆地址。

    ```shell
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    cd KAE
    ```

    确认目录中包含`KAEOpensslEngine`和`KAEOpensslProvider`，记录源码目录。

    ```shell
    KAE_PATH="$PWD"
    ```

    若使用OpenSSL 1.1.1x，可执行`bash build.sh all`一次安装驱动、UADK、Engine和默认压缩组件，随后直接执行安装后检查。使用OpenSSL 3.0.x或只安装指定组件时，请继续以下步骤。

3. （可选）使用独立安装的OpenSSL时，将其`bin`加入`PATH`，并使用同一安装目录下的动态库。<a name="openssl_install_path"></a>

    将下方命令中的`/path/to/openssl`替换为目标OpenSSL的安装目录。如果目标版本已在`PATH`中，执行以下命令查看可执行文件的实际路径。

    ```shell
    readlink -f "$(command -v openssl)"
    ```

    去掉回显末尾的`/bin/openssl`即可得到安装目录。以下回显对应的安装目录为`/usr/local/ssl3_0`。

    ```output
    /usr/local/ssl3_0/bin/openssl
    ```

    如果目标版本尚未加入`PATH`，使用安装OpenSSL时通过`./config --prefix`指定的目录。

    ```shell
    export PATH=/path/to/openssl/bin:$PATH
    export LD_LIBRARY_PATH=/path/to/openssl/lib:/path/to/openssl/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    ```

4. 安装内核驱动。若已安装可用的驱动和UADK，可直接执行步骤6。
    1. 进入KAE源码包目录中，执行安装脚本。

        ```bash
        cd $KAE_PATH
        sh build.sh driver
        ```

        加速器驱动编译生成uacce.ko、hisi\_qm.ko、hisi\_sec2.ko、hisi\_hpre.ko、hisi\_zip.ko，安装路径为：“/lib/modules/\`uname -r\`/extra”。

    2. 查看驱动是否安装成功。

        - 查看“/sys/class/uacce”目录下是否存在加速引擎文件系统。

            ```bash
            ll /sys/class/uacce/
            ```

            回显信息如下所示，表示驱动安装成功。

            ```output
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec2-0
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec2-1
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-4 -> ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-4
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-5 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-5
            ```

        - 通过**lsmod**查看驱动安装情况来判断驱动是否安装成功。

            ```bash
            lsmod | grep hisi_qm
            ```

            回显信息如下所示，表示驱动安装成功。

            ```output
            hisi_qm               262144  3 hisi_sec2,hisi_zip,hisi_hpre
            uacce                 262144  1 hisi_qm
            ```

        >![note](public_sys-resources/icon-note.gif) **说明：**
        >
        >- 若安装驱动或重启设备后查询不到设备文件，可能是操作系统自带加速驱动导致，可以卸载驱动后重新加载；或在启动脚本rc.local中加上重新加载驱动命令，以确保重启设备后能正常加载加速器驱动。
        >- 以下命令以hisi\_sec2为例重新加载：
        >
        > ```bash
        > rmmod hisi_sec2
        > modprobe hisi_sec2
        > ```
        >
        >- 鲲鹏920服务器上，如果执行**sh build.sh cleanup**后重新安装仍旧找不到设备文件，请确保License安装成功，若无License也会导致驱动安装失败，关于License请参考[获取License](#获取license)。
        >- KAE2.0版本安装驱动会默认将加解密及解压缩驱动一起安装，若不需要可手动卸载不需要的驱动文件。

5. 安装UADK框架。
    1. 执行安装UADK框架的脚本命令。

        ```bash
        sh build.sh uadk
        ```

        UADK框架中包含了用户态驱动，用户态驱动动态库文件为libwd.so、libwd\_crypto.so等。UADK默认安装路径为“/usr/include/uadk”，动态库文件在“/usr/local/lib”下。

        >![note](public_sys-resources/icon-note.gif) **说明：**
        >
        >若执行安装UADK命令后失败，提示缺少头文件，则安装相关依赖包后重新执行安装命令即可。

    2. 查看UADK框架是否安装成功。

        ```bash
        ll /usr/local/lib/libwd*
        ```

        回显信息如下，表示安装成功。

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

6. 选择并安装加解密模块。下表中的命令均在源码根目录执行。使用系统OpenSSL时，脚本默认选择`PATH`中的`openssl`。若只需要加解密功能，完成步骤7后可直接进行[安装后测试](#安装后测试)。

    |加解密接口|编译安装命令|安装位置|
    |---|---|---|
    |OpenSSL 1.1.1x Engine|`bash build.sh engine`|`/usr/local/lib/engines-1.1/kae.so`|
    |OpenSSL 3.0.x Engine|`bash build.sh engine3`|`/usr/local/lib/engines-3.0/kae.so`|
    |OpenSSL 3.0.x Provider|`bash build.sh ossl_provider`|`/usr/local/lib/provider/kae_provider.so`|
    |Tongsuo 8.4.0 Engine|`bash build.sh engine3_tongsuo /opt/tongsuo`|`/usr/local/tongsuo/lib/engines-3.0/kae.so`|

    对于独立安装的OpenSSL，在命令末尾指定[步骤3](#openssl_install_path)查到的安装目录。以下命令按需选择一条，`/path/to/openssl`为安装目录。Tongsuo示例中的`/opt/tongsuo`也需按实际路径替换。

    ```shell
    bash build.sh engine /path/to/openssl
    bash build.sh engine3 /path/to/openssl
    bash build.sh ossl_provider /path/to/openssl
    ```

    Engine和Provider可分别编译安装，编译产物依次为`KAEOpensslEngine/src/.libs/kae.so`和`KAEOpensslProvider/src/.libs/kae_provider.so`。两者使用不同的安装目录，编译其中一个模块无需先编译另一个。

7. 使用编译时选定的OpenSSL检查模块能否加载。在运行应用或测速的终端设置对应的环境变量。

    - Engine通过`OPENSSL_ENGINES`查找`kae.so`。以下以OpenSSL 3.0.x为例。若使用OpenSSL 1.1.1x，目录改为`/usr/local/lib/engines-1.1`。若使用Tongsuo，目录改为`/usr/local/tongsuo/lib/engines-3.0`。

        ```shell
        export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
        openssl engine -t kae
        ```

        回显包含`[ available ]`表示Engine可用。

    - Provider通过`OPENSSL_MODULES`查找`kae_provider.so`。执行`openssl version -m`查看OpenSSL的默认模块目录。如果实际安装目录与默认目录不同，请指定模块所在目录。

        ```shell
        export OPENSSL_MODULES=/usr/local/lib/provider
        openssl list -provider kae_provider -providers
        ```

        列表中`kae_provider`的状态为`active`表示Provider已加载。硬件队列检查方法请参见[安装后测试](#安装后测试)。

8. 编译安装KAEZlib加速库。

    >![note](./public_sys-resources/icon-note.gif) **说明**
    >在完成KAEZlib加速库的安装后，可以结合自身需求进行KAEGzip解压缩工具的编译安装，该解压缩工具集成了KAE硬加速接口，使用户能够更加便捷地使用鲲鹏硬加速模块进行文件的压缩和解压操作。

    1. 编译安装。

        ```bash
        sh build.sh zlib
        ```

        zlib加速库安装在“/usr/local/kaezip”。

    2. 查看zlib加速压缩库是否安装成功。

        ```bash
        ll /usr/local/kaezip/lib/
        ```

        回显信息如下所示，表示安装成功。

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

    3. <a name="li20414340916"></a>编译安装KAEGzip解压缩工具。

        ```bash
        sh build.sh gzip
        ```

        工具安装在“/usr/local/kaegzip”。

    4. <a name="li5793114715813"></a>查看KAEGzip解压缩工具是否安装成功。

        ```bash
        ldd /usr/local/kaegzip/gzip
        ```

        回显信息如下所示，表示安装成功。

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

9. 编译安装KAEZstd加速库。
    1. 编译安装。

        ```bash
        sh build.sh zstd
        ```

        KAEZstd加速库安装在“/usr/local/kaezstd”。

    2. 查看是否安装成功。

        ```bash
        ll /usr/local/kaezstd/lib/
        ```

        回显信息如下所示，表示安装成功。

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

10. 编译安装KAELz4加速库。
    1. 编译安装。

        ```bash
        sh build.sh lz4
        ```

        KAELz4加速库安装在“/usr/local/kaelz4”。

    2. 查看是否安装成功。

        ```bash
        ll /usr/local/kaelz4/lib/
        ```

        回显信息如下所示，表示安装成功。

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

11. 编译安装KAESnappy加速库。
    1. 编译安装。

        ```bash
        sh build.sh snappy
        ```

        KAESnappy加速库安装在“/usr/local/kaesnappy”。

    2. 查看是否安装成功。

        ```bash
        ll /usr/local/kaesnappy/lib/
        ```

        回显信息如下所示，表示安装成功。

        ```output
        -rwxr-xr-x 1 root root 142918 Oct 24 14:26 libkaesnappy.a
        lrwxrwxrwx 1 root root     46 Oct 24 14:26 libkaesnappy.so -> /usr/local/kaesnappy/lib/libkaesnappy.so.2.0.4
        lrwxrwxrwx 1 root root     46 Oct 24 14:26 libkaesnappy.so.0 -> /usr/local/kaesnappy/lib/libkaesnappy.so.2.0.4
        -rwxr-xr-x 1 root root  77472 Oct 24 14:26 libkaesnappy.so.2.0.4
        lrwxrwxrwx 1 root root     14 Oct 24 14:27 libsnappy.so -> libsnappy.so.1
        lrwxrwxrwx 1 root root     19 Oct 24 14:27 libsnappy.so.1 -> libsnappy.so.1.1.10
        -rwxr-xr-x 1 root root  78568 Oct 24 14:27 libsnappy.so.1.1.10
        ```

**安装后检查<a name="section196217415295"></a>**

1. 运行[安装后测试](#安装后测试)中的AES和RSA命令，分别检查SEC和HPRE硬件队列。

2. 查看KAEZlib库加速引擎是否生效。通过**ldd**命令查看KAEZlib加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaezip/lib/libz.so.1.2.11
    ```

    如果有如下返回信息，说明KAEZlib加速库安装成功。同样的，用户的进程也可以通过**ldd**命令查看是否使用libwd库。

    ```output
     linux-vdso.so.1 (0x0000ffffa631d000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffa6110000)
     libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffffa60df000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffffa607e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffffa605d000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffffa62e0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffffa6038000)
    ```

3. 查看KAEZstd库加速引擎是否生效。通过**ldd**命令查看KAEZstd加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaezstd/lib/libkaezstd.so
    ```

    如果有如下返回信息，说明KAEZstd加速库安装成功。

    ```output
        linux-vdso.so.1 (0x0000ffff89774000)
        libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff896b5000)
        libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff89684000)
        libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff894d5000)
        /lib/ld-linux-aarch64.so.1 (0x0000ffff89737000)
        libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff894b0000)
    ```

4. 查看KAELz4库加速引擎是否生效。通过**ldd**命令查看KAELz4加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaelz4/lib/libkaelz4.so
    ```

    如果有如下返回信息，说明KAELz4加速库安装成功。

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

5. 查看KAESnappy库加速引擎是否生效。通过**ldd**命令查看KAESnappy加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaesnappy/lib/libkaesnappy.so
    ```

    如果有如下返回信息，说明KAESnappy加速库安装成功。

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

## 方式二：RPM包安装

`kae-driver`提供公共驱动和UADK。按应用接口安装`kae-openssl`（Engine）或`kae-provider`（Provider），压缩功能使用`kae-zip`。升级前请先[卸载旧版本](#卸载kae)。

- 使用预构建包时，在[KAE 发布网页](https://gitcode.com/boostkit/KAE/releases)中核对发布版本、操作系统和内核。将同一版本的RPM包放在单独的目录中，直接参见[安装OpenSSL 1.1.1x Engine](#安装openssl-111x-engine)。
- 没有匹配的预构建包或需要Provider时，请按以下步骤自行构建。构建和安装示例均使用root账号。

### 自行构建RPM包

构建脚本根据`kernel-devel`的版本选择`scripts/specFile`下的规格文件。以下以AArch64架构的openEuler为例。请在与目标机器操作系统、内核版本和OpenSSL版本一致的环境中构建。

|操作系统示例|内核版本|规格文件|加解密模块|
|---|---|---|---|
|openEuler 22.03 LTS SP4|5.10.x|`kae.spec`|OpenSSL 1.1.1x Engine|
|openEuler 24.03 LTS|6.6.x或6.8.x|`kae_openeuler2403.spec`|OpenSSL 3.0.x Engine和Provider|

1. 安装`rpm-build`（提供`rpmbuild`命令）及两个规格文件的构建依赖。以下示例为当前运行的内核打包。

    ```shell
    yum install -y git rpm-build gcc gcc-c++ make cmake "kernel-devel-$(uname -r)" \
        libtool autoconf automake pkgconfig patch numactl-devel openssl openssl-devel chrpath lz4-devel
    ```

2. 核对内核和OpenSSL版本。若安装了多个`kernel-devel`，构建脚本使用查询结果中的第一个，请确认它与目标内核匹配。构建OpenSSL 3加解密模块时，`openssl version`和`pkg-config --modversion libcrypto`的输出都应为3.0.x。

    ```shell
    uname -r
    rpm -q kernel-devel
    openssl version
    pkg-config --modversion libcrypto
    ```

3. 获取`kae2`分支源码，在源码根目录打包，查看本次生成的文件名。已有源码时，直接进入源码根目录执行打包和查询命令。

    ```shell
    git clone -b kae2 https://gitcode.com/boostkit/KAE.git
    cd KAE
    bash build.sh rpmpack
    ls -1 kae_build/kae-*.aarch64.rpm
    ```

    包版本取自源码根目录的`VERSION`，发行号取自规格文件的`Release`。例如，版本为`2.2.0`、发行号为`1`时，使用`kae.spec`生成的子包如下。

    ```output
    kae_build/kae-driver-2.2.0-1.aarch64.rpm
    kae_build/kae-openssl-2.2.0-1.aarch64.rpm
    kae_build/kae-zip-2.2.0-1.aarch64.rpm
    ```

    使用`kae_openeuler2403.spec`还会生成`kae-provider-2.2.0-1.aarch64.rpm`。

4. 进入本次构建的RPM目录，再按需[安装OpenSSL 1.1.1x Engine](#安装openssl-111x-engine)或[安装OpenSSL 3加解密模块](#安装openssl-3加解密模块)。后续命令中的`*`匹配实际版本号和发行号。

    ```shell
    cd kae_build
    ```

    若`kae_build/`中有多次构建的产物，请在构建日志中查找`RPM build tree and packages`，改用该行所示目录下的`RPMS/aarch64/`子目录，确保每个包名只匹配一个文件。

### 核对驱动包的内核版本

在目标机上进入RPM包所在目录，确认目录中只有一个`kae-driver`包。第一条命令显示当前运行内核的驱动安装目录，第二条命令列出驱动包中各内核模块的安装路径。

```shell
echo "/lib/modules/$(uname -r)/extra/"
rpm -qpl ./kae-driver-*.aarch64.rpm | grep '\.ko$'
```

所有`.ko`文件都应位于第一条命令显示的目录下。若查询失败、未列出`.ko`文件或目录不一致，请停止安装，重新选择或构建与目标机运行内核匹配的驱动包。

### 安装OpenSSL 1.1.1x Engine

以下命令适用于预构建包和自行构建的包。安装和检查回显以历史版本`v2.0.1`的预构建包为例。自行构建时，以`kae_build/`中本次生成的版本为准。

**前提条件<a name="section9968616173616"></a>**

- 执行`openssl version`，确认系统使用OpenSSL 1.1.1x。安装方法请参见[安装OpenSSL/Tongsuo](#安装openssltongsuo)。
- 设置OpenSSL环境变量“OPENSSL\_ENGINES”为KAE动态库所在目录，使OpenSSL能够识别到KAE硬件加速引擎。

    ```bash
    export OPENSSL_ENGINES=/usr/local/lib/engines-1.1
    ```

- 设置LD\_LIBRARY\_PATH环境变量，使KAE能够识别到UADK驱动动态库。

    ```bash
    export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    ```

**安装步骤<a name="section954494455617"></a>**

1. 使用root账号进入预构建包的存放目录或[自行构建RPM包](#自行构建rpm包)时选定的RPM目录。
2. 确认每个待安装的子包只有一个文件，且版本号和发行号一致。

    ```shell
    ls -1 kae-*.aarch64.rpm
    ```

3. [核对驱动包的内核版本](#核对驱动包的内核版本)，确认匹配后安装`kae-driver`。

    ```shell
    rpm -ivh ./kae-driver-*.aarch64.rpm
    ```

    回显结果如下即表明安装成功。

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

    >![note](public_sys-resources/icon-note.gif) **说明：**
    >若安装驱动或重启设备后查询不到设备文件，可能是操作系统自带加速驱动导致，可以卸载驱动后重新加载；或在启动脚本rc.local中加上重新加载驱动命令，以确保重启设备后能正常加载加速器驱动。以下命令以hisi\_sec2为例重新加载：
    >
    >```bash
    >rmmod hisi_sec2
    >modprobe hisi_sec2
    >```

4. 安装引擎库软件RPM包kae-openssl。

    ```shell
    rpm -ivh ./kae-openssl-*.aarch64.rpm
    ```

    回显结果如下即表明安装成功。

    ```output
    Verifying...                          ################################# [100%]
    Preparing...                          ################################# [100%]
    Updating / installing...
       1:kae-openssl-2.0.1-1              ################################# [100%]
    installing openssl engine...
    ```

5. 如需压缩功能，安装`kae-zip`。仅使用Engine时可跳过本步骤及后续压缩组件检查。

    ```shell
    rpm -ivh ./kae-zip-*.aarch64.rpm
    ```

    回显结果如下即表明安装成功。

    ```output
    Verifying...                          ################################# [100%]
    Preparing...                          ################################# [100%]
    installing pre zip...
    Updating / installing...
       1:kae-zip-2.0.1-1                  ################################# [100%]
    installing post zip...
    ```

6. 查看相关软件是否已正常安装到系统内。

    >![note](public_sys-resources/icon-note.gif) **说明：**
    >
    >以下回显中的库版本号仅为示例，请以实际安装版本为准。执行`ldd`命令时，请使用安装目录中的实际库文件名。

    1. 查看驱动是否安装成功。
        - 查看“/sys/class/uacce”目录下是否存在加速引擎文件系统。

            ```bash
            ll /sys/class/uacce/
            ```

            回显信息如下所示，表示驱动安装成功。

            ```output
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec2-0
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_sec2-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec2-1
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-4 -> ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-4
            lrwxrwxrwx. 1 root root 0 Aug 22 17:14 hisi_zip-5 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-5
            ```

        - 通过**lsmod**查看驱动安装情况来判断驱动是否安装成功。

            ```bash
            lsmod | grep uacce
            ```

            回显信息如下所示，表示驱动安装成功。

            ```output
            uacce                  32768  3 hisi_sec2,hisi_qm,hisi_zip
            ```

    2. 查看UADK框架是否安装成功。

        ```bash
        ll /usr/local/lib/libwd*
        ```

        回显信息如下，表示安装成功。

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

    3. 查看KAE硬件加速引擎是否安装成功。

        ```bash
         ll /usr/local/lib/engines-1.1
        ```

        回显信息如下，表示安装成功。

        ```output
        total 5644
        -rw-r--r--. 1 root root 3846524 Aug 22 17:28 kae.a
        -rwxr-xr-x. 1 root root     995 Aug 22 17:28 kae.la
        lrwxrwxrwx. 1 root root      12 Aug 22 17:28 kae.so -> kae.so.2.0.0
        lrwxrwxrwx. 1 root root      12 Aug 22 17:28 kae.so.2 -> kae.so.2.0.0
        -rwxr-xr-x. 1 root root 1967736 Aug 22 17:28 kae.so.2.0.0
        ```

    4. 查看KAEZip解压缩模块是否安装成功。

        ```bash
        ll /usr/local/kaezip/lib
        ```

        回显信息如下，表示安装成功。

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

**安装后检查<a name="section13545944105612"></a>**

1. 查看已安装的KAE RPM包。未安装压缩组件时，从命令中去掉`kae-zip`。

    ```shell
    rpm -q kae-driver kae-openssl kae-zip
    ```

    显示以下格式内容说明安装成功。

    ```output
    kae-openssl-2.0.1-1.aarch64
    kae-driver-2.0.1-1.aarch64
    kae-zip-2.0.1-1.aarch64
    ```

2. 查看虚拟文件系统下对应的加速器设备。

    ```bash
    ls -al /sys/class/uacce/
    ```

    回显结果如下。

    ```output
    total 0
    lrwxrwxrwx. 1 root root 0 Nov 14 03:45 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
    lrwxrwxrwx. 1 root root 0 Nov 14 03:45 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
    lrwxrwxrwx. 1 root root 0 Nov 14 08:39 hisi_sec-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec-0
    lrwxrwxrwx. 1 root root 0 Nov 14 08:39 hisi_sec-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec-1
    lrwxrwxrwx.  1 root root 0 Dec  5 18:59 hisi_zip-4 -> ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-4
    lrwxrwxrwx.  1 root root 0 Dec  5 18:59 hisi_zip-5 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-5
    ```

3. 使用`openssl speed -engine kae rsa2048`验证OpenSSL 1.1.1x Engine RPM包，并在运行期间查看HPRE队列。

    ```shell
    watch -n 0.1 cat /sys/class/uacce/hisi_hpre-*/available_instances
    ```

4. 查看KAEZip库加速引擎是否生效。通过**ldd**命令查看KAEZip加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaezip/lib/libz.so.1.2.11
    ```

    如果有如下返回信息，说明KAEZlib加速库安装成功。同样的，用户的进程也可以通过**ldd**命令查看是否使用libwd库。

    ```output
    linux-vdso.so.1 (0x0000ffffa631d000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffffa6110000)
     libkaezip.so => /usr/local/kaezip/lib/libkaezip.so (0x0000ffffa60df000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffffa607e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffffa605d000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffffa62e0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffffa6038000)
    ```

5. 查看KAEZstd库加速引擎是否生效。通过**ldd**命令查看KAEZstd加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaezstd/lib/libkaezstd.so
    ```

    如果有如下返回信息，说明KAEZstd加速库安装成功。

    ```output
            linux-vdso.so.1 (0x0000ffff89774000)
            libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff896b5000)
            libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff89684000)
            libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff894d5000)
            /lib/ld-linux-aarch64.so.1 (0x0000ffff89737000)
            libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff894b0000)
    ```

6. 查看KAELz4库加速引擎是否生效。通过**ldd**命令查看KAELz4加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaelz4/lib/libkaelz4.so
    ```

    如果有如下返回信息，说明KAELz4加速库安装成功。

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

7. 查看KAESnappy库加速引擎是否生效。通过**ldd**命令查看KAESnappy加速库是否链接到libwd库。

    ```bash
    ldd /usr/local/kaesnappy/lib/libkaesnappy.so
    ```

    如果有如下返回信息，说明KAESnappy加速库安装成功。

    ```output
     linux-vdso.so.1 (0x0000ffff84add000)
     libwd.so.2 => /usr/local/lib/libwd.so.2 (0x0000ffff84a0e000)
     libwd_comp.so.2 => /usr/local/lib/libwd_comp.so.2 (0x0000ffff849dd000)
     libc.so.6 => /usr/lib64/libc.so.6 (0x0000ffff8482e000)
     /lib/ld-linux-aarch64.so.1 (0x0000ffff84aa0000)
     libnuma.so.1 => /usr/lib64/libnuma.so.1 (0x0000ffff84809000)
    ```

### 安装OpenSSL 3加解密模块

1. 按[自行构建RPM包](#自行构建rpm包)中的步骤在openEuler 24.03上构建并进入本次生成的RPM目录。[核对驱动包的内核版本](#核对驱动包的内核版本)，确认匹配后检查两个加解密包的内容。

    ```shell
    rpm -qpl ./kae-openssl-*.aarch64.rpm
    rpm -qpl ./kae-provider-*.aarch64.rpm
    ```

    Engine包应包含`/usr/local/lib/engines-3.0/kae.so`，Provider包应包含`/usr/local/lib/provider/kae_provider.so`。

2. 选择一种安装方式并验证。两种模块都使用`kae-driver`，按需安装其中一个模块即可。以下示例使用系统OpenSSL。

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

    如果加载时找不到UADK动态库，执行`export LD_LIBRARY_PATH=/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}`后重试。

## 安装后测试

### KAE加解密库测试

#### 功能测试

Engine使用`openssl engine -t -c kae`检查是否可用以及已注册的算法。请按[源码安装](#方式一源码安装)步骤7设置`OPENSSL_ENGINES`。

Provider使用以下脚本进行功能测试。在源码根目录执行。将`OPENSSL_PREFIX`设为编译Provider时所用OpenSSL的安装目录。例如，使用`/usr/bin/openssl`时填写`/usr`。查找方法请参见[设置OpenSSL环境变量](#openssl_install_path)。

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

脚本覆盖Cipher和Digest流式接口、RSA和SM2/DH兼容性、Provider加载生命周期和并发场景。

#### 性能测试

请使用编译模块时选定的OpenSSL。硬件测试需要当前账号具有对应设备的访问权限。以下以OpenSSL 3.0.x为例，两组命令按需选择。

**Engine**

OpenSSL 1.1.1x请将目录改为`/usr/local/lib/engines-1.1`。Tongsuo请使用其配套的命令行工具和Engine目录。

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

在默认库上下文中加载KAE Provider时，模块会加载`default`并优先选择KAE实现。以上命令无需再指定`-provider default`。若要测软件基线，在未自动加载KAE的环境中运行`openssl speed -evp aes-256-cbc`或`openssl speed rsa2048`。

**其他测试示例**

|测试项目|Engine|Provider|
|---|---|---|
|异步RSA|`openssl speed -engine kae -async_jobs 36 rsa2048`|`openssl speed -provider kae_provider -async_jobs 36 rsa2048`|
|SM4-CBC|`openssl speed -engine kae -evp sm4-cbc`|`openssl speed -provider kae_provider -evp sm4-cbc`|
|SM3|`openssl speed -engine kae -evp sm3`|`openssl speed -provider kae_provider -evp sm3`|
|异步AES-CBC|`openssl speed -engine kae -async_jobs 4 -evp aes-128-cbc`|`openssl speed -provider kae_provider -async_jobs 4 -evp aes-128-cbc`|

在另一个终端按算法选择一条命令观察队列。AES、SM4、SM3和MD5查看SEC设备，RSA、SM2和DH查看HPRE设备。

```shell
watch -n 0.1 cat /sys/class/uacce/hisi_sec2-*/available_instances
watch -n 0.1 cat /sys/class/uacce/hisi_hpre-*/available_instances
```

测试期间可用队列数减少，表示该硬件设备参与了计算。

### KAEZlib压缩库测试

用户安装KAEZlib后，可以通过本节提供的操作步骤测试压缩库功能和性能。

>![note](./public_sys-resources/icon-note.gif) **说明**
>测试步骤需要在源码目录下操作。若KAE是通过RPM包方式安装，则在执行测试之前需要下载并解压KAE源码。

1. 进入测试目录。

    ```bash
    cd $KAE_PATH/KAEZlib/test/gtest/
    ```

2. 测试KAEZlib加速库功能。

    ```bash
    sh build.sh
    ./kaezlibtest --gtest_filter=*Case*
    ```

    显示结果如下，SmallCase与LargeCase两个用例的执行结果均为**passed**，表明KAEZlib加速库功能正常。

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

3. 测试性能。
    1. 进入性能测试目录。

        ```bash
        cd $KAE_PATH/KAEZlib/test/perftest
        ```

    2. 编译性能测试工具。

       ```bash
       make
       ```

    3. 生成解压缩性能测试的输入文件。

        ```bash
        ./zip_perf -f ../../../scripts/compressTestDataset/itemdata -o itemdata.zlib -m 1 -n 1
        ```

    4. 测试压缩性能。

        - 使用zip测试压缩性能

            ```bash
            ./zip_perf -m 8 -l 10240 -n 1000
            ```

            显示结果如下。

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

        - 使用KAEZip测试压缩性能

            ```bash
            ./kaezip_perf -m 8 -l 10240 -n 1000
            ```

            显示结果如下。

            ```output
            kaezip perf parameter: multi process 8, stream length: 10240(KB), loop times: 1000
            kaezip compress perf result:
                 time used: 10631524 us, speed = 7.348 GB/s
            ```

        可以看到压缩速度从0.305GB/s提升到了7.348GB/s。

    5. 测试解压缩性能。

        - 使用zip测试解压缩性能

            ```bash
            ./zip_perf -d -m 8 -f itemdata.zlib -n 1000
            ```

            显示结果如下。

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

        - 使用KAEZip测试解压缩性能

            ```bash
            ./kaezip_perf -d -m 8 -f itemdata.zlib -n 1000
            ```

            显示结果如下。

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

        可以看到解压缩速度从1.482GB/s提升到了9.422GB/s。

4. 若安装了KAEGzip解压缩工具，可通过下列步骤进行功能及性能验证。

    1. 获取帮助信息。

        ```bash
        /usr/local/kaegzip/gzip -h
        ```

    2. 功能测试。

        1. 使用KAEGzip压缩工具压缩itemdata文件，itemdata文件会被压缩为itemdata.gz文件，同时保留源文件itemdata。

            ```bash
            /usr/local/kaegzip/gzip -k itemdata
            ```

        2. 将源文件itemdata重命名为itemdata.orig。

            ```bash
            mv itemdata itemdata.orig
            ```

        3. 使用KAEGzip压缩工具解压缩itemdata.gz文件。

            ```bash
            /usr/local/kaegzip/gzip -d itemdata.gz 
            ```

        4. 比较使用KAEGzip压缩工具解压缩后的文件和源文件itemdata.orig。

            ```bash
            diff itemdata itemdata.orig 
            ```

        若没有任何回显信息返回，则表示KAEGzip工具能正确地完成文件的压缩解压。

    3. 测试压缩性能。

        - 使用Gzip工具

            ```bash
            time gzip itemdata
            ```

            回显示例如下。

            ```output
            real 0m0.348s
            user 0m0.343s
            sys 0m0.004s
            ```

        - 使用KAEGzip工具

            ```bash
            time /usr/local/kaegzip/gzip itemdata
            ```

            回显示例如下。

            ```output
            real 0m0.016s
            user 0m0.005s
            sys 0m0.010s
            ```

        可以看到相较于系统自带的Gzip工具，KAEGzip工具的压缩耗时均明显减少。

    4. 测试解压缩性能。

        - 使用Gzip工具

            ```bash
            time gzip -d itemdata.gz 
            ```

            回显示例如下。

            ```output
            real 0m0.038s
            user 0m0.031s
            sys 0m0.008s
            ```

        - 使用KAEGzip工具

            ```bash
            time /usr/local/kaegzip/gzip -d itemdata.gz
            ```

        - 回显示例如下。

            ```output
            real 0m0.017s
            user 0m0.004s
            sys 0m0.012s
            ```

        可以看到相较于系统自带的Gzip工具，KAEGzip工具的解压耗时均明显减少。

5. 关于异步接口的使用及测试，参考KAEZlib目录的[README](../../KAEZlib/README.md)。

### KAEZstd压缩库测试

用户安装KAEZstd库后，可以通过本节提供的操作步骤测试KAEZstd压缩库功能和性能。

1. 测试ZSTD压缩库功能。

    ```bash
    cd $KAE_PATH/KAEZstd/test/gtest
    mkdir build && cd build
    cmake ..
    make
    ./zstd_functest
    ```

2. 测试性能。
    - 使用系统自带ZSTD压缩库进行测试。

        ```bash
        zstd -b3 $KAE_PATH/scripts/compressTestDataset/itemdata
        ```

        显示结果如下。

        ```output
        3#itemdata   :  7316868   ->  1977124 (x3.701),  201.7 MB/s, 845.0 MB/s
        ```

    - 使用KAEZstd压缩库进行测试。

        ```bash
        /usr/local/kaezstd/bin/zstd -b3 $KAE_PATH/scripts/compressTestDataset/itemdata
        ```

        显示结果如下。

        ```output
        3#itemdata   :  7316868   ->  2158294 (x3.390), 438.5 MB/s, 1233.2 MB/s
        ```

        可以看到压缩速度从201.7MB/s提升到了438.5MB/s，压缩性能明显提升。

### KAELz4压缩库测试

用户安装KAELz4库后，可以通过本节提供的操作步骤测试KAELz4压缩库功能和性能。

**同步测试<a name="section371134572320"></a>**

用户安装KAELz4库后，基于“$KAE_PATH/KAELz4/open\_source/lz4-1.9.4/test”内开源压缩算法的测试脚本以及kunpeng-lzbench测试工具，测试KAELz4压缩库同步功能和性能。

1. 从Gitee的[lzbench](https://gitee.com/kunpeng_compute/lzbench)仓获取lzbench源码，并在源码路径下使用make命令编译生成二进制工具。

2. 测试LZ4压缩库功能。

    ```bash
    cd $KAE_PATH/KAELz4/open_source/lz4-1.9.4/tests
    make
    ./fullbench datagen
    ```

3. 测试性能。
    1. 进入lzbench源码路径，查看测试工具所使用的算法库。

        ```bash
        ldd lzbench
        ```

        回显如下内容，表示使用的是开源Lz4算法库。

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

    2. 调用开源Lz4算法库测试解压缩性能，测试文件位于“$KAE_PATH/scripts/compressTestDataset”路径下。

        ```bash
        taskset -c 1 ./lzbench -relz4 -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        显示结果如下。

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26722 MB/s 27211 MB/s   102760022    102760022 100.00 8 files
        lz4 1.9.4                 472 MB/s  2900 MB/s   102760022     61462487  59.81 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

    3. 设置环境变量LD\_LIBRARY\_PATH启用KAELz4加速库，查看测试工具所使用的算法库。

        ```bash
        export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
        ldd lzbench
        ```

        回显如下内容，表示使用的是KAELz4算法库。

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

    4. 调用KAELz4库测试解压缩性能。

        ```bash
        taskset -c 1 ./lzbench -relz4 -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        显示结果如下。

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26929 MB/s 26177 MB/s   102760022    102760022 100.00 8 files
        lz4 1.9.4                 840 MB/s  3030 MB/s   102760022     58783964  57.21 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

4. 测试压缩带宽。
    1. 设置环境变量LD\_LIBRARY\_PATH并启用LZ4加速库。

        ```bash
        export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
        ```

    2. 在“$KAE_PATH/KAELz4/test/perftest”目录下编译带宽测试工具。

        ```bash
        cd $KAE_PATH/KAELz4/test/perftest
        make
        ```

    3. 使用LZ4加速库测试压缩带宽。

        ```bash
        ./kaelz4_perf -m 80 -b 32 -l 640000
        ```

        显示结果如下。

        ```output
        kaelz4 perf parameter: multi process 64, stream length: 640000(KB), block size: 32(KB), compress level: 1, compress function: 0, loop times: 1, g_threadnum: 15, core sequence: 0 ~ 63
        kaelz4 compress perf result:
             time used: 82891615 us, speed = 7.069 GB/s
        ```

**异步测试<a name="section3413841245"></a>**

用户安装KAELz4库后，基于“$KAE_PATH/scripts/perftest/kzip”内的测试脚本，测试KAELz4压缩库异步功能和性能。

1. 测试KAELz4压缩库异步接口的功能。

    ```bash
    cd $KAE_PATH/scripts/perftest/kzip
    sh scripts/runFunc.sh
    ```

2. 开启驱动fast模式，设置特定有效压缩窗长以达到最大性能。

    ```bash
    rmmod hisi_zip  
    modprobe hisi_zip perf_mode=1 uacce_mode=2 pf_q_num=256
    export KAE_LZ4_WINTYPE=8 
    export KAE_LZ4_COMP_TYPE=8
    ```

3. 测试KAELz4压缩库异步接口的性能。
    1. 8KB分片block异步接口性能。

        ```bash
        cd $KAE_PATH/scripts/perftest/kzip
        sh runPerf.sh -A kaelz4async_block -m 1 -n 270000 -s 8
        ```

        显示结果如下：

        ```output
        kzip perf parameter: algorithm: kaelz4async_block, multi process 1, threadNum 1, stream length: 1024(KB), loop times: 270000, window_bits : 15, level : 6, chunk: 8
        compress filename : ../../../scripts/compressTestDataset/calgary
        kaelz4async_block compress perf result when loop 270000 times: file:../../../scripts/compressTestDataset/calgary. chunk 8 kb. time used: 58649811 us, speed = 13.941 GB/s iops = 1827.627k, compress latency avg = 0.547us, latency avg per io = 35.018us
        compress_size is 495878498755B = 472906.594MB, compress_rate is 1.770
        ```

    2. 8KB分片frame异步接口性能。

        ```bash
        cd $KAE_PATH/scripts/perftest/kzip
        sh runPerf.sh -A kaelz4async_frame -m 1 -n 270000 -s 8
        ```

        显示结果如下：

        ```output
        kzip perf parameter: algorithm: kaelz4async_frame, multi process 1, threadNum 1, stream length: 1024(KB), loop times: 270000, window_bits : 15, level : 6, chunk: 8
        compress filename : ../../../scripts/compressTestDataset/calgary
        kaelz4async_frame compress perf result when loop 270000 times: file:../../../scripts/compressTestDataset/calgary. chunk 8 kb. time used: 58952173 us, speed = 13.869 GB/s iops = 1818.254k, compress latency avg = 0.550us, latency avg per io = 35.199us
        compress_size is 497489513676B = 474442.969MB, compress_rate is 1.765
        ```

### KAESnappy压缩库测试

用户安装KAESnappy库后，可以通过本节提供的操作步骤测试KAESnappy压缩库性能。
  
1. 从Gitee的[lzbench](https://gitee.com/kunpeng_compute/lzbench)仓获取lzbench源码，并在源码路径下使用make命令编译生成二进制工具。

2. 测试性能。
    1. 进入lzbench源码路径，查看测试工具所使用的算法库。

        ```bash
        ldd lzbench
        ```

        回显如下内容，表示使用的是开源Snappy算法库。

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

    2. 调用开源Snappy算法库测试解压缩性能，测试文件位于“$KAE_PATH/scripts/compressTestDataset”路径下。

        ```bash
        taskset -c 1 ./lzbench -resnappy -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        显示结果如下。

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26722 MB/s 27211 MB/s   102760022    102760022 100.00 8 files
        snappy 2020-07-11         475 MB/s  1518 MB/s   102760022     61338103  59.69 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

    3. 设置环境变量LD\_LIBRARY\_PATH启用KAESnappy加速库，查看测试工具所使用的算法库。

        ```bash
        export LD_LIBRARY_PATH=/usr/local/kaesnappy/lib:$LD_LIBRARY_PATH
        ldd lzbench
        ```

        回显如下内容，表示使用的是KAESnappy算法库。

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

    4. 调用KAESnappy库测试解压缩性能。

        ```bash
        taskset -c 1 ./lzbench -resnappy -b8 -i1 -j -m1024 $KAE_PATH/scripts/compressTestDataset/
        ```

        显示结果如下。

        ```output
        lzbench 1.8 (64-bit Linux)  (null)
        Assembled by P.Skibinski
        
        Compressor name         Compress. Decompress.  Orig. size  Compr. size  Ratio Filename
        memcpy                  26929 MB/s 26177 MB/s   102760022    102760022 100.00 8 files
        snappy 2020-07-11         738 MB/s  1570 MB/s   102760022     57612940  56.07 8 files
        done... (cIters=1 dIters=1 cTime=1.0 dTime=2.0 chunkSize=8KB cSpeed=0MB)
        ```

## 卸载KAE

用户不再使用KAE，或需要进行新版本KAE的安装时，请参考本节内容卸载KAE。

**卸载源码安装的KAE2.0<a name="section126341424597"></a>**

1. 使用SSH远程登录工具，以root账号进入Linux操作系统命令行界面。

2. 源码方式安装有以下两种卸载方式。

   - 方式一：一键卸载

     在源码构建目录执行`bash build.sh cleanup`，卸载并清理源码安装的KAE组件，包括Provider。RPM管理的Provider模块不会由该命令卸载。

   - 方式二：非一键卸载

     进入原源码构建目录，停止使用待卸载模块的应用。若只卸载Engine或Provider，仅执行相应的清理命令。其他模块仍在使用时，请保留共享的UADK和驱动。

     ```bash
     cd "$KAE_PATH"
     ```

     1. 卸载KAE加解密库。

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

     2. 卸载KAEZlib。

        ```bash
        sh build.sh zlib clean
        ```

        若安装了KAEGzip解压缩工具，可通过下列命令卸载。

        ```bash
        sh build.sh gzip clean
        ```

     3. 卸载KAEZstd。

        ```bash
        sh build.sh zstd clean
        ```

     4. 卸载KAELz4。

        ```bash
        sh build.sh lz4 clean
        ```

     5. 卸载KAESnappy。

        ```bash
        sh build.sh snappy clean
        ```

     6. 卸载UADK。

        ```bash
        sh build.sh uadk clean
        ```

     7. 卸载驱动。

        ```bash
        sh build.sh driver clean
        ```

**卸载RPM安装的KAE2.0<a name="section963562418918"></a>**

先停止使用待卸载模块的应用。只卸载一个接口时，Engine执行`rpm -e kae-openssl`，Provider执行`rpm -e kae-provider`。确认所有依赖`kae-driver`的组件都已卸载后，再卸载驱动包。

1. 使用SSH远程登录工具，以root账号进入Linux操作系统命令行界面。

2. 卸载KAE加速引擎相关软件包并检查卸载情况。
    1. 完全卸载时只执行对应已安装软件包的命令。

        ```shell
        rpm -e kae-openssl
        rpm -e kae-provider
        rpm -e kae-zip
        rpm -e kae-driver
        ```

    2. 查询RPM包是否卸载成功。

        使用“rpm -qa | grep 软件包名”命令。

        ```bash
        rpm -qa | grep kae-openssl
        rpm -qa | grep kae-provider
        rpm -qa | grep kae-driver
        rpm -qa | grep kae-zip
        ```

3. 查询KAE是否卸载成功。
    1. 检查已卸载的加解密模块。按原安装目录选择对应的命令，确认模块文件已移除。

        ```shell
        ls -l /usr/local/lib/engines-1.1/kae.so
        ls -l /usr/local/lib/engines-3.0/kae.so
        ls -l /usr/local/lib/provider/kae_provider.so
        ```

    2. 查询KAEZip加速引擎软件库是否卸载，回显**No such file or directory**即卸载成功。

        ```bash
        ll /usr/local/kaezip/lib
        ```

    3. 查看KAE驱动是否已经卸载，没有回显内容即卸载成功。

        ```bash
        lsmod | grep uacce
        ```

## 更多功能

如果用户想进一步了解如何使用KAE，请参考[《快速入门》](./quick_start.md)、[《用户指南》](./user_guide.md)和[《最佳实践》](./best_practices.md)。
安装过程中遇到的问题，请参考[《常见问题和故障案例》](./faq.md)。

## 修订记录

|文档版本|发布日期|修改说明|
|---|---|---|
|01|2026-12-30| 第一次正式发布。|
