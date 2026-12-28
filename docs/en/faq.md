# FAQs and Troubleshooting Cases

<!-- md-trans-meta sourceCommit=e967e155f9d6980deea71ebc1c14b0cdc8e5d01c translatedAt=2026-12-22T08:58:34.403Z pushedAt=2026-12-23T01:07:09.483Z -->

For operations related to logs, hardware, licenses, and installation, see [FAQs](#faqs). For compilation, loading, or performance issues, search for [troubleshooting cases](#troubleshooting-cases) based on the symptom.

## FAQs

### How Do I Query KAE Logs?

**Question**

How do I query KAE logs?

**Answer**

Learn how to query logs so that you can accurately locate and analyze the root cause of a fault.

The KAE log information is described in [**Table 1**](#log-information).

**Table 1** Log information<a id="log-information"></a>

|Directory|File|Description|
|--|--|--|
|/var/log/|kae.log|The default level of OpenSSL engine logs is `error`.<br>To set the log level, take the following steps:<br>1. Set the environment variable:<br>```export KAE_CONF_ENV=/var/log/```<br>2. Create the `kae.cnf` file in `/var/log/`. <br>3. In the `kae.cnf` file, configure the following content:<br>```[LogSection]```<br>```debug_level=error```<br>The value of `debug_level` can be `none`, `error`, `info`, `warning`, or `debug`. Under normal circumstances, it is not recommended to enable `info` or `debug` level logging, as doing so will degrade accelerator performance.|
|/var/log/|kaezip.log|By default, KAEZlib library logs are not printed.<br>To set the log level, take the following steps:<br>1. Set the environment variable.<br>```export KAEZIP_CONF_ENV=/var/log/```<br>2. Create the `kaezip.cnf` file in `/var/log/`. <br>3. In the `kaezip.cnf` file, configure the following content:<br>```[LogSection]```<br>```debug_level=error```<br>The value of `debug_level` can be `none`, `error`, `info`, `warning`, or `debug`. Under normal circumstances, it is not recommended to enable `info` or `debug` level logging, as doing so will degrade accelerator performance.|
|/var/log/|kaezstd.log|By default, KAEZstd library logs are not printed.<br>To set the log level, take the following steps:<br>1. Set the environment variable:<br>```export KAEZSTD_CONF_ENV=/var/log/```<br>2. Create the `kaezstd.cnf` file in `/var/log/`. <br>3. In the `kaezstd.cnf` file, configure the following content:<br>```[LogSection]debug_level=error```<br>The value of `debug_level` can be `none`, `error`, `info`, `warning`, or `debug`. Under normal circumstances, it is not recommended to enable `info` or `debug` level logging, as doing so will degrade accelerator performance.|
|/var/log/|kaelz4.log|By default, KAELz4 library logs are not printed.<br>To set the log level, take the following steps:<br>1. Set the environment variable:<br>```export KAELZ4_CONF_ENV=/var/log/```<br>2. Create the `kaelz4.cnf` file in `/var/log/`. <br>3. In the `kaelz4.cnf` file, configure the following content:<br>```[LogSection]```<br>```debug_level=error```<br>The value of `debug_level` can be `none`, `error`, `info`, `warning`, or `debug`. Under normal circumstances, it is not recommended to enable `info` or `debug` level logging, as doing so will degrade accelerator performance.|
|/var/log/|kaesnappy.log|By default, KAESnappy library logs are not printed.<br>To set the log level, take the following steps:<br>1. Set the environment variable:<br>```export KAESNAPPY_CONF_ENV=/var/log/```<br>2. Create the `kaesnappy.cnf` file in `/var/log/`. <br>3. In the `kaesnappy.cnf` file, configure the following content:<br>```[LogSection]```<br>```debug_level=error```<br>The value of `debug_level` can be `none`, `error`, `info`, `warning`, or `debug`. Under normal circumstances, it is not recommended to enable `info` or `debug` level logging, as doing so will degrade accelerator performance.|
|/var/log/|message/syslog|Kernel logs of OSs such as CentOS, SUSE, and openEuler are stored in the `/var/log/messages` directory. Kernel logs of OSs such as Ubuntu are stored in the `/var/log/syslog` directory. Alternatively, run the `dmesg > /var/log/dmesg.log` command to collect kernel logs, including driver and kernel-space logs.|

### Does KAE Have Requirements on BIOS and iBMC Versions? Which Versions Are Supported?

**Question<a name="section188741043123519"></a>**

Does KAE have requirements on BIOS and iBMC versions? Which versions are supported?

**Answer<a name="section81851034203615"></a>**

- iBMC: V365 or later
- BIOS: V105 or later

### Do I Need to Install a License Before Installing KAE? How Do I Obtain the License?

**Question<a name="section76749596402"></a>**

Do I need to install a license before installing KAE? If so, how can I obtain the license?

**Answer<a name="section20155184504116"></a>**

Before installing KAE, you need to install a license. The OS can identify accelerator devices only after the license is installed successfully. For details about how to apply for a license, see [Huawei Server iBMC License User Guide](https://support.huawei.com/enterprise/en/management-software/ibmc-pid-8060757?category=operation-maintenance) corresponding to your actual scenario.

KAE license classification:

iBMC V316 and later versions use license files to control version functions.

A license file is an authorization file generated using a dedicated encryption tool based on the contract signed by you and Huawei as well as the server information. After obtaining the license file, load it to the iBMC system and activate the permission to use the iBMC system.

Currently, iBMC supports three types of licenses.

|License Type|Validity Period|Description|Applicable Scenario|
|--|--|--|--|
|Commissioning license|30 days|It can be applied from the Electronic Software Delivery Platform (ESDP). You can flexibly select the number of resources.|Commissioning and testing|
|Temporary license|60 days|It can be applied from the Electronic Software Delivery Platform (ESDP). You can flexibly select the number of resources.|Pre-sales marketing, brand exhibition, delivery commissioning for external test projects, and online incident recovery|
|Commercial license|Permanent|It can be applied from the ESDP. The available functions and resources are the same as those specified in the contract.|Full functions, ESN changes, product rectification, and goods feedback|

### How Do I Query the ESN of a Device?

**Question<a name="section18240164145513"></a>**

How do I query the ESN of a device?

**Answer<a name="section204963045613"></a>**

To query the ESN of a device, log in to the iBMC system and choose **Configuration** > **License Management**. The ESN of the device is displayed, as shown in the following figure.

![Viewing the device ESN](figures/en-us_image_0000002546836291.png)

### How Do I Check Whether a License Has Enabled KAE Hardware Devices?

**Question<a name="section989811482218"></a>**

After the license is installed, how do I check whether the license has enabled KAE hardware devices?

**Answer<a name="section118041549736"></a>**

You can use either of the following methods:

- Accessing the BIOS Setup Utility

    Press **Esc** to go to the BIOS Setup Utility and choose **Advanced** \> **Accelerators Status**. If the following information is displayed, the devices are installed.

    ![Installation succeeded](figures/en-us_image_0000002546796315.png)

- Running the **lspci** command on the CLI of the OS

    Run the **lspci | grep "***xxx***"** command (*xxx* indicates the driver module, which can be **HPRE**, **SEC**, **RDE**, or **ZIP**). If the following information is displayed, the license has enabled the KAE hardware devices.

    ![lspci command output](figures/en-us_image_0000002515276392.png)

### How Do I Obtain the KAE Software Package?

**Question<a name="section63626415588"></a>**

How do I obtain the KAE software package?

**Answer<a name="section1016841975912"></a>**

- Download the currently maintained KAE 2.0 software package from [Kunpeng/KAE](https://gitcode.com/boostkit/KAE/tree/kae2).
- KAE 1.0 is a legacy version and is no longer maintained or updated. To obtain legacy software packages, search the [Release](https://gitcode.com/boostkit/KAE/releases) or legacy branches.

### How Do I Install and Upgrade KAE?

**Question<a name="section382213371104"></a>**

How do I install and upgrade KAE?

**Answer<a name="section8247142112"></a>**

For details, see [Installation Guide](./installation_guide.md).

### How Do I Know Whether My Program Calls KAE?

**Question<a name="section9821201471713"></a>**

My program calls the APIs provided by OpenSSL and is bound to KAE. The program can run and stop properly. How do I know that the program uses KAE instead of the original software computing library in the system?

**Answer<a name="section19147131119195"></a>**

When no other task uses the target device, compare the `available_instances` values of the device before the program starts, while it is running, and after it exits. If the number of available queues decreases while the program is running and is restored after the program exits, the program has occupied the device queues. For details about the command, see [Performance Test](./installation_guide.md#performance-test).

**Figure 1** Checking the number of queues of each driver module<a name="fig104433984511"></a><a id="checking-the-number-of-queues-of-each-driver-module"></a>
![Checking the number of queues of each driver module](figures/checking-the-number-of-queues-of-each-driver-module.png "Checking the number of queues of each driver module")

**Figure 2** Checking the number of queues in a specific driver module (for example, **hisi\_hpre**)<a name="fig676105110454"></a><a id="checking-the-number-of-queues-in-a-specific-driver-module-(for-example-hisi\_hpre)"></a>
![Checking the number of queues in a specific driver module](figures/for-example-hisi_hpre.png "Checking the number of queues in a specific driver module (for example, hisi_hpre)")

**Figure 3** Checking the number of queues of a specific device in a driver module (for example, **hisi\_hpre-2**)<a name="fig14841143462"></a><a id="checking-the-number-of-queues-of-a-specific-device-in-a-driver-module-(for-example-hisi\_hpre-2)"></a>
![Checking the number of queues of a specific device in a driver module](figures/for-example-hisi_hpre-2.png "Checking the number of queues of a specific device in a driver module (for example, hisi_hpre-2)")

>![](public_sys-resources/icon-note.gif) **NOTE:**
>After KAE is installed, the driver device IDs on each machine may vary. The preceding are for reference only.

### Abnormal Scenarios of Using KAEZlib Block Decompression APIs

**Question**

When using the KAEZlib block decompression APIs, how do I avoid insufficient output buffer capacity?

**Answer**

The KAEZlib module provides some compression and decompression APIs compatible with the open-source zlib library. This includes the deflate and inflate APIs for stream processing and the compress and uncompress APIs for block processing.

When the uncompress block decompression API is called, the capacity of the destination buffer must be passed as a parameter. This means that the caller must ensure that the capacity of the destination buffer is greater than the amount of decompressed data. If the capacity of the destination buffer is insufficient, the decompression operation may trigger undefined behavior, causing unpredictable program running results.

Therefore, if the size of the original data is unknown, you are advised to use the stream decompression mode (inflate). If the block decompression API (uncompress) must be used, you must allocate a sufficiently large destination buffer to ensure that its capacity is absolutely sufficient.

## Troubleshooting Cases

### Verification Failure During License Installation

**Symptom<a name="zh-cn_topic_0000001217022677_section3941254"></a>**

The system displays a message indicating that the verification fails during license installation.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001217022677_section35471290"></a>**

The possible causes are as follows:

- The iBMC system time is incorrect.
- The iBMC version is too early.

**Conclusion and Solution<a name="zh-cn_topic_0000001217022677_section50806158"></a>**

If the iBMC system time is incorrect:

Check the system time zone. If the time zone is incorrect, correct it.

![Time zone modification interface](figures/correcting-the-time-zone.png)

If the iBMC version is too early:

Download the latest iBMC installation package of your server from the [Huawei carrier website](https://support.huawei.com/carrier/navi?coltype=software#col=software&path=PBI1-21430725/PBI1-21430756/PBI1-21431670/PBI1-251366796) or [Huawei enterprise website](https://support.huawei.com/enterprise/en/category/arm-based-pid-1548148188432?submodel=software) and install the package.

### SEC Device Not Found After the License Is Loaded During KAE Enablement

**Symptom<a name="zh-cn_topic_0000001721633562_zh-cn_topic_0000001742708945_section13982317239"></a>**

KAE is enabled on two machines. After the license is successfully loaded, one machine cannot find the SEC device. After the BMC is powered off and restarted, the license and SEC driver are reloaded. However, the PCI still cannot find the SEC device.

![SEC device not found](figures/en-us_image_0000002546796311.png)

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001721633562_zh-cn_topic_0000001742708945_section31242048897"></a>**

1. Log in to the server iBMC, choose **iBMC Settings** \> **License Management**, and check whether all accelerator devices are enabled.

2. Check whether both KAE and TEE features are enabled on a single-socket server.

    For a single-socket server, KAE and TEE features cannot be used simultaneously. Releasing TEE will release the SEC device. To use the KAE SEC algorithm on a single-socket server, disable TEE.

**Conclusion and Solution<a name="zh-cn_topic_0000001721633562_section1511044274711"></a>**

Disable the TEE function on the server. Access the server BIOS, choose **Advanced** \> **TEE Config**, and set **TEE Config** to **Disable**. For details, see [Configuring the BIOS](https://www.hikunpeng.com/document/detail/en/kunpengcctrustzone/trustzone/fg/kunpengtrustzone_20_0019.html#EN-US_TOPIC_0000002258299325__section132520219345) in the *Confidential Computing TrustZone Kit Feature Guide*.

### Driver Loading Failure

**Symptom**

After KAE is installed, the drivers fail to be loaded and the corresponding accelerator devices cannot be found under `/sys/class/uacce/`.

**Key Process and Cause Analysis**

The `kernel-devel` version used to compile the drivers may be inconsistent with the running kernel. For servers that require a license, also confirm that the corresponding accelerators have been enabled.

**Conclusion and Solution**

1. Compare the complete version numbers of the running kernel and the kernel development package. If they are inconsistent, install the `kernel-devel` that matches the current kernel, and then recompile and install the drivers.

    ```shell
    uname -r
    rpm -q kernel-devel
    ```

2. Check whether the system can identify the required accelerators. If no corresponding device is found, see [Obtaining the License](./installation_guide.md#obtaining-the-license), and check the license and BIOS requirements by processor model.

    ```shell
    lspci | grep -E 'HPRE|SEC|ZIP'
    ```

3. After the drivers are reloaded, run `ls /sys/class/uacce/` to confirm that the corresponding devices are listed.

### "cannot create regular file" Displayed When KAE Is Compiled Through Source Code

**Symptom<a name="zh-cn_topic_0000001216544209_section3941254"></a>**

When the KAE is compiled and installed using source code and the `make` command is executed, an error message "cannot create regular file '...':No such file or directory" is displayed, indicating that common files cannot be created, which means that the directory to which the build soft link points does not exist.

![cannot create regular file](figures/en-us_image_0000002515276376.png)

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001216544209_section35471290"></a>**

The kernel-devel software package is not installed in the OS or the installed kernel-devel does not match the kernel version of the OS. As a result, the kernel header file directory to which the build soft link points does not exist.

**Conclusion and Solution<a name="zh-cn_topic_0000001216544209_section50806158"></a>**

Check whether kernel-devel is installed in the system or whether the installed kernel-devel software package matches the OS kernel version.

Query the version of the installed kernel-devel software package.

```shell
rpm -qa | grep kernel-devel
```

- If the installed kernel-devel software package can be found, perform the following steps:
    1. Query the version of the running kernel.

        ```shell
        uname -r
        ```

    2. Check whether the version of the kernel-devel software package matches the OS kernel version.

        If they do not match, run the following command to install the kernel-devel software package:

        ```shell
        yum install kernel-devel-$(uname -r)
        ```

- If no kernel-devel software package is found, run the following command to install it:

    ```shell
    yum install kernel-devel-$(uname -r)
    ```

### engine.h Not Found When the KAE Is Compiled and Installed Using Source Code

**Symptom**

When KAE Engine is compiled, the `openssl/engine.h: No such file or directory` error is displayed.

**Key Process and Cause Analysis**

The target OpenSSL lacks the Engine development header file, or the build script uses the installation directory of another OpenSSL version.

**Conclusion and Solution**

When using the system OpenSSL, install the matching `openssl-devel` development package. When using an independently installed OpenSSL, see [Setting the OpenSSL Environment Variable](./installation_guide.md#openssl_install_path) and confirm that `include/openssl/engine.h` exists in the installation directory. Replace `/path/to/openssl` with the installation directory, and run one of the following commands in the KAE source root directory according to your OpenSSL version.

```shell
# OpenSSL 1.1.1x
bash build.sh engine /path/to/openssl

# OpenSSL 3.0.x
bash build.sh engine3 /path/to/openssl
```

After compilation and installation, confirm that `kae.so` is generated in the Engine directory of the corresponding version, and then check whether the Engine can be loaded by referring to [Testing After Installation](./installation_guide.md#testing-after-installation).

### OpenSSL Header File Not Found When the KAE Provider Is Compiled

**Symptom<a name="zh-cn_topic_0000001217022679_section3941254"></a>**

When the KAE Provider is compiled, the system displays a message indicating that `openssl/provider.h` cannot be found.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001217022679_section35471290"></a>**

The KAE Provider depends on the development header file of OpenSSL 3.0.x. The target OpenSSL installation directory lacks the header file, or the build script uses another OpenSSL version.

**Conclusion and Solution<a name="zh-cn_topic_0000001217022679_section50806158"></a>**

- When using the system OpenSSL, install the development package of the corresponding version (for example, `openssl-devel`), and then run `bash build.sh ossl_provider` again in the KAE source root directory.
- When using an independently installed OpenSSL, confirm that `include/openssl/provider.h` exists in the installation directory, and then run the following command in the KAE source root directory. For details about how to locate the installation directory, see [Setting the OpenSSL Environment Variable](./installation_guide.md#openssl_install_path) in the *Installation Guide*.

    ```shell
    bash build.sh ossl_provider /path/to/openssl
    ```

After successful compilation and installation, `kae_provider.so` can be found under `/usr/local/lib/provider`.

### "no such device" Displayed When KAE Is Installed Using RPM Packages

**Symptom<a name="zh-cn_topic_0000001171624344_section3941254"></a>**

When KAE is installed using RPM packages, the error message "modprobe: ERROR: could not insert 'hisi\_rde': No such device" is displayed.

![No such device](figures/en-us_image_0000002546836297.png)

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001171624344_section35471290"></a>**

A possible cause is that KAE hardware devices are not enabled, that is, there is no valid license.

**Conclusion and Solution<a name="zh-cn_topic_0000001171624344_section50806158"></a>**

Install a valid license. For details, see "Environment Deployment > Obtaining the License" in [Installation Guide](./installation_guide.md#obtaining-the-license).

### KAE Fails to Be Used by OpenSSL 1.1.1c Installed on EulerOS 2.8

**Symptom<a name="zh-cn_topic_0000001171464370_section3941254"></a>**

The KAE fails to be used by OpenSSL 1.1.1c installed on EulerOS 2.8 by default, and a message is displayed indicating that the symbol cannot be found.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001171464370_section35471290"></a>**

The SM algorithm (controlled by the **OPENSSL\_NO\_SM4** compilation option) is not enabled for OpenSSL 1.1.1c installed on EulerOS 2.8 by default, and the generated crypto library does not have the corresponding function symbols.

**Conclusion and Solution<a name="zh-cn_topic_0000001171464370_section50806158"></a>**

Download an OpenSSL version and compile and install it again. You do not need to add the **OPENSSL\_NO\_SM4** macro in the configuration before compilation. Then install OpenSSL following the instructions in "Installing OpenSSL/Tongsuo" in [Installation Guide](./installation_guide.md#installing-openssltongsuo).

### SSH Connection Fails After OpenSSL of openEuler Is Upgraded to 1.1.1e

**Symptom<a name="zh-cn_topic_0000001216944169_section3941254"></a>**

After OpenSSL of openEuler 20.03 LTS is upgraded to 1.1.1e, the SSH connection fails.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001216944169_section35471290"></a>**

The default **openssl.cnf** file of the OpenSSL tool does not take effect because the file name is manually changed. You can run the following command to check whether the **openssl.cnf** file can be found:

```shell
find / -name "openssl.cnf"
```

![find command output](figures/en-us_image_0000002546836321.png)

**Conclusion and Solution<a name="zh-cn_topic_0000001216944169_section50806158"></a>**

The detailed OpenSSL installation process is as follows:

1. Check the environment.

    OS: openEuler 20.03 LTS

    Hardware: Kunpeng server with 128 CPU cores

2. Install OpenSSL and KAE by referring to [Installation Guide](./installation_guide.md).
3. Check the version of OpenSSL built in the system.

    ![System OpenSSL version](figures/en-us_image_0000002515276396.png)

4. Use the built-in OpenSSL or upgrade it by referring to either of the following methods:
    - Method 1: using the built-in OpenSSL

        KAE supports OpenSSL 1.1.1d. You can use OpenSSL 1.1.1d built in the OS without upgrading it to OpenSSL 1.1.1e. The procedure is as follows:

        1. Install the local source.
            - If the server is not directly connected to the Internet, you are advised to use **openEuler-20.03-LTS-everything-aarch64-dvd.iso** to configure the local source.
            - If the server is directly connected to the Internet, skip this step.

        2. Install openssl-devel.

            ```shell
            yum install -y openssl-devel
            ```

        3. Prepare the KAE environment for tests. For details, see "Source Code Installation" in [Installation Guide](./installation_guide.md#method-1-source-code-installation).

    - Method 2: upgrading OpenSSL to 1.1.1e
        1. Install the dependency packages by referring to "Installing OpenSSL/Tongsuo" in [Installation Guide](./installation_guide.md#installing-openssltongsuo).
            1. Download **openssl-OpenSSL\_1\_1\_1e.zip** from the official website.
            2. Decompress the source package.

                ```shell
                unzip openssl-OpenSSL_1_1_1e.zip
                ```

                ![unzip result](figures/en-us_image_0000002515116480.png)

            3. Configure and install OpenSSL.

                ```shell
                ./config --prefix /usr/local/openssl_1
                ```

                ```shell
                make
                ```

                ```shell
                make install
                ```

                ![OpenSSL configuration](figures/en-us_image_0000002515116470.png)

                ![make command](figures/en-us_image_0000002546836309.png)

                ![OpenSSL installation](figures/en-us_image_0000002515276386.png)

        2. Configure the OpenSSL environment variables.

            Check the OpenSSL version.

            ![OpenSSL version](figures/en-us_image_0000002546796313.png)

            The command output shows that the version is 1.1.1d.

            1. Set the environment variable.

                Add the path for the newly installed OpenSSL to the end of the `/etc/bashrc` file.

                ```shell
                vi /etc/bashrc
                ```

                ```shell
                export PATH=/usr/local/openssl_1/bin:$PATH
                ```

                ![Modifying the configuration file](figures/en-us_image_0000002515116472.png)

                ![Adding the path](figures/en-us_image_0000002515116466.png)

                Make the modification take effect.

                ```shell
                source /etc/bashrc
                ```

                Run the `export` command to check the environment variables. You can find that the OpenSSL configuration path exists in `PATH`.

                ![export command](figures/en-us_image_0000002546796325.png)

                Check the OpenSSL version again.

                ![OpenSSL version](figures/en-us_image_0000002546796327.png)

                The command output shows that the version is 1.1.1e.

            2. Switch the OpenSSL link to the new installation path.

                Back up the current OpenSSL.

                ```shell
                mv /usr/bin/openssl /usr/bin/openssl.bak
                ```

                ```shell
                mv /usr/include/openssl /usr/include/openssl.bak //It does not exist in certain scenarios.
                ```

                Use the new version.

                ```shell
                ln -s /usr/local/openssl_1/bin/openssl /usr/bin/openssl
                ```

                ```shell
                ln -s /usr/local/openssl_1/include/openssl /usr/include/openssl
                ```

                Check the OpenSSL version.

                ![Checking the OpenSSL version](figures/en-us_image_0000002546836319.png)

                OpenSSL 1.1.1e has not been fully installed yet.

            3. Update the dynamic link library (DLL) data.

                In the `/etc/ld.so.conf` configuration file, set the lib path of OpenSSL to `/usr/local/openssl_1/lib`. Run the `ldconfig -v` command to make it take effect.

                ![ldconfig -v command execution](figures/en-us_image_0000002546796329.png)

                Check the OpenSSL version again. If the following information is displayed, OpenSSL 1.1.1e has been installed.

                ![Checking the OpenSSL version again](figures/en-us_image_0000002515276398.png)

            4. Export environment variables.

                ![Exporting environment variables](figures/en-us_image_0000002546836305.png)

        3. Install KAEdriver-1.3.10.
            1. Go to the source code directory of KAEdriver-1.3.10 and install it.

                ```shell
                cd kae_driver/
                ```

                ```shell
                make
                ```

                ```shell
                make install
                ```

                ![Installation](figures/en-us_image_0000002546836317.png)

            2. Go to the `warpdrive` directory and run the `autogen.sh` script. Run the `./configure` command to configure the KAE driver.

                ```shell
                cd warpdrive/
                ```

                ```shell
                sh autogen.sh
                ```

                ```shell
                ./configure
                ```

                ![KAE driver configuration](figures/en-us_image_0000002515116478.png)

            3. Install the KAE driver.

                ```shell
                make
                ```

                ```shell
                make install
                ```

                ![KAE driver installation](figures/en-us_image_0000002546836315.png)

        4. Load the library.

            ```shell
            lsmod | grep uacce
            ```

            ![Loading the library](figures/en-us_image_0000002515276400.png)

        5. Install KAE-1.3.10.
            1. Go to the KAE-1.3.10 source package and grant the execution permission on the `configure` file.

                ```shell
                chmod +x configure
                ```

                ![Permission granting](figures/en-us_image_0000002515116468.png)

            2. Configure the KAE installation path.

                ```shell
                ./configure --openssl_path=/usr/local/openssl_1
                ```

                ```shell
                make clean && make
                ```

                ```shell
                make install
                ```

                >![note](public_sys-resources/icon-note.gif) **NOTE:**
                >When running the `./configure` command, you must specify the path of the newly installed OpenSSL. Otherwise, the compilation fails.

                ![Specifying the KAE installation path](figures/en-us_image_0000002546836301.png)

                ![Installation result](figures/en-us_image_0000002515276394.png)

        6. Install KAEzip-1.3.10.

            Go to the KAEzip-1.3.10 source code directory and run the **setup.sh** script to install KAEzip.

            ```shell
            cd KAEzip-1.3.10
            ```

            ```shell
            sh setup.sh install
            ```

            ![One-click installation](figures/en-us_image_0000002515276406.png)

            ![KAEzip installation result](figures/en-us_image_0000002515276404.png)

        7. Check whether the KAE driver, KAE, and KAEzip are successfully installed.

            ```shell
            ls -al /usr/local/lib/ | grep libwd
            ```

            ```shell
            ls -al /usr/local/openssl_1/lib/engines-1.1
            ```

            ```shell
            ls -al /sys/class/uacce
            ```

            ![KAE driver](figures/en-us_image_0000002515116474.png)

            ![KAE](figures/en-us_image_0000002515276384.png)

            ![KAEzip](figures/en-us_image_0000002515276402.png)

        8. Check whether the installation is successful.

            Run the hard computing (computing using KAE) command in one of the windows.

            ```shell
            openssl speed -engine kae rsa2048
            ```

            ![Hard computing](figures/en-us_image_0000002546836303.png)

            At the same time, run the following command in another window.

            ```shell
            cat /sys/class/uacce/hisi_hpre-*/available_instances
            ```

            ![Verifying whether KAE is installed successfully](figures/en-us_image_0000002515116476.png)

            If "256  256" is displayed in the command output, the hardware computing queue is not consumed. In the preceding figure, "255  256" is displayed, indicating that one hardware computing queue has been consumed. It means that KAE has been successfully installed, and you can start using KAE.

### Failed to Compile and Install the KAE Kernel Driver Using Source Code

**Symptom<a name="zh-cn_topic_0000001840968873_zh-cn_topic_0000001742708945_section13982317239"></a>**

When the KAE kernel driver is being compiled and installed through source code on UOS v20 SP1, the system displays a message indicating that the specified file or directory does not exist in the `/kae_driver/hisilicon/sec/Makefile` directory after the `make` command is executed.

![Command output](figures/0101701680335248118-20231204165855-42167693270541801409168819555138.png)

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001840968873_zh-cn_topic_0000001742708945_section31242048897"></a>**

None

**Conclusion and Solution<a name="zh-cn_topic_0000001840968873_section1511044274711"></a>**

Delete the second line from the Makefile in the `/kae_driver/hisilicon/sec/Makefile` directory, and then run the compile command again.

### No Performance Gains When wrk Is Used to Test Nginx+KAE

**Symptom<a name="section0325446598"></a>**

In the same software and hardware conditions, when the httpress tool is used to test the HTTPS short connection performance of Nginx, the performance is greatly improved after KAE is enabled. However, when the wrk tool is used for testing, the performance is not improved after KAE is enabled.

**Key Process and Cause Analysis<a name="section1482511325"></a>**

Cause analysis: The wrk tool uses TLS reconnection. During the stress test, only one key exchange operation is performed, indicating a low RSA encryption proportion. As a result, the acceleration effect is not obvious.

Process analysis: According to the wrk source code, as shown in [**Figure 1**](#wrk-source-code-snippet), the client sends a Client Hello sub-message in the handshake phase, and the session ID in the message is empty. After a complete handshake phase, the client and server store the session ID locally (in the client memory and server cache respectively). After the session is closed and when the same HTTPS website is accessed next time, the client browser carries the session ID in the Client Hello sub-message. After receiving the request, the server matches the received session ID with that stored in the server cache. If matched, the server restores the previous TLS connection and uses the previously negotiated key instead of re-negotiating a key. In this case, the RSA algorithm is called only once.

**Figure 1** wrk source code snippet<a name="fig133708381251"></a><a id="wrk-source-code-snippet"></a>
![wrk source code snippet](figures/wrk-source-code-snippet.png "wrk source code snippet")

**Conclusion and Solution<a name="section133105342021"></a>**

KAE accelerates the RSA algorithm in the handshake phase. If the stress test tool uses TLS reconnection, the acceleration effect is not obvious. In this case, you are advised to use another tool, such as httpress.

### Failed to Upgrade the Accelerator Driver

**Symptom<a name="zh-cn_topic_0000002293564954_section0747162541710"></a>**

After the accelerator driver is upgraded, the driver version is still the old version after the system is restarted.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002293564954_section7752122541710"></a>**

Before the accelerator driver is upgraded, the system upgrades other driver packages. These driver packages may update the boot file system **initramfs**, and update the accelerator driver to **initramfs** before upgrade. For example, if the NIC driver is updated or **initramfs** is manually updated, the system loads the accelerator driver from **initramfs** first during restart.

**Conclusion and Solution<a name="zh-cn_topic_0000002293564954_section5753192514171"></a>**

After the accelerator driver is upgraded, run the `dracut --force` command to update **initramfs** again.

### Failed to Identify the Related API Symbols After the OpenSSL of a New Version Is Installed

**Symptom<a name="zh-cn_topic_0000002327644537_section6238163892516"></a>**

The following error information is displayed when executing the `rpm` command:

```output
rpm: relocation error: /lib64/librpmio.so.8: symbol EVP_md2 version OPENSSL_1_1_0 not defined in file libcrypto.so.1.1 with link time reference
```

The following error information is displayed when the OpenSSL command is executed:

```output
/usr/bin/openssl: relocation error: /usr/bin/openssl: symbol EVP_md2 version OPENSSL_1_1_0 not defined in file libcrypto.so.1.1 with link time reference
```

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002327644537_section1824263810250"></a>**

If the OpenSSL dynamic library path is configured to `LD_LIBRARY_PATH` or the library is installed in `/usr/local/lib` (that is, the dynamic library search path in the `/etc/ld.so.conf` file is set to `/usr/local/lib`), when the system tool or command attempts to call the OpenSSL dynamic library, the original system library rather than the library installed by the user is called.

**Conclusion and Solution<a name="zh-cn_topic_0000002327644537_section1824303852515"></a>**

You are advised to install the OpenSSL software by referring to "Installing OpenSSL/Tongsuo" in [Installation Guide](./installation_guide.md#installing-openssltongsuo), and then install the KAE software package by referring to [Installation Methods](./installation_guide.md#installation-methods).

If the system needs to configure the `/usr/local/lib` path to the `LD_LIBRARY_PATH` environment variable or configure the path to `/etc/ld.so.conf`, specify the installation path and dynamic library path before installing the OpenSSL source code:

```shell
./config --prefix=/usr/local/openssl -Wl,-rpath,/usr/local/openssl/lib
make
make install
```

- If the accelerator is installed in RPM mode, perform the following modification:

    ```shell
    rpm -ivh libkae-1.0.1-1.euler2.0.aarch64.rpm --prefix=/usr/local/openssl/lib/engines-1.1
    ```

- If the accelerator is installed in source code mode, run the following compilation and installation commands in sequence.

    ```shell
    cd KAE
    chmod +x configure
    ./configure --openssl_path=/usr/local/openssl
    make clean && make
    make install
    ```

### Failed to Generate a Certificate Using the openssl req -new -x509 Command

**Symptom**

After KAE is configured, the `openssl req -new -x509` command fails to generate a certificate, and the `group=req name=distinguished_name` error is displayed.

**Key Process and Cause Analysis**

The `openssl req` command reads certificate request parameters from the OpenSSL configuration file. If `OPENSSL_CONF` points to a file that contains only Engine or Provider settings, the `[req]` section, `distinguished_name`, or the configuration section they reference may be missing.

**Conclusion and Solution**

Add the [Engine settings](./user_guide.md#calling-the-kae-encryption-and-decryption-library-using-the-openssltongsuo-configuration-file-opensslcnf) or [Provider settings](./user_guide.md#loading-the-provider-using-a-configuration-file) to the configuration file that can originally generate certificates, while retaining the certificate request parameters. Point `OPENSSL_CONF` to the merged configuration file and run the original command again to confirm that the certificate can be generated.

### No RSA Performance Gains After KAE Is Called Through the OpenSSL Command

**Symptom**

When the `openssl speed` command is used to test RSA-2048, the number of signatures or verifications per second after KAE is specified is close to that of the software test result.

**Key Process and Cause Analysis**

Module loading failures, HPRE driver not loaded, or the current user lacking the permission to access the device may all cause the test to not use HPRE. If KAE is loaded in both tests, similar results may also be obtained.

**Conclusion and Solution**

Check whether the module can be loaded according to the selected interface, and then test RSA. The following example uses OpenSSL 3.0.x. When using OpenSSL 1.1.1x, change the Engine directory to `/usr/local/lib/engines-1.1`.

**Engine**

```shell
export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
openssl engine -t kae
openssl speed -engine kae rsa2048
```

**Provider**

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl list -provider kae_provider -providers
openssl speed -provider kae_provider rsa2048
```

Observe the HPRE queues in another terminal during the test.

```shell
watch -n 0.1 cat /sys/class/uacce/hisi_hpre-*/available_instances
```

When no other task uses HPRE, if the number of available queues decreases during the test and is restored after the process exits, the test process has occupied the HPRE queues. If the number of queues never changes, check the driver and the access permission of the current user on `/dev/hisi_hpre-*`. When comparing performance, use the same key length and concurrency, and confirm that [the software test does not load KAE](#no-performance-gains-after-kae-is-called-through-opensslcnf).

### Ineffective KAE After Being Installed and Configured on a VM

**Symptom<a name="zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section13982317239"></a>**

After the KAE virtualization environment is configured on a host running openEuler 22.03 LTS SP2, accelerator devices installed in the host OS and corresponding BDF numbers can be queried through the `ls -al /sys/class/uacce` command. However, the accelerator devices cannot be queried through the `ls /sys/class/uacce/` command on a VM. The following information is displayed in the VM log:

```output
modprobe: ERROR: could not insert 'hisi hpre': Invalid argument make:[Makefile:69: nosva] Error 1 (ignored)
modprobe hisi zip uacce mode=2 pf q num=256
modprobe: ERROR: could not insert hisi zip': Invalid argument make:[Makefile:70: nosva] Error 1 (ignored) 
```

**Key Process and Cause Analysis<a name="zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section31242048897"></a>**

The virtualization settings of the hisi\_hpre and hisi\_zip devices are not configured.

**Conclusion and Solution<a name="zh-cn_topic_0000001925948013_section1511044274711"></a>**

Configure the hisi\_hpre and hisi\_zip devices by referring to the virtualization configuration procedure of the hisi\_sec device. For details, see [Using KAE on a KVM](./best_practices.md#using-kae-on-a-kvm) in the *Best Practices*.

### No Performance Gains After KAE Is Called Through openssl.cnf

**Symptom**

After `openssl.cnf` is configured, the performance of directly running `openssl speed rsa2048` is close to that of explicitly specifying the KAE Engine or Provider.

**Key Process and Cause Analysis**

If the configuration file has set KAE as the preferred implementation, OpenSSL may call KAE in both tests.

**Conclusion and Solution**

1. Use the original OpenSSL configuration file that does not configure KAE to run `openssl speed rsa2048`, and record the software performance.
2. Switch to the configuration file where KAE is enabled, and run `openssl speed rsa2048` again under the same conditions.
3. When no other task uses HPRE, observe the [number of available HPRE queues](./installation_guide.md#performance-test) in the two tests. Confirm that only the second test occupies the HPRE queues, and then compare the signing and verification performance.

### Cannot Initialize the WD Pool When a Program Calls KAE

**Symptom<a name="section0325446598"></a>**

When a program is used to call KAE in some environments, the "dma\_num = x, not enough. failed to initialize wd pool" error message is displayed.

![Failed to initialize WD pool](figures/en-us_image_0000002546796307.png)

**Key Process and Cause Analysis<a name="section1482511325"></a>**

Available CMA space in the environment is insufficient. As a result, the program cannot apply for enough continuous memory.

If the system memory management unit (SMMU) is enabled, it can be used to map discrete memory to continuous memory.

**Conclusion and Solution<a name="section133105342021"></a>**

When using KAE with the SMMU disabled, ensure that the CMA memory space is sufficient. Otherwise, you are advised to enable the SMMU. For details about how to enable it, see [Configuring the BIOS](https://www.hikunpeng.com/document/detail/en/kunpengcpfs/ecosystemEnable/QEMU-KVM/kunpengkvm_03_0019.html).

### KAE Initialization Failure

**Symptom**

When the `openssl engine -t kae` command is executed, the system displays a message indicating that the Engine cannot be found or that the Engine is unavailable.

**Key Process and Cause Analysis**

An OpenSSL version that does not match the Engine, an incorrect directory pointed to by `OPENSSL_ENGINES`, missing dependency libraries, or a driver that is not loaded may all cause initialization failure.

**Conclusion and Solution**

Run `openssl version` to confirm the running version, and check the Engine file, dependencies, and driver. The following example uses OpenSSL 3.0.x. When using OpenSSL 1.1.1x, change the directory to `/usr/local/lib/engines-1.1`.

```shell
export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
ls -l "$OPENSSL_ENGINES/kae.so"
ldd "$OPENSSL_ENGINES/kae.so"
lsmod | grep uacce
openssl engine -t kae
```

If `ldd` displays `not found`, check the installation directory of the UADK library and `LD_LIBRARY_PATH`. When using a configuration file, also check whether `dynamic_path` points to the `kae.so` of the corresponding version. After the correction, run `openssl engine -t kae` again. If the output contains `[ available ]`, the Engine is available.

### KAE Provider Loading Failure

**Symptom**

The KAE Provider fails to be loaded.

**Key Process and Cause Analysis**

Common causes include using different OpenSSL versions, an incorrect module directory, or a missing UADK dynamic library. `OPENSSL_ENGINES` specifies only the Engine directory; the Provider uses `OPENSSL_MODULES`.

**Conclusion and Solution**

1. Use the same OpenSSL 3.0.x that is used to compile the module. Run `openssl version -m` to view the default module directory.
2. Confirm the installation location of `kae_provider.so`, and set the module directory in the terminal where the benchmark is run. The default directory for source code installation is `/usr/local/lib/provider`.

    ```shell
    export OPENSSL_MODULES=/usr/local/lib/provider
    openssl list -provider kae_provider -providers
    ```

    If `kae_provider` appears in the list, the module is loaded successfully.
3. If the module file exists but still fails to be loaded, run `ldd "$OPENSSL_MODULES/kae_provider.so"` to check the dependencies. If `libwd.so.2` or `libwd_crypto.so.2` displays `not found`, add the actual installation directory of the UADK library to `LD_LIBRARY_PATH`. The following example uses `/usr/local/lib`.

    ```shell
    export LD_LIBRARY_PATH="/usr/local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    ```

    Then run `openssl list -provider kae_provider -providers` again.

### Failed to Identify Accelerator Devices After KAE Is Installed

**Symptom<a name="zh-cn_topic_0000002327644549_section14808174319516"></a>**

Accelerator devices cannot be identified after KAE is installed.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002327644549_section0392163331913"></a>**

1. Check whether the devices exist in the virtual file system.
2. Check whether KAE is correctly installed.
3. Check whether physical devices exist through the `lspci` command.
4. If no physical device is found, check whether the accelerator license has been correctly imported or whether the iBMC and BIOS versions support the accelerator features.

**Conclusion and Solution<a name="zh-cn_topic_0000002327644549_section168911281068"></a>**

1. <a name="zh-cn_topic_0000002327644549_li19353192114321"></a>Check whether the corresponding devices exist in the virtual file system.

    ```shell
    ls -al /sys/class/uacce/
    ```

    Normally, the following accelerators will be displayed:

    ```output
    total 0
    lrwxrwxrwx. 1 root root 0 Nov 14 03:45 hisi_hpre-2 -> ../../devices/pci0000:78/0000:78:00.0/0000:79:00.0/uacce/hisi_hpre-2
    lrwxrwxrwx. 1 root root 0 Nov 14 03:45 hisi_hpre-3 -> ../../devices/pci0000:b8/0000:b8:00.0/0000:b9:00.0/uacce/hisi_hpre-3
    lrwxrwxrwx. 1 root root 0 Nov 17 22:09 hisi_rde-4 -> ../../devices/pci0000:78/0000:78:01.0/uacce/hisi_rde-4
    lrwxrwxrwx. 1 root root 0 Nov 17 22:09 hisi_rde-5 -> ../../devices/pci0000:b8/0000:b8:01.0/uacce/hisi_rde-5
    lrwxrwxrwx. 1 root root 0 Nov 14 08:39 hisi_sec-0 -> ../../devices/pci0000:74/0000:74:01.0/0000:76:00.0/uacce/hisi_sec-0
    lrwxrwxrwx. 1 root root 0 Nov 14 08:39 hisi_sec-1 -> ../../devices/pci0000:b4/0000:b4:01.0/0000:b6:00.0/uacce/hisi_sec-1
    ../../devices/pci0000:74/0000:74:00.0/0000:75:00.0/uacce/hisi_zip-6
    lrwxrwxrwx. 1 root root 0 Nov 17 22:09 hisi_zip-7 -> ../../devices/pci0000:b4/0000:b4:00.0/0000:b5:00.0/uacce/hisi_zip-7
    ```

2. <a name="zh-cn_topic_0000002327644549_li1600175515610"></a>If the required HPRE or ZIP device is not found in step [1](#zh-cn_topic_0000002327644549_li19353192114321), check whether the KAE kernel driver and UADK are correctly installed by referring to [Source Code Installation](./installation_guide.md#method-1-source-code-installation).
3. <a name="zh-cn_topic_0000002327644549_li1560012551369"></a>If the KAE software is confirmed to be correctly installed in step [2](#zh-cn_topic_0000002327644549_li1600175515610), run the `lspci` command to check whether the physical devices exist.
    1. Check whether HPRE exists.

        ```shell
        lspci | grep HPRE
        ```

        The command output is as follows:

        ```output
        79:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon HPRE Engine (rev 21)
        b9:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon HPRE Engine (rev 21)
        ```

    2. Check whether SEC exists.

        ```shell
        lspci | grep SEC
        ```

        The command output is as follows:

        ```output
        76:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon SEC Engine (rev 21)
        b6:00.0 Network and computing encryption device: Huawei Technologies Co., Ltd. HiSilicon SEC Engine (rev 21)
        ```

    3. Check whether RDE exists.

        ```shell
        lspci | grep RDE
        ```

        The command output is as follows:

        ```output
        78:01.0 RAID bus controller: Huawei Technologies Co., Ltd. HiSilicon RDE Engine (rev 21)
        b8:01.0 RAID bus controller: Huawei Technologies Co., Ltd. HiSilicon RDE Engine (rev 21)
        ```

    4. Check whether ZIP exists.

        ```shell
        lspci | grep ZIP
        ```

        The command output is as follows:

        ```output
        75:00.0 Processing accelerators: Huawei Technologies Co., Ltd. HiSilicon ZIP Engine (rev 21)
        b5:00.0 Processing accelerators: Huawei Technologies Co., Ltd. HiSilicon ZIP Engine (rev 21)
        ```

4. If no physical device is found in step [3](#zh-cn_topic_0000002327644549_li1560012551369), perform the following operations (in any order):
    - Check whether the accelerator license has been correctly imported. If the license is not imported, import it by following the instructions provided in "License Management" in [TaiShan Rack Server iBMC (V300 to V549) User Guide](https://support.huawei.com/enterprise/en/doc/EDOC1100048786/ba20dd15/license-management). After the accelerator license is imported, power off and restart the iBMC to enable the license.
    - Check whether the iBMC and BIOS versions support the accelerator features. To support KAE, the BIOS version must be later than 1.05, and the iBMC version must be later than 3.65.

### Error Reported When Ceph Uses KAEzip to Compress a File Larger Than 4 MB

**Symptom<a name="zh-cn_topic_0000002270266173_zh-cn_topic_0000001216722055_section3941254"></a>**

When a file larger than 4 MB is used to test the zlib hardware computing compression rate of Ceph object storage, the "Compression error: compress unused input" error message is displayed.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002270266173_zh-cn_topic_0000001216722055_section35471290"></a>**

Key process:

- Triggering scenarios

    In the following scenarios, the last chunk of data may not be compressed:

  - The user directly uses zlib's deflate interface for compression.
  - Block-mode compression is performed on large files over 4 MB.
  - When the output buffer is relatively small and processing must be done in batches, KAEzip may fail to compress the last chunk of data, exit early, return `Z_OK`, and leave `strm.valid_in` unprocessed.
  - The application software does not check whether the valid data to be compressed is 0 (`strm.valid_in`).

- Affected versions

    For Kunpeng servers that use KAEzip hardware-based acceleration, this problem exists in KAEzip 1.3.10 and earlier versions.

- Example of the problem code

    ```c
    int err = deflateInit(&strm, level);
    if (err != Z_OK) return err;
    strm.avail_out = 0;
    strm.avail_in = sourceLen; //The size is greater than 4 MB.
    strm.next_in = (Bytef*)source;
    int flush = Z_FINISH;
    
    char* szBuf = new char[CEPH_PAGE_SIZE];
    do {
    memset(szBuf, 0, CEPH_PAGE_SIZE); //CEPH_PAGE_SIZE=64*1024
    strm.next_out = (Bytef*)szBuf;
    strm.avail_out = CEPH_PAGE_SIZE;
    
    ret = deflate(&strm, flush);    /* no bad return value */
    if (ret == Z_STREAM_ERROR) {
    deflateEnd(&strm);
    return -1;
    }
    have = CEPH_PAGE_SIZE - strm.avail_out;
    
    memcpy(dest + outnum, szBuf, have);
    outnum += have;
    } while (strm.avail_out == 0);
    
    //When the compression exits in the preceding scenarios, ret = Z_OK and strm.avail_in  != 0
    *destLen = outnum;
    
    if (strm.avail_in != 0) {
    deflateEnd(&strm);
    return -1; //Returns an error message.
    }
    ```

    If the user does not follow the [zlib usage example](https://zlib.net/zlib_how.html) and does not perform the check shown in the figure below, the compression of the last chunk of data will be incomplete.

    ![zlib usage check](figures/en-us_image_0000002546836295.png)

Root cause:

KAEzip has a cache for compressed output. When the external space is insufficient, KAEzip caches the data that is not transmitted. When the compression API is called next time, the data in the cache is obtained first. If this is the last time that the compression API is called, KAEzip exits after obtaining the cache without performing compression.

**Conclusion and Solution<a name="zh-cn_topic_0000002270266173_zh-cn_topic_0000001216722055_section50806158"></a>**

This problem exists in KAE 1.3.10 and earlier versions and has been resolved in version 1.3.11 (released on May 20, 2021). Upgrade the KAEzip software package to 1.3.11 to solve this problem.

### No Permissions to Obtain Device Resources in KAE Decompression Performance Tests

**Symptom<a name="zh-cn_topic_0000002235226834_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section13982317239"></a>**

After KAE is installed and deployed, a message is displayed indicating that the character devices in the `/dev` directory cannot be opened during the KAE decompression performance test. Error message: "open /dev/hisi\_zip-5 failed, errno = 13!"

![Error message](figures/en-us_image_0000002546796317.png)

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002235226834_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section31242048897"></a>**

Query the permissions on devices under `/dev`.

```shell
ll | grep hisi
```

As shown in the following figure, only the `root` user has the read and write permissions. When a common user runs the KAE performance test program, the system displays a message indicating lack of the permissions for opening character devices in the `/dev` directory.

![Query result](figures/en-us_image_0000002546836307.png)

If KAE is installed by the `root` user and the service is executed by a common user, KAE may fail to be enabled because the common user does not have the permissions to obtain related device resources. In this case, you need to grant required permissions on devices prefixed with `hisi` in `/dev` to the common user.

**Conclusion and Solution<a name="zh-cn_topic_0000002235226834_zh-cn_topic_0000001925948013_section1511044274711"></a>**

1. Create a `kaegroup` user group, add device files to the user group, change device file permissions, and add the user who needs to use KAE to the user group.

    ```shell
    groupadd kaegroup
    chown :kaegroup /dev/hisi_*
    chmod 660 /dev/hisi_*
    usermod -aG kaegroup KAE_user_name
    ```

2. Query the permissions on devices under `/dev`.

    ```shell
    ll | grep hisi
    ```

    ![Query result](figures/en-us_image_0000002515116464.png)

3. Run the performance test command again.

    ```shell
    ./kaezip_perf -m 8 -l 10240 -n 1000
    ```

    ![Performance test result](figures/en-us_image_0000002515276390.png)

### Dynamic Libraries Not Found When Checking Whether Accelerators of the zlib Library Take Effect

**Symptom<a name="zh-cn_topic_0000002270146217_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section13982317239"></a>**

After KAE is installed using the source code, when you run the `ldd /usr/local/kaezip/lib/libz.so.1.2.11` command to check whether the zlib acceleration library is linked to the dynamic library, an error message is displayed, indicating that libraries such as `libkaezip.so` and `libwd.so.2` are not found.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002270146217_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section31242048897"></a>**

None

**Conclusion and Solution<a name="zh-cn_topic_0000002270146217_zh-cn_topic_0000001925948013_section1511044274711"></a>**

1. Modify the `ld.so.conf` file.

    ```shell
    vi /etc/ld.so.conf
    ```

2. Add the following content to the end of the file:

    ```shell
    /usr/local/lib
    /usr/local/kaezip/lib
    ```

3. Make the configuration take effect.

    ```shell
    ldconfig
    ```

    Check whether the zlib library is successfully linked to the dynamic library.

### "gzip header append\_info\_sz is 0" Displayed When KAEzip Is Used for Decompression in BiSheng JDK

**Symptom<a name="zh-cn_topic_0000002270146249_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section13982317239"></a>**

Scenario: The KAEzip feature is used to decompress the file generated after a zero-byte array is compressed in BiSheng JDK.

Prerequisites: BiSheng JDK 8u422 or later and KAE earlier than 2.0.3 have been deployed in the environment.

Procedure: Compress a zero-byte array by following the instructions in [KAEzip User Guide](https://atomgit.com/openeuler/bishengjdk-8/wiki/KAE_ZIP_%E7%94%A8%E6%88%B7%E4%BD%BF%E7%94%A8%E6%8C%87%E5%AF%BC.md), and run the `java -DGZIP_USE_KAE=true test_file` command to decompress the compressed file. The message "gzip header append\_info\_sz is 0" is displayed, as shown in the following figure.

![Message](figures/1_en-us_image_0000002126661525.png)

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002270146249_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section31242048897"></a>**

The format of the file compressed by KAEzip is different from that of the Gzip file. As a result, the file cannot be correctly decompressed.

**Conclusion and Solution<a name="zh-cn_topic_0000002270146249_zh-cn_topic_0000001925948013_section1511044274711"></a>**

This issue has been resolved in the latest KAE version. Obtain the latest version, install it, and execute the test case again.

Obtain the latest KAE version from [The download link for the latest version of KAE](https://gitcode.com/boostkit/KAE).

### KAEGzip's Processing Logic on the Length Field at the Tail of a File

**Symptom<a name="zh-cn_topic_0000002235067006_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section13982317239"></a>**

After the length field at the tail of a Gzip file is tampered with, the Gzip tool reports an error. However, KAEGzip can decompress the file normally, which differs from the behavior Gzip.

![](figures/en-us_image_0000002515116456.png)

For the `test.gz` file, the length field at its tail is changed from **05 00 00 00** to **02 00 00 00**.

![](figures/en-us_image_0000002515276382.png)

The Gzip tool reports an error due to this change. On the contrary, KAEGzip decompresses the correct original data that complies with standards.

**Key Process and Cause Analysis<a name="zh-cn_topic_0000002235067006_zh-cn_topic_0000001925948013_zh-cn_topic_0000001742708945_section31242048897"></a>**

The Gzip tool verifies the length field during decompression. However, the current hardware and driver do not implement this verification. Therefore, KAEGzip may still decompress files whose data is intact but only the length field at the tail is incorrect.

**Conclusion and Solution**

To verify the length field at the tail, use the system Gzip to run `gzip -t test.gz`. If a length error is reported, check the source file and obtain the complete compressed package again.

## Change History

|Version|Date|Description|
|---|---|---|
|01|2026-12-30|This is the first official release.|
