# User Guide

<!-- md-trans-meta sourceCommit=a605eefa7ae8324ca3c8f51157d05609b9076f14 translatedAt=2026-12-22T08:58:34.403Z pushedAt=2026-12-25T01:07:09.483Z -->

This document provides instructions on how to use the KAE encryption/decryption library and the KAE compression library. Before reading and performing the operations described in this document, ensure that KAE has been installed and verified in the environment. For details about the installation steps, see [Installation Guide](./installation_guide.md).

## Using the KAE Encryption and Decryption Library

The `kae2` branch provides both the Engine and the Provider. Applications that use `ENGINE_by_id` can keep their existing interfaces. When using the Provider interface of OpenSSL 3.0.x, you can obtain algorithms through EVP. The following two sets of examples are configured separately, so select one according to your application. For easy verification, avoid enabling both interfaces in the same configuration during benchmarking.

### Loading the Engine from the Command Line

The following uses OpenSSL 3.0.x as an example. When using OpenSSL 1.1.1x, change the directory to `/usr/local/lib/engines-1.1`.

```shell
export OPENSSL_ENGINES=/usr/local/lib/engines-3.0
openssl engine -t -c kae
openssl speed -engine kae rsa2048
```

### Calling the KAE Encryption and Decryption Library Using the ENGINE_by_id Function

The following example obtains the Engine handle and specifies KAE for the RSA object. Set `OPENSSL_ENGINES` first. The Engine code is applicable to OpenSSL 1.1.1x and OpenSSL 3.0.x that retains the Engine interface.

```c
#include <openssl/engine.h>
#include <openssl/rsa.h>

int main(void)
{
    ENGINE *kae = ENGINE_by_id("kae");
    RSA *rsa;
    int ok;

    if (kae == NULL)
        return 1;
    if (!ENGINE_init(kae)) {
        ENGINE_free(kae);
        return 1;
    }
    rsa = RSA_new_method(kae);
    ok = rsa != NULL;
    /* Use the RSA object here. */
    RSA_free(rsa);
    ENGINE_finish(kae);
    ENGINE_free(kae);
    return ok ? 0 : 1;
}
```

To specify the default Engine for a specific algorithm during initialization, call `ENGINE_set_default_RSA`, `ENGINE_set_default_DH`, `ENGINE_set_default_ciphers`, or `ENGINE_set_default_digests`. You can also use `ENGINE_set_default` to specify multiple algorithms.

### Calling the KAE Encryption and Decryption Library Using the OpenSSL/Tongsuo Configuration File openssl.cnf

Merge the following Engine configuration into the `openssl.cnf` used by your application. If `openssl_conf` already exists, add `engines` to the initialization section that it points to. Modify `dynamic_path` according to the actual version: OpenSSL 1.1.1x uses `/usr/local/lib/engines-1.1/kae.so`, and Tongsuo uses `/usr/local/tongsuo/lib/engines-3.0/kae.so`.

```ini
openssl_conf = openssl_init

[openssl_init]
engines = engine_section

[engine_section]
kae = kae_engine

[kae_engine]
engine_id = kae
dynamic_path = /usr/local/lib/engines-3.0/kae.so
KAE_CMD_ENABLE_ASYNC = 1
KAE_CMD_ENABLE_SM3 = 1
KAE_CMD_ENABLE_SM4 = 1
default_algorithms = ALL
init = 1
```

`KAE_CMD_ENABLE_ASYNC`, `KAE_CMD_ENABLE_SM3`, and `KAE_CMD_ENABLE_SM4` control the asynchronous mode, SM3, and SM4, respectively. They all default to `1`, and setting a value to `0` disables the corresponding feature. `default_algorithms = ALL` sets the default implementation for the algorithms supported by the Engine.

When using a separate configuration file, point `OPENSSL_CONF` to that file. The application can call `OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL)` during initialization to load the configuration. When generating a certificate, keep the request parameters in the original configuration. For details, see the [certificate generation issue](./faq.md#failed-to-generate-a-certificate-using-the-openssl-req--new--x509-command).

```shell
export OPENSSL_CONF=/home/app/openssl.cnf
openssl engine -t kae
```

### Loading the Provider from the Command Line

When using OpenSSL 3.0.x, point `OPENSSL_MODULES` to the directory where `kae_provider.so` is located, and load the module using `-provider kae_provider`.

```shell
export OPENSSL_MODULES=/usr/local/lib/provider
openssl list -provider kae_provider -cipher-algorithms
openssl speed -provider kae_provider rsa2048
```

The `@ kae_provider` in the output indicates that the algorithm is published by KAE. When running performance tests, you can use the change in hardware queues to confirm whether hardware participates in computation. For details, see [Post-Installation Testing](./installation_guide.md#testing-after-installation).

### Loading the Provider in an Application

Use the EVP interface of OpenSSL 3.0. The following example loads KAE in the default library context and explicitly obtains the AES-256-CBC implementation provided by KAE. Set `OPENSSL_MODULES` first. KAE loads the `default` Provider and prioritizes the KAE implementation. If you only need the OpenSSL software implementation, specify the property `provider=default` during fetch.

```c
#include <openssl/evp.h>
#include <openssl/provider.h>

int main(void)
{
    OSSL_PROVIDER *kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    if (kae == NULL)
        return 1;

    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-256-CBC", "provider=kae_provider");
    int status = cipher == NULL;

    EVP_CIPHER_free(cipher);
    OSSL_PROVIDER_unload(kae);
    return status;
}
```

During encryption, pass the obtained `cipher` to `EVP_EncryptInit_ex2()` to initialize encryption, and then free `cipher`.

When an application uses a separate `OSSL_LIB_CTX`, load `default` and `kae_provider` in that context and pass the property `?provider=kae_provider` to the EVP fetch API as needed.

### Loading the Provider Using a Configuration File

To automatically load the KAE Provider when an application starts, add the following configuration to the `openssl.cnf` used by the application. If the file already contains the corresponding initialization, Provider, or algorithm property sections, merge the configuration items into the existing sections.

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = evp_properties

[provider_sect]
default = default_sect
kae_provider = kae_sect

[default_sect]
activate = 1

[kae_sect]
module = /usr/local/lib/provider/kae_provider.so
activate = 1

[evp_properties]
default_properties = ?provider=kae_provider
```

Use `OPENSSL_CONF` to specify the configuration file path for the application. If the application already uses the default configuration file, merge the content into that file. The `module` in the configuration is a complete path that the application can use directly to locate the module.

### Calling the KAE Encryption and Decryption Library Using BoringSSL

KAE supports invocation via BoringSSL. However, the engine mechanism of BoringSSL does not allow KAE to be called by setting environment variables like OPENSSL_ENGINES. Therefore, KAE provides external interfaces: `ENGINE_init_kae` and `ENGINE_free_kae`.
Two methods are available for calling KAE from BoringSSL.
Method 1: Invoke the APIs within the service code. 
Method 2: Modify the BoringSSL source code to integrate the relevant patches.
This section describes the invocation prerequisites, principles, and examples for both solutions in detail.

#### Prerequisites

Before using BoringSSL to call KAE, you need to install KAE, compile BoringSSL, and select a calling method.

1. Compile and install KAEOpensslEngine. The BoringSSL source code path is required.

   ```shell
   sh build.sh engine_boringssl /opt/boringssl
   ```

2. Download the [BoringSSL source package](https://github.com/google/boringssl/releases). Copy the BoringSSL source package to a custom directory (for example, `/opt/boringssl`) and decompress the package.

3. Compile and install BoringSSL.

    By default, BoringSSL is compiled in debug mode. To compile BoringSSL in release mode, add `-DCMAKE_BUILD_TYPE=Release`.

    ```shell
    cmake -DCMAKE_BUILD_TYPE=Release  -B build -DBUILD_SHARED_LIBS=1
    make -C build -j
    cd build
    make install
    ```

4. Check whether the installation is successful.

    After the installation using `make install` is complete, the `install` directory is generated in the BoringSSL source code path. Check the files in the `install` directory.

    ```shell
    ll /opt/boringssl/install/
    ```

    If the following information is displayed, the installation is successful:

    ```output
    total 16
    drwxr-xr-x. 3 root root 4096 Apr  8 11:41 bin
    drwxr-xr-x. 3 root root 4096 Apr  8 09:14 include
    drwxr-xr-x. 3 root root 4096 Apr  8 09:14 lib
    drwxr-xr-x. 2 root root 4096 Apr  8 09:14 lib64
    ```

#### Method 1: Calling APIs in Service Code

**Principles**

This method does not require BoringSSL recompilation, but you may need to modify the existing BoringSSL service code.

The compatibility of RSA private key encryption and decryption APIs is as follows:

- `RSA_new()`: KAE cannot be called.
- `RSA_new_method()`: KAE can be called when it is passed as an input parameter.

Before encryption, call `ENGINE_init_kae` to initiate KAE and pass KAE as an input parameter of `RSA_new_method`. Then, call KAE for private/public key encryption. After the task is complete, call `ENGINE_free_kae` to release KAE resources. [**Figure 1**](#BoringSSL-calling-KAE-through-APIs) shows the principles.

**Figure 1** BoringSSL calling KAE through APIs<a name="zh-cn_topic_0000002332729981_fig571210343319"></a><a id="BoringSSL-calling-KAE-through-APIs"></a>

![BoringSSL calling KAE through APIs](figures/en-us_image_0000002478068108.png "BoringSSL calling KAE through APIs")

**Prerequisites**

The KAE header file and dynamic library need to be linked during service code compilation.

- Header file: `/usr/local/boringssl/include/kae_bssl.h`
- Dynamic library: `/usr/local/boringssl/lib/engines-1.1/kae_bssl.so`

**Example**

For details, see the `testsuit_rsa.cpp` file, which provides the sample code for calling KAE through APIs `ENGINE_init_kae` and `ENGINE_free_kae`. The file path is `KAEOpensslEngine/test/bssl_test/src/rsa/`. The procedure is as follows:

1. Set the search paths for the KAE and BoringSSL dynamic libraries.

    ```shell
    export LD_LIBRARY_PATH=/usr/local/boringssl/lib/engines-1.1:/opt/boringssl/install/lib64
    ```

2. Go to the Makefile path and open the Makefile script.

    ```shell
    cd KAE/KAEOpensslEngine/test/bssl_test/src
    vi Makefile
    ```

3. Press **i** to enter the insert mode, and set `-I` in line 26 to the BoringSSL header file path and `-L` in line 28 to the BoringSSL dynamic library path.

    Press **Esc**, type `:wq!`, and press **Enter** to save the file and exit.

4. Go to the test script path and run `build.sh`. The script will automatically compile the `testsuit_rsa.cpp` file.

    ```shell
    cd ../
    sh build.sh
    ```

5. Run the test case.

    ```shell
    cd src
    ./kaedemo
    ```

#### Method 2: Modifying the BoringSSL Source Code and Applying a Patch

**Principles**

Modify BoringSSL source code and apply a patch to enable the RSA algorithm of BoringSSL to use KAE by default for encryption and decryption. `bssl_add_kae_support.patch` has been provided for BoringSSL 0.20250311.0. The patch is not compatible with other BoringSSL versions due to source code differences. If you use another BoringSSL version, you can adapt the patch based on BoringSSL source code, which requires minor modification effort.

This method requires no modifications to existing service code. However, BoringSSL has a strong dependency on the KAE dynamic library.

The compatibility of RSA private key encryption and decryption APIs is as follows:

- `RSA_new()`: KAE is used by default.
- `RSA_new_method()`: KAE can be called when it is passed as an input parameter.

**Prerequisites**

The KAE header file and dynamic library need to be linked during service code compilation.

- `bssl_add_kae_support.patch` provided by KAE applies only to BoringSSL 0.20250311.0. If BoringSSL of another version is used, modify the patch and then apply it. The modification points are described in detail in the patch, which requires only minor effort. (Plus signs (+) in the patch file indicate new content, and minus signs (-) indicate the content to be deleted. You can refer to the context to locate the modifications.)
- Header file: `/usr/local/boringssl/include/kae_bssl.h`
- Dynamic library: `/usr/local/boringssl/lib/engines-1.1/kae_bssl.so`

1. Download the BoringSSL source code again.
2. Copy the `bssl_add_kae_support.patch` file to a new BoringSSL source code directory of the same level. The file path is `KAEOpensslEngine/patch/bssl_add_kae_support.patch`.
3. Run the `cd` command to go to the BoringSSL source code directory.
4. Apply the `bssl_add_kae_support.patch` file.

    ```shell
    patch -Np1 < ../bssl_add_kae_support.patch
    ```

5. Build the BoringSSL source code with `-DENABLE_KAE=ON`.

    ```shell
    cmake -DENABLE_KAE=ON -DCMAKE_BUILD_TYPE=Release  -B build -DBUILD_SHARED_LIBS=1
    ```

6. Perform compilation and installation.

    ```shell
    make -C build -j
    cd build
    make install
    ```

**Example**

After BoringSSL is compiled and installed, run the `bssl` command to perform a performance test. The command is in the `install/bin` directory of BoringSSL source code. [**Table 1**](#bssl-command-parameters) describes the parameters of the `bssl` command.

**Table 1** bssl command parameters<a id="bssl-command-parameters"></a>

|Parameter|Description|
|--|--|
|-filter|Selects an algorithm.|
|-timeout|Specifies the test item running time.|

The following describes how to use `bssl speed` to perform performance tests. Compare the signing performance results of `bssl` with and without KAE.

- Without KAE: BoringSSL before the patch is applied
    1. Set the path to the KAE and BoringSSL dynamic libraries.

        ```shell
        export LD_LIBRARY_PATH=/opt/boringssl/install/lib64
        ```

    2. Go to the `bssl` command path and run the test command.

        ```shell
        cd /opt/boringssl/install/bin
        ./bssl speed -filter RSA -timeout 6
        ```

        Command output:

        ```output
        Did 4823 RSA 2048 signing operations in 6019561us (801.2 ops/sec)
        Did 202000 RSA 2048 verify (same key) operations in 6010664us (33606.9 ops/sec)
        Did 173000 RSA 2048 verify (fresh key) operations in 6005633us (28806.3 ops/sec)
        Did 28148 RSA 2048 private key parse operations in 6000050us (4691.3 ops/sec)
        Did 1650 RSA 3072 signing operations in 6006562us (274.7 ops/sec)
        Did 95000 RSA 3072 verify (same key) operations in 6010544us (15805.6 ops/sec)
        Did 85000 RSA 3072 verify (fresh key) operations in 6022383us (14114.0 ops/sec)
        Did 14204 RSA 3072 private key parse operations in 6050679us (2347.5 ops/sec)
        Did 750 RSA 4096 signing operations in 6039070us (124.2 ops/sec)
        Did 54808 RSA 4096 verify (same key) operations in 6075612us (9021.0 ops/sec)
        Did 49600 RSA 4096 verify (fresh key) operations in 6001654us (8264.4 ops/sec)
        Did 10004 RSA 4096 private key parse operations in 6073923us (1647.0 ops/sec)
        ```

        The RSA algorithm of BoringSSL before the patch is applied is used. The RSA 2048 signing performance is 801.2 ops/sec, the RSA 3072 signing performance is 274.7 ops/sec, and the RSA 4096 signing performance is 124.2 ops/sec.

- With KAE: BoringSSL after the patch is applied
    1. Set the path to the KAE and BoringSSL (with the patch applied) dynamic libraries.

        ```shell
        export LD_LIBRARY_PATH=/usr/local/boringssl/lib/engines-1.1:/opt/patch/boringssl/install/lib64
        ```

    2. Go to the `bssl` command path and run the test command.

        ```shell
        cd /opt/patch/boringssl/install/bin
        ./bssl speed -filter RSA -timeout 6
        ```

        Command output:

        ```output
        Did 19536 RSA 2048 signing operations in 6020015us (3245.2 ops/sec)
        Did 202000 RSA 2048 verify (same key) operations in 6022999us (33538.1 ops/sec)
        Did 171250 RSA 2048 verify (fresh key) operations in 6020358us (28445.2 ops/sec)
        Did 32760 RSA 2048 private key parse operations in 6083206us (5385.3 ops/sec)
        Did 7215 RSA 3072 signing operations in 6035497us (1195.4 ops/sec)
        Did 95000 RSA 3072 verify (same key) operations in 6013634us (15797.4 ops/sec)
        Did 85625 RSA 3072 verify (fresh key) operations in 6033388us (14191.9 ops/sec)
        Did 14410 RSA 3072 private key parse operations in 6108017us (2359.2 ops/sec)
        Did 3268 RSA 4096 signing operations in 6030206us (541.9 ops/sec)
        Did 54303 RSA 4096 verify (same key) operations in 6016396us (9025.8 ops/sec)
        Did 49749 RSA 4096 verify (fresh key) operations in 6018416us (8266.1 ops/sec)
        Did 9072 RSA 4096 private key parse operations in 6080936us (1491.9 ops/sec)
        ```

        After the patch is applied to BoringSSL, the RSA 2048 signing performance is 3245.2 ops/sec, the RSA 3072 signing performance is 1195.4 ops/sec, and the RSA 4096 signing performance is 541.9 ops/sec. The RSA performance is significantly improved.

**Table 2** `bssl` performance with and without KAE

|Algorithm|Without KAE (ops/sec)|With KAE (ops/sec)|
|---|---|---|
|RSA 2048|801.2|3245.2|
|RSA 3072|274.7|1195.4|
|RSA 4096|124.2|541.9|

## Using the KAE Compression Library

### Calling the KAEZlib Library

This section provides methods of using the KAEZlib compression library in distributed storage scenarios.

You can use either of the following methods to link the zlib compression library to the application layer:

- Specify the runtime loading path of `libz.so` during application compilation. Use the following compilation options for linking:

    ```shell
    -Wl,-rpath=/usr/local/kaezip/lib
    ```

    `/usr/local/kaezip/lib` is an example path of the newly installed zlib library.

- Set the environment variable.

    ```shell
    export LD_LIBRARY_PATH=/usr/local/kaezip/lib:$LD_LIBRARY_PATH
    ```

For details about how to use the asynchronous APIs of KAEZlib, see [README_EN](../../KAEZlib/README_EN.md) in the KAEZlib directory.

### Calling the KAEZstd Library

The section provides methods of using the KAEZstd compression library.

- Use KAEZstd by calling the compression library.

    You can use either of the following methods to link the KAEZstd compression library to the application layer:

    - Specify the runtime loading path of `libkaezstd.so` during application compilation. Use the following compilation options for linking:

        ```shell
        -Wl,-rpath=/usr/local/kaezstd/lib
        ```

    - Set the environment variable.

        ```shell
        export LD_LIBRARY_PATH=/usr/local/kaezstd/lib:$LD_LIBRARY_PATH
        ```

- Use KAEZstd by executing its binary file.

    You can directly use `usr/local/kaezstd/bin/zstd` for decompression.

    - Set the environment variable.

        ```shell
        export LD_LIBRARY_PATH=/usr/local/kaezstd/lib:$LD_LIBRARY_PATH
        ```

    - Use the application to compress a file.

        ```shell
        /usr/local/kaezstd/bin/zstd -f filename -o compressed_file
        ```

    - Use the application to decompress the compressed file.

        ```shell
        /usr/local/kaezstd/bin/zstd -d -f compressed_file -o decompressed_file
        ```

### Calling the KAELz4 Library

**Using Synchronous APIs<a name="section47033483288"></a>**

This section describes how to use synchronous APIs of the KAELz4 library.

- Use KAELz4 by calling the compression library.

    You can use either of the following methods to link the KAELz4 compression library to the application layer:

    - Specify the runtime loading path of `libkaelz4.so` during application compilation. Use the following compilation options for linking:

        ```shell
        -Wl,-rpath=/usr/local/kaelz4/lib
        ```

    - Set the environment variable.

        ```shell
        export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
        ```

- Use KAELz4 by executing its binary file.

    You can directly use `/usr/local/kaelz4/bin/lz4` for decompression.

    - Set the environment variable.

        ```shell
        export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
        ```

    - Use the application to compress a file.

        ```shell
        /usr/local/kaelz4/bin/lz4 filename compressed_file
        ```

    - Use the application to decompress the compressed file.

        ```shell
        /usr/local/kaelz4/bin/lz4 -d compressed_file decompressed_file
        ```

**Using Asynchronous APIs<a name="section115671214297"></a>**

This section describes how to use asynchronous APIs of the KAELz4 library.

KAELz4 asynchronous APIs support both polling and non-polling modes.
In polling mode, the user thread needs to call related APIs to retrieve compressed data. In non-polling mode, data is compressed asynchronously, with the compression results returned through a callback function.
KAELz4 asynchronous APIs support three compression formats: block, frame, and lz77\_raw. The block and frame formats are compatible with the standard LZ4 block and frame formats. The lz77\_raw format needs to be converted to a standard block or frame format using a post-processing API.
A code sample is provided below for frame format compression in non-polling mode. For details about the APIs and usage examples, see [README_EN of the KAELz4 open-source repository](https://gitcode.com/boostkit/KAE/blob/kae2/KAELz4/README_EN.md).

1. Specify the paths to `libkaelz4.so` and the KAELz4 asynchronous header file during application compilation. Use the following compilation options for linking:

    ```shell
    -I/usr/local/kaelz4/include -L/usr/local/kaelz4/lib -llz4
    ```

    Set the environment variable.

    ```shell
    export LD_LIBRARY_PATH=/usr/local/kaelz4/lib:$LD_LIBRARY_PATH
    export C_INCLUDE_PATH=/usr/local/kaelz4/include:$C_INCLUDE_PATH
    ```

2. Use the asynchronous APIs to compile the compression code `main.c`. Refer to the code sample below for the implementation of frame format compression.

    ```c
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <time.h>
    #include <lz4.h>
    #include <lz4frame.h>
    #include <unistd.h>
    #include <sys/stat.h>
    int g_has_done = 0; // Indicates whether the asynchronous callback is complete. The value needs to be initialized to 0.
    int g_test_file = 0; // Indicates whether to use file-based testing.
    struct my_custom_data {
        void *src;
        void *dst;
        void *src_decompd;
        size_t src_len;
        size_t dst_len;
        size_t src_decompd_len;
    };
    // Generate 256-KB random data.
    static void generate_random_data(void *data, size_t size) {
        unsigned char *bytes = (unsigned char *)data;
        for (size_t i = 0; i < size; i++) {
            bytes[i] = rand() % 256;  // Generates random bytes.
        }
    }
    static size_t read_inputFile(const char* fileName, void** input)
    {
        FILE* sourceFile = fopen(fileName, "r");
        if (sourceFile == NULL) {
            fprintf(stderr, "%s not exist!\n", fileName);
            return 0;
        }
        int fd = fileno(sourceFile);
        struct stat fs;
        (void)fstat(fd, &fs);
        size_t input_size = fs.st_size;
        *input = malloc(input_size);
        if (*input == NULL) {
            return 0;
        }
        (void)fread(*input, 1, input_size, sourceFile);
        fclose(sourceFile);
        return input_size;
    }
    void compression_callback(struct kaelz4_result *result) {
        if (result->status != 0) {
            printf("Compression failed with status: %d\n", result->status);
            return;
        }
        // Obtain compressed data from the callback.
        struct my_custom_data *my_data = (struct my_custom_data *)result->user_data;
        void *compressed_data = my_data->dst;
        size_t compressed_size = result->dst_len;
        my_data->dst_len = compressed_size;
        // Decompress data using LZ4.
        size_t tmp_src_len = result->src_size * 10;
        // Allocate memory for decompressed data.
        void *dst_buffer = malloc(tmp_src_len);
        if (!dst_buffer) {
            printf("Memory allocation failed for decompressed data.\n");
            return;
        }
        LZ4F_decompressionContext_t dctx;
        LZ4F_createDecompressionContext(&dctx, 100);
        int ret = LZ4F_decompress(dctx, dst_buffer, &tmp_src_len,
                                                compressed_data, &compressed_size, NULL);
        if (ret < 0) {
            printf("Decompression failed with error code: %d\n", ret);
            free(dst_buffer);
            return;
        }
        my_data->src_decompd = dst_buffer;
        my_data->src_decompd_len = tmp_src_len;
        if (my_data->src_decompd_len != my_data->src_len) {
            printf("Test Error: The length after decompression is different from the original length. result->src_size=%ld   Original length=%ld   Length after decompression=%ld \n",
                result->src_size,
                my_data->src_len,
                my_data->src_decompd_len);
        }
        // Compare the decompressed data with the original data.
        if (memcmp(my_data->src_decompd, my_data->src, result->src_size) == 0) {
            printf("Test Success.\n");
        } else {
            printf("Test Error:Decompressed data does not match the original data.\n");
        }
        // Release decompressed data.
        free(dst_buffer);
        g_has_done = 1;
    }
    static int test_async_frame_with_perferences(int contentChecksumFlag, int blockChecksumFlag, int contentSizeFlag)
    {
        g_has_done = 0;
        size_t src_len = 258 * 1024;  // 256KB
        void *inbuf = malloc(src_len);
        if (!inbuf) {
            printf("Memory allocation failed for input data.\n");
            return -1;
        }
        // Generate random data.
        generate_random_data(inbuf, src_len);
        if (g_test_file) {
            src_len = read_inputFile("../../../scripts/compressTestDataset/x-ray", &inbuf);
        }
        // Allocate memory for compressed data.
        size_t compressed_size = LZ4F_compressBound(src_len, NULL);
        void *compressed_data = malloc(compressed_size);
        if (!compressed_data) {
            printf("Memory allocation failed for compressed data.\n");
            free(inbuf);
            return -1;
        }
        // Initialize LZ4F compression parameters.
        LZ4F_preferences_t preferences = {0};
        preferences.frameInfo.blockSizeID = LZ4F_max64KB;  // Sets the block size.
        if (contentChecksumFlag) {
            preferences.frameInfo.contentChecksumFlag = LZ4F_contentChecksumEnabled;
        }
        if (blockChecksumFlag) {
            preferences.frameInfo.blockChecksumFlag = LZ4F_blockChecksumEnabled;
        }
        if (contentSizeFlag) {
            preferences.frameInfo.contentSize = src_len;
        }
        // Perform asynchronous compression.
        struct kaelz4_result result = {0};
        struct my_custom_data mydata = {0};
        mydata.src = inbuf;
        mydata.src_len = src_len;
        mydata.dst = compressed_data;
        result.user_data = &mydata;
        result.src_size = src_len;
        result.dst_len = compressed_size;
        LZ4_async_compress_init();
        int compression_status = LZ4F_compressFrame_async(inbuf, compressed_data,
                                                          compression_callback, &result, &preferences);
        if (compression_status != 0) {
            printf("Compression failed with error code: %d\n", compression_status);
            free(inbuf);
            free(compressed_data);
            return -1;
        }
        while (g_has_done != 1) {
            usleep(100);
        }
        LZ4_teardown_async_compress();
        return compression_status;
    }
    int main()
    {
        return test_async_frame_with_perferences(1, 1, 1);
    }
    ```

3. Compile and run the code.

    ```shell
    gcc main.c -I/usr/local/kaelz4/include -L/usr/local/kaelz4/lib -llz4 -o kaelz4_frame_async_test
    ./kaelz4_frame_async_test
    ```

    Command output:

    ```output
    Test Success.
    ```

### Calling the KAESnappy Library

This section describes how to call the KAESnappy library using the compression library.

You can use either of the following methods to link the KAESnappy compression library to the application layer:

- Specify the runtime loading path of `libkaesnappy.so` during application compilation. Use the following compilation options for linking:

    ```shell
    -Wl,-rpath=/usr/local/kaesnappy/lib
    ```

- Set the environment variable.

    ```shell
    export LD_LIBRARY_PATH=/usr/local/kaesnappy/lib:$LD_LIBRARY_PATH
    ```

## More Features

- To install KAE, see [Installation Guide](./installation_guide.md).
- To quickly verify KAE performance, see [Quick Start](./quick_start.md).
- To learn about the version change history of KAE, see [Release Notes](./release_notes.md).
- To integrate KAE into specific services (such as Ceph, databases, and message queues), see [Best Practices](./best_practices.md).
- If you encounter any problem, see [FAQs and Troubleshooting Cases](./faq.md) first.

## Change History

|Version|Date|Description|
|---|---|---|
|01|2026-12-30| This is the first official release.|
