/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include "perf.h"

#define MAX_WORKERS 8
#define NS_PER_MS   1000000ULL

static const char *const operations[] = {"keygen", "encrypt", "decrypt", "sign", "verify", "digest", "mac"};

struct result {
    uint64_t count, end;
};

struct phase {
    atomic_int ready, done;
    _Atomic uint64_t start;
    int bytes;
    struct result results[MAX_WORKERS];
};

struct run {
    const char *name;
    int bytes, workers, ms;
    atomic_int failed;
    struct phase phases[OP_COUNT];
};

struct comparison {
    struct run hw, sw;
};

struct worker {
    struct run *run;
    ENGINE *engine;
    int id;
};

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int execute(struct worker *w, enum family family, enum operation op, operation_fn fn, void *ctx)
{
    completed = NONE;
    int ok = fn(ctx, op);
    if (ok && completed == (w->engine ? family : NONE))
        return 1;
    const char *reason = w->engine ? "no matching synchronous UADK completion (software fallback?)"
                                   : "unexpected UADK completion in software benchmark";
    fprintf(stderr, "%s %s worker %d: %s\n", w->run->name, operations[op], w->id,
        ok ? reason : "OpenSSL operation failed");
    return 0;
}

int measure(struct worker *w, enum family family, enum operation op, int bytes, operation_fn fn, void *ctx)
{
    struct run *run = w->run;
    struct phase *phase = &run->phases[op];
    uint64_t start, end, count = 0;

    /* Warm up the exact operation before releasing the entire group. The
     * shared barriers can also be abandoned if a worker cannot start. */
    if (atomic_load(&run->failed) || !execute(w, family, op, fn, ctx))
        return 0;
    if (atomic_fetch_add(&phase->ready, 1) + 1 == run->workers) {
        phase->bytes = bytes;
        atomic_store(&phase->start, now_ns() + 5 * NS_PER_MS);
    }
    while (!(start = atomic_load(&phase->start))) {
        if (atomic_load(&run->failed))
            return 0;
        usleep(1000);
    }
    uint64_t now = now_ns();
    if (start > now)
        usleep((start - now) / 1000);
    while (now_ns() < start)
        ;

    uint64_t deadline = start + run->ms * NS_PER_MS;
    do {
        if (atomic_load(&run->failed) || !execute(w, family, op, fn, ctx))
            return 0;
        count++;
        end = now_ns();
    } while (end < deadline);
    phase->results[w->id] = (struct result){count, end};

    /* A slow RSA keygen must finish before any worker warms up encryption. */
    atomic_fetch_add(&phase->done, 1);
    while (atomic_load(&phase->done) < run->workers) {
        if (atomic_load(&run->failed))
            return 0;
        usleep(1000);
    }
    return 1;
}

static ENGINE *load_engine(void)
{
    ENGINE_load_dynamic();
    ENGINE *engine = ENGINE_by_id("kae");
    if (!engine || !ENGINE_init(engine)) {
        fprintf(stderr, "Cannot initialize the kae engine\n");
        ERR_print_errors_fp(stderr);
        if (engine)
            ENGINE_free(engine);
        return NULL;
    }
    /* Other KAE builds share the same engine ID. */
    if (ENGINE_get_DH(engine) || !ENGINE_get_pkey_meth(engine, EVP_PKEY_HMAC) || !EVP_get_cipherbyname("SM4-GCM")) {
        fprintf(stderr, "Expected a 920Lite kae.so. Check OPENSSL_ENGINES.\n");
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return NULL;
    }
    return engine;
}

static void *work(void *arg)
{
    struct worker *w = arg;
    struct run *run = w->run;

    if (!benchmark(w, w->engine, run->name, run->bytes)) {
        if (!atomic_exchange(&run->failed, 1))
            fprintf(stderr, "%s worker %d failed during setup, measurement or validation\n", run->name, w->id);
        ERR_print_errors_fp(stderr);
    }
    return NULL;
}

static void run_threads(struct run *run, ENGINE *engine)
{
    pthread_t threads[MAX_WORKERS];
    struct worker workers[MAX_WORKERS];
    int i;

    for (i = 0; i < run->workers; ++i) {
        workers[i] = (struct worker){run, engine, i};
        int err = pthread_create(&threads[i], NULL, work, &workers[i]);
        if (err) {
            fprintf(stderr, "pthread_create: %s\n", strerror(err));
            run->failed = 1;
            break;
        }
    }
    while (i > 0)
        pthread_join(threads[--i], NULL);
}

static void run_group(struct run *run, int threaded, int hardware)
{
    int children = threaded ? 1 : run->workers;
    int i, status;

    /* Even in thread mode, keep the engine and its registered methods
     * inside a child. Both backends start with a clean OpenSSL state. */
    for (i = 0; i < children; ++i) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            run->failed = 1;
            break;
        }
        if (!pid) {
            alarm(300 + OP_COUNT * run->ms / 1000);
            ENGINE *engine = hardware ? load_engine() : NULL;
            if (hardware && !engine)
                _exit(1);
            if (threaded) {
                run_threads(run, engine);
            } else {
                struct worker w = {run, engine, i};
                work(&w);
            }
            if (engine) {
                ENGINE_finish(engine);
                ENGINE_free(engine);
            }
            exit(run->failed ? 1 : 0);
        }
    }
    while (i > 0) {
        if (wait(&status) < 0) {
            if (errno == EINTR)
                continue;
            perror("wait");
            run->failed = 1;
            break;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status)) {
            if (WIFSIGNALED(status))
                fprintf(stderr, "Worker terminated by signal %d\n", WTERMSIG(status));
            run->failed = 1;
        }
        i--;
    }
    if (run->failed)
        fprintf(stderr, "%s benchmark failed for %s\n", hardware ? "Hardware" : "Software", run->name);
}

static double rate(const struct run *run, enum operation op)
{
    const struct phase *phase = &run->phases[op];
    uint64_t count = 0, end = 0;

    if (run->failed || !phase->start)
        return 0;
    for (int i = 0; i < run->workers; i++) {
        struct result r = phase->results[i];
        count += r.count;
        if (r.end > end)
            end = r.end;
    }
    return count * 1e9 / (end - phase->start);
}

static void write_rate(FILE *csv, double ops, int bytes)
{
    fputc(',', csv);
    if (ops)
        fprintf(csv, "%.3f", ops);
    fputc(',', csv);
    if (ops && bytes)
        fprintf(csv, "%.3f", ops * bytes / (1024.0 * 1024));
}

static int report(const struct comparison *pair, const char *mode, const char *path, int legacy)
{
    FILE *csv = fopen(path, "a");
    if (!csv) {
        perror(path);
        return 0;
    }
    for (int op = 0; op < OP_COUNT; op++) {
        double hw = rate(&pair->hw, op);
        double sw = rate(&pair->sw, op);
        if (!hw && !sw)
            continue;
        const struct run *run = hw ? &pair->hw : &pair->sw;
        int bytes = run->phases[op].bytes;
        fprintf(csv, "%s,%s,", run->name, operations[op]);
        if (bytes)
            fprintf(csv, "%d", bytes);
        fprintf(csv, ",%s,%d", mode, run->workers);
        write_rate(csv, hw, run->bytes);
        if (!legacy) {
            write_rate(csv, sw, run->bytes);
            fputc(',', csv);
            if (hw && sw)
                fprintf(csv, "%.3f", hw / sw);
        }
        fputc('\n', csv);
    }
    int ok = !ferror(csv);
    return fclose(csv) == 0 && ok;
}

static int number(const char *arg, int max)
{
    char *end;
    long value = strtol(arg, &end, 10);
    return *arg && !*end && value >= 0 && value <= max ? (int)value : -1;
}

int main(int argc, char **argv)
{
    int check = argc >= 2 && !strcmp(argv[1], "--check");
    /* Older run_perf.sh versions pass no backend and write a seven-column header. */
    int legacy = argc == (check ? 2 : 7);
    if (!legacy && argc != (check ? 3 : 8)) {
        fprintf(stderr, "Usage: %s {--check | ALGORITHM BYTES thread|process WORKERS MS CSV} [both|hw|sw]\n", argv[0]);
        return 1;
    }
    const char *backend = legacy ? "hw" : argv[argc - 1];
    int hardware = !strcmp(backend, "both") || !strcmp(backend, "hw");
    int software = !strcmp(backend, "both") || !strcmp(backend, "sw");
    if (!hardware && !software) {
        fprintf(stderr, "Expected backend both, hw or sw\n");
        return 1;
    }
    if (check) {
        if (software && (!EVP_get_cipherbyname("sm4-ecb") || !EVP_get_digestbyname("sm3"))) {
            fprintf(stderr, "Expected OpenSSL 1.1.1 with SM4 and SM3 support\n");
            return 1;
        }
        if (!hardware)
            return 0;
        ENGINE *engine = load_engine();
        if (!engine)
            return 1;
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return 0;
    }
    int bytes = number(argv[2], 256 * 1024);
    int workers = number(argv[4], MAX_WORKERS);
    int ms = number(argv[5], 3600000);
    if ((strcmp(argv[3], "thread") && strcmp(argv[3], "process")) || workers < 1 || ms < 1 ||
        (bytes && (bytes < 512 || bytes % 16))) {
        fprintf(stderr, "Invalid benchmark settings. SEC requires 512..262144 bytes in multiples of 16.\n");
        return 1;
    }

    struct comparison *pair = mmap(NULL, sizeof(*pair), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (pair == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    pair->hw = (struct run){.name = argv[1], .bytes = bytes, .workers = workers, .ms = ms};
    pair->sw = pair->hw;
    int threaded = !strcmp(argv[3], "thread");
    if (hardware)
        run_group(&pair->hw, threaded, 1);
    if (software)
        run_group(&pair->sw, threaded, 0);
    int ok = report(pair, argv[3], argv[6], legacy) && !pair->hw.failed && !pair->sw.failed;
    munmap(pair, sizeof(*pair));
    return ok ? 0 : 1;
}
