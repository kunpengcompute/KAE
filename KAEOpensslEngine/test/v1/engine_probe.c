/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Linked only into kaetest_hw (-rdynamic). Forward every request to libwd.
 * Each selected test runs one operation at a time, including all of its
 * completions. Only the callback executes on the engine's polling thread.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uadk/v1/wd_aead.h>
#include <uadk/v1/wd_ecc.h>
#include <uadk/v1/wd_rsa.h>

enum family { NONE, CIPHER, AEAD, DIGEST, HMAC_SM3, RSA_OP, SM2, ECDSA_OP, GCM_NO_AAD, RSA_VERIFY_F4 };
static const char *const names[] = {
	"none", "cipher", "aead", "digest", "hmac", "rsa", "sm2", "ecdsa", "gcm-no-aad", "rsa-verify-f4"
};
static atomic_int active;
static atomic_uint callbacks;
static unsigned int attempts, submitted, completed, failures;
static unsigned int stages;

static void *next_symbol(const char *name)
{
	void *fn = dlsym(RTLD_NEXT, name);

	if (!fn) {
		fprintf(stderr, "Cannot resolve libwd symbol %s: %s\n", name, dlerror());
		_Exit(1);
	}
	return fn;
}

void kae_probe_begin(const char *name)
{
	unsigned int i;

	for (i = 1; i < sizeof(names) / sizeof(names[0]); i++) {
		if (strcmp(names[i], name))
			continue;
		attempts = submitted = completed = failures = stages = 0;
		atomic_store(&callbacks, 0);
		atomic_store(&active, i);
		return;
	}
	fprintf(stderr, "Unknown test operation %s\n", name);
	_Exit(1);
}

int kae_probe_end(int hardware, int asynchronous, unsigned int expected_requests)
{
	int id = atomic_exchange(&active, NONE);
	unsigned int done = atomic_load(&callbacks);
	unsigned int stream = (1U << WCRYPTO_AEAD_MSG_FIRST) | (1U << WCRYPTO_AEAD_MSG_MIDDLE) |
			      (1U << WCRYPTO_AEAD_MSG_END);

	if (expected_requests && completed + submitted != expected_requests) {
		fprintf(stderr, "Expected %u %s requests, got %u\n", expected_requests, names[id],
			completed + submitted);
		failures++;
	}
	printf("UADK %-6s expected=%s attempts=%u sync_ok=%u submitted=%u callback_ok=%u failures=%u\n",
	       names[id], !hardware ? "software" : asynchronous ? "async" : "sync",
	       attempts, completed, submitted, done, failures);
	if (!hardware)
		return !attempts && !done && !failures;
	if (failures)
		return 0;
	if (id == AEAD || id == GCM_NO_AAD) {
		/* AAD only uses BLOCK. A payload shorter than a block has no MIDDLE. */
		if (expected_requests == 1)
			stream = 1U << WCRYPTO_AEAD_MSG_BLOCK;
		else if (expected_requests == 2)
			stream &= ~(1U << WCRYPTO_AEAD_MSG_MIDDLE);
		if (stages != stream)
			return 0;
	}
	if (id == DIGEST || id == HMAC_SM3) {
		if (!(stages & (1U << WCRYPTO_DIGEST_END)))
			return 0;
		/* Update completes each prefix synchronously. Only Final uses the async job. */
		if (asynchronous && (stages & (1U << WCRYPTO_DIGEST_DOING)))
			return completed && submitted == 1 && done == 1;
	}
	if (asynchronous)
		return submitted && done == submitted && !completed;
	return completed && !submitted && !done;
}

static int matches(int id)
{
	int want = atomic_load(&active);

	return id == want || (id == AEAD && want == GCM_NO_AAD) || (id == DIGEST && want == HMAC_SM3) ||
	       (id == RSA_OP && want == RSA_VERIFY_F4);
}

static int digest_request(const struct wcrypto_digest_op_data *op, void *tag)
{
	const unsigned int limit = 4 * 1024;

	if (op->has_next == WCRYPTO_DIGEST_END)
		return op->in_bytes <= limit;
	return !tag && op->has_next == WCRYPTO_DIGEST_DOING && op->in_bytes == limit;
}

static int aead_request(const struct wcrypto_aead_op_data *op)
{
	static const unsigned char zero[16] = {0};
	int no_aad = atomic_load(&active) == GCM_NO_AAD;

	if (op->iv_bytes != 12 || op->in_bytes > 2048 || op->out_bytes > 2048 ||
	    (stages & ((1U << WCRYPTO_AEAD_MSG_END) | (1U << WCRYPTO_AEAD_MSG_BLOCK))))
		return 0;
	switch (op->state) {
	case WCRYPTO_AEAD_MSG_BLOCK:
		return !stages && !op->in_bytes && (!no_aad || !op->assoc_size);
	case WCRYPTO_AEAD_MSG_FIRST:
		/* Check the first attempt before libwd can reject it or reuse the input. */
		return !stages && !op->in_bytes && op->assoc_size &&
		       (!no_aad || (op->assoc_size == sizeof(zero) && op->in &&
				    !memcmp(op->in, zero, sizeof(zero))));
	case WCRYPTO_AEAD_MSG_MIDDLE:
		return (stages & (1U << WCRYPTO_AEAD_MSG_FIRST)) && !op->assoc_size &&
		       op->in_bytes && !(op->in_bytes % 16) && op->in_bytes == op->out_bytes;
	case WCRYPTO_AEAD_MSG_END:
		return (stages & (1U << WCRYPTO_AEAD_MSG_FIRST)) && op->in_bytes < 16 &&
		       (!no_aad || !op->assoc_size);
	default:
		return 0;
	}
}

/* Check Offload.RsaVerify before libwd can realign the exponent in place. */
static int rsa_request(void *ctx, const struct wcrypto_rsa_op_data *op)
{
	struct wcrypto_rsa_pubkey *pubkey = NULL;
	struct wd_dtb *e = NULL;
	unsigned char expected[4096 / 8] = {0};
	unsigned int width = op->in_bytes;

	if (atomic_load(&active) != RSA_VERIFY_F4)
		return 1;
	if (op->op_type != WCRYPTO_RSA_VERIFY || width < 3 || width > sizeof(expected))
		return 0;
	wcrypto_get_rsa_pubkey(ctx, &pubkey);
	if (!pubkey)
		return 0;
	wcrypto_get_rsa_pubkey_params(pubkey, &e, NULL);
	/* RSA_F4 = 0x010001, big-endian and right-aligned. */
	expected[width - 3] = expected[width - 1] = 1;
	return e && e->data && e->bsize == width && e->dsize == width &&
	       !memcmp(e->data, expected, width);
}

/* A callback is evidence only when the response reports success. In particular
 * an ordinary SM3 session must never count as keyed SM3. */
static int digest_response(const struct wcrypto_digest_msg *msg)
{
	if (atomic_load(&active) == HMAC_SM3)
		return msg->mode == WCRYPTO_DIGEST_HMAC && msg->alg == WCRYPTO_SM3;
	return msg->mode == WCRYPTO_DIGEST_NORMAL;
}

static int ecc_response(const struct wcrypto_ecc_msg *msg)
{
	if (msg->op_type == WCRYPTO_SM2_SIGN || msg->op_type == WCRYPTO_SM2_VERIFY)
		return matches(SM2);
	return matches(ECDSA_OP) &&
	       (msg->op_type == WCRYPTO_ECDSA_SIGN || msg->op_type == WCRYPTO_ECDSA_VERIFY);
}

/* Each KAE algorithm registers a single callback. Pass a private setup copy
 * to libwd so that a reused engine setup never points back to this wrapper. */
#define OBSERVE_CONTEXT(kind, valid) \
static _Atomic(wcrypto_cb) kind##_callback; \
static void kind##_done(const void *raw, void *tag) \
{ \
	const struct wcrypto_##kind##_msg *msg = raw; \
	if (msg && tag && msg->result == WD_SUCCESS && (valid)) \
		atomic_fetch_add(&callbacks, 1); \
	atomic_load(&kind##_callback)(raw, tag); \
} \
void *wcrypto_create_##kind##_ctx(struct wd_queue *q, struct wcrypto_##kind##_ctx_setup *setup) \
{ \
	__typeof__(&wcrypto_create_##kind##_ctx) create = next_symbol(__func__); \
	struct wcrypto_##kind##_ctx_setup copy = *setup; \
	if (copy.cb) { \
		atomic_store(&kind##_callback, copy.cb); \
		copy.cb = kind##_done; \
	} \
	return create(q, &copy); \
}

OBSERVE_CONTEXT(cipher, matches(CIPHER))
OBSERVE_CONTEXT(aead, matches(AEAD))
OBSERVE_CONTEXT(digest, matches(DIGEST) && digest_response(msg))
OBSERVE_CONTEXT(rsa, matches(RSA_OP))
OBSERVE_CONTEXT(ecc, ecc_response(msg))

/* Only HPRE has a 920lite BD selector. SEC retains the SDK's default layout. */
#define OBSERVE_REQUEST(kind, type, id, valid, stage) \
int wcrypto_do_##kind(void *ctx, struct wcrypto_##type##_op_data *op, void *tag) \
{ \
	__typeof__(&wcrypto_do_##kind) submit = next_symbol(__func__); \
	int ret; \
	if (!matches(id)) \
		return submit(ctx, op, tag); \
	attempts++; \
	if (!(valid)) failures++; \
	ret = submit(ctx, op, tag); \
	if (ret == -WD_EBUSY) return ret; \
	if (ret || (!tag && op->status != WD_SUCCESS)) { \
		failures++; \
	} else { \
		if (tag) submitted++; else completed++; \
		stages |= (stage); \
	} \
	return ret; \
}

OBSERVE_REQUEST(cipher, cipher, CIPHER, 1, 0)
OBSERVE_REQUEST(aead, aead, AEAD, aead_request(op), 1U << op->state)
OBSERVE_REQUEST(digest, digest, DIGEST, digest_request(op, tag), 1U << op->has_next)
OBSERVE_REQUEST(rsa, rsa, RSA_OP, op->bd_type == WCRYPTO_BD_HISI && rsa_request(ctx, op), 0)
OBSERVE_REQUEST(sm2, ecc, SM2, op->bd_type == WCRYPTO_BD_HISI, 0)
OBSERVE_REQUEST(ecdsa, ecc, ECDSA_OP, op->bd_type == WCRYPTO_BD_HISI, 0)
