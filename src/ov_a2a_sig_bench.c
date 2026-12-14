/*
 * OV-A2A-Sig benchmark using OpenSSL 3. The Ed25519/X25519 and SM2 suites
 * use explicit handshake signatures and HMAC key confirmation. The harness
 * measures primitive costs, multi-hop latency, and compact payload sizes.
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/err.h>

#define MAX_HOPS 10
#define CORRECTNESS_TRIALS 2000
#define BENCH_TRIALS 500
#define PRIM_TRIALS 1000

static const uint8_t SM2_DEFAULT_ID[] = "1234567812345678";
static const size_t  SM2_DEFAULT_ID_LEN = 16;

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct {
    double mean;
    double median;
    double iqr;
    double p95;
} Stats;

static Stats compute_stats(double *arr, size_t n) {
    Stats s = {0, 0, 0, 0};
    if (n == 0) return s;
    double sum = 0.0;
    for (size_t i = 0; i < n; i++) sum += arr[i];
    s.mean = sum / (double)n;
    qsort(arr, n, sizeof(double), cmp_double);
    s.median = (n % 2 == 1) ? arr[n / 2] : 0.5 * (arr[n / 2 - 1] + arr[n / 2]);
    double q1 = arr[n / 4];
    double q3 = arr[(3 * n) / 4];
    s.iqr = q3 - q1;
    size_t idx95 = (size_t)((double)(n - 1) * 0.95);
    s.p95 = arr[idx95];
    return s;
}

static void die_ssl(const char *msg) {
    fprintf(stderr, "FATAL OpenSSL error at %s:\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

/* ===== Hash, HMAC, HKDF helpers ===== */
static void do_hash(const EVP_MD *md, const uint8_t *in, size_t inlen, uint8_t out[32]) {
    unsigned int outlen = 0;
    if (EVP_Digest(in, inlen, out, &outlen, md, NULL) != 1 || outlen != 32) {
        die_ssl("EVP_Digest");
    }
}

static void do_hmac(const char *md_name, const uint8_t *key, size_t keylen,
                    const uint8_t *msg, size_t msglen, uint8_t out[32]) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) die_ssl("EVP_MAC_fetch");
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    if (!ctx) die_ssl("EVP_MAC_CTX_new");
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)md_name, 0);
    params[1] = OSSL_PARAM_construct_end();
    size_t outlen = 0;
    if (EVP_MAC_init(ctx, key, keylen, params) != 1 ||
        EVP_MAC_update(ctx, msg, msglen) != 1 ||
        EVP_MAC_final(ctx, out, &outlen, 32) != 1 || outlen != 32) {
        die_ssl("EVP_MAC");
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
}

static void do_hkdf(const char *md_name, const uint8_t *ikm, size_t ikmlen,
                    const uint8_t *salt, size_t saltlen,
                    const char *info, uint8_t out[32]) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) die_ssl("EVP_KDF_fetch");
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) die_ssl("EVP_KDF_CTX_new");
    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)md_name, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info));
    params[4] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(kctx, out, 32, params) != 1) die_ssl("EVP_KDF_derive");
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
}

/* ===== Suite Abstraction (Suite-INT vs Suite-GM) ===== */
typedef enum { SUITE_INT = 0, SUITE_GM = 1 } SuiteType;

typedef struct {
    SuiteType type;
    EVP_PKEY *sig_key;
    uint8_t   sk_seed[32]; /* static secret material mixed into NAXOS scalar */
    uint32_t  id;
} AgentKey;

static EVP_PKEY *gen_sig_key(SuiteType st) {
    EVP_PKEY *k = NULL;
    if (st == SUITE_INT) {
        k = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    } else {
        k = EVP_PKEY_Q_keygen(NULL, NULL, "SM2");
    }
    if (!k) die_ssl("gen_sig_key");
    return k;
}

static void sign_msg(SuiteType st, EVP_PKEY *key, const uint8_t *msg, size_t msglen,
                     uint8_t *sig, size_t *siglen) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    if (!mctx) die_ssl("EVP_MD_CTX_new");
    const EVP_MD *md = (st == SUITE_INT) ? NULL : EVP_sm3();
    if (EVP_DigestSignInit(mctx, &pctx, md, NULL, key) != 1) die_ssl("DigestSignInit");
    if (st == SUITE_GM) {
        if (EVP_PKEY_CTX_set1_id(pctx, SM2_DEFAULT_ID, (int)SM2_DEFAULT_ID_LEN) <= 0)
            die_ssl("set1_id sign");
    }
    if (EVP_DigestSign(mctx, sig, siglen, msg, msglen) != 1) die_ssl("DigestSign");
    EVP_MD_CTX_free(mctx);
}

static int verify_msg(SuiteType st, EVP_PKEY *key, const uint8_t *msg, size_t msglen,
                      const uint8_t *sig, size_t siglen) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    if (!mctx) die_ssl("EVP_MD_CTX_new");
    const EVP_MD *md = (st == SUITE_INT) ? NULL : EVP_sm3();
    if (EVP_DigestVerifyInit(mctx, &pctx, md, NULL, key) != 1) die_ssl("DigestVerifyInit");
    if (st == SUITE_GM) {
        if (EVP_PKEY_CTX_set1_id(pctx, SM2_DEFAULT_ID, (int)SM2_DEFAULT_ID_LEN) <= 0)
            die_ssl("set1_id verify");
    }
    int ok = EVP_DigestVerify(mctx, sig, siglen, msg, msglen);
    EVP_MD_CTX_free(mctx);
    return (ok == 1);
}

/* Unified ephemeral DH handle: X25519 uses EVP_PKEY, SM2 uses NID_sm2 BIGNUM + EC_GROUP */
typedef struct {
    SuiteType type;
    EVP_PKEY *x25519_key;
    BIGNUM   *sm2_priv;
} EphKey;

static void eph_key_free(EphKey *ek) {
    if (!ek) return;
    if (ek->x25519_key) EVP_PKEY_free(ek->x25519_key);
    if (ek->sm2_priv) BN_clear_free(ek->sm2_priv);
    free(ek);
}

/* NAXOS ephemeral keygen: e = H("ov-eph" || x || sk_seed), pub = g^e */
static EphKey *naxos_eph_keygen(SuiteType st, const uint8_t x[32], const uint8_t sk_seed[32],
                                uint8_t pub_out[65], size_t *pub_len) {
    const EVP_MD *md = (st == SUITE_INT) ? EVP_sha256() : EVP_sm3();
    uint8_t buf[6 + 32 + 32];
    memcpy(buf, "ov-eph", 6);
    memcpy(buf + 6, x, 32);
    memcpy(buf + 38, sk_seed, 32);
    uint8_t e_bytes[32];
    do_hash(md, buf, sizeof(buf), e_bytes);

    EphKey *ek = (EphKey *)calloc(1, sizeof(EphKey));
    if (!ek) exit(1);
    ek->type = st;

    if (st == SUITE_INT) {
        ek->x25519_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, e_bytes, 32);
        if (!ek->x25519_key) die_ssl("X25519 raw priv");
        *pub_len = 32;
        if (EVP_PKEY_get_raw_public_key(ek->x25519_key, pub_out, pub_len) != 1) die_ssl("X25519 raw pub");
        return ek;
    } else {
        /* Real SM2-curve scalar multiplication (GM/T 0003.2) via OpenSSL NID_sm2 EC_GROUP */
        EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_sm2);
        if (!grp) die_ssl("EC_GROUP NID_sm2");
        const BIGNUM *order = EC_GROUP_get0_order(grp);
        BIGNUM *priv = BN_bin2bn(e_bytes, 32, NULL);
        BIGNUM *order_m1 = BN_dup(order);
        BN_CTX *bnctx = BN_CTX_new();
        BN_sub_word(order_m1, 1);
        BN_mod(priv, priv, order_m1, bnctx);
        BN_add_word(priv, 1); /* guaranteed in [1, n-1] */

        EC_POINT *pub_pt = EC_POINT_new(grp);
        if (EC_POINT_mul(grp, pub_pt, priv, NULL, NULL, bnctx) != 1) die_ssl("SM2 EC_POINT_mul");
        *pub_len = EC_POINT_point2oct(grp, pub_pt, POINT_CONVERSION_UNCOMPRESSED, pub_out, 65, bnctx);
        if (*pub_len != 65) die_ssl("SM2 point2oct");

        ek->sm2_priv = priv;
        EC_POINT_free(pub_pt);
        BN_free(order_m1);
        BN_CTX_free(bnctx);
        EC_GROUP_free(grp);
        return ek;
    }
}

static void ecdh_derive_from_pub(const EphKey *my_key, const uint8_t *peer_pub, size_t peer_len,
                                 uint8_t ss[32]) {
    if (my_key->type == SUITE_INT) {
        EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, peer_len);
        if (!peer) die_ssl("X25519 import pub");
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(my_key->x25519_key, NULL);
        if (!dctx) die_ssl("X25519 ECDH ctx");
        size_t sslen = 32;
        if (EVP_PKEY_derive_init(dctx) <= 0 ||
            EVP_PKEY_derive_set_peer(dctx, peer) <= 0 ||
            EVP_PKEY_derive(dctx, ss, &sslen) <= 0 || sslen != 32) {
            die_ssl("X25519 ECDH derive");
        }
        EVP_PKEY_CTX_free(dctx);
        EVP_PKEY_free(peer);
    } else {
        EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_sm2);
        if (!grp) die_ssl("SM2 ECDH grp");
        BN_CTX *bnctx = BN_CTX_new();
        EC_POINT *peer_pt = EC_POINT_new(grp);
        EC_POINT *ss_pt = EC_POINT_new(grp);
        BIGNUM *x_coord = BN_new();
        if (EC_POINT_oct2point(grp, peer_pt, peer_pub, peer_len, bnctx) != 1 ||
            EC_POINT_mul(grp, ss_pt, NULL, peer_pt, my_key->sm2_priv, bnctx) != 1 ||
            EC_POINT_get_affine_coordinates(grp, ss_pt, x_coord, NULL, bnctx) != 1) {
            die_ssl("SM2 ECDH mul");
        }
        if (BN_bn2binpad(x_coord, ss, 32) != 32) die_ssl("SM2 bn2binpad");
        BN_free(x_coord);
        EC_POINT_free(ss_pt);
        EC_POINT_free(peer_pt);
        BN_CTX_free(bnctx);
        EC_GROUP_free(grp);
    }
}

/* ===== OV-A2A Protocol Data Structures ===== */
typedef struct {
    uint8_t  ctx_id[16];
    uint64_t epoch;
    uint32_t origin_id;
    uint32_t next_id;
    uint64_t max_amount;   /* monotonic ceiling: child <= parent */
    uint32_t perm_mask;    /* monotonic bitmask: (child & ~parent) == 0 */
    uint64_t exp_ts;
} RootBody;

typedef struct {
    uint8_t  prev_hash[32];
    uint8_t  ctx_id[16];
    uint64_t epoch;
    uint32_t caller_id;
    uint32_t callee_id;
    uint64_t max_amount;
    uint32_t perm_mask;
    uint8_t  nonce[16];
} HopBody;

typedef struct {
    RootBody root;
    uint8_t  root_sig[96];
    size_t   root_sig_len;
    size_t   num_hops;
    HopBody  hops[MAX_HOPS];
    uint8_t  hop_sigs[MAX_HOPS][96];
    size_t   hop_sig_lens[MAX_HOPS];
} DelegationChain;

typedef struct {
    uint8_t  tr_hash[32];
    uint8_t  sk_caller[32];
    uint8_t  sk_callee[32];
    size_t   wire_bytes_compact;
    size_t   wire_bytes_json_est;
} RunOutcome;

/* Compute SHA-256 or SM3 digest of delegation chain up to hop count k */
static void hash_chain(SuiteType st, const DelegationChain *c, size_t k, uint8_t out[32]) {
    const EVP_MD *md = (st == SUITE_INT) ? EVP_sha256() : EVP_sm3();
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outlen = 0;
    EVP_DigestInit_ex(ctx, md, NULL);
    EVP_DigestUpdate(ctx, &c->root, sizeof(RootBody));
    EVP_DigestUpdate(ctx, c->root_sig, c->root_sig_len);
    for (size_t i = 0; i < k; i++) {
        EVP_DigestUpdate(ctx, &c->hops[i], sizeof(HopBody));
        EVP_DigestUpdate(ctx, c->hop_sigs[i], c->hop_sig_lens[i]);
    }
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
}

/* Verify entire delegation chain + monotonic attenuation + context + revocation */
static int verify_chain(SuiteType st, const DelegationChain *c, AgentKey *agents,
                        const uint8_t expected_ctx[16], uint64_t revoked_epoch) {
    /* 1. Revocation check (fail-closed) */
    if (c->root.epoch <= revoked_epoch) return 0;
    /* 2. Context binding check */
    if (memcmp(c->root.ctx_id, expected_ctx, 16) != 0) return 0;
    /* 3. Verify origin signature directly with A0's public key */
    if (!verify_msg(st, agents[0].sig_key, (const uint8_t *)&c->root, sizeof(RootBody),
                    c->root_sig, c->root_sig_len)) return 0;

    uint64_t cur_amt = c->root.max_amount;
    uint32_t cur_mask = c->root.perm_mask;
    uint32_t expected_caller = c->root.next_id;

    for (size_t i = 0; i < c->num_hops; i++) {
        const HopBody *hb = &c->hops[i];
        /* Context & epoch binding across every hop */
        if (memcmp(hb->ctx_id, c->root.ctx_id, 16) != 0) return 0;
        if (hb->epoch != c->root.epoch) return 0;
        if (hb->caller_id != expected_caller) return 0;
        /* Chain digest continuity */
        uint8_t prev_h[32];
        hash_chain(st, c, i, prev_h);
        if (memcmp(hb->prev_hash, prev_h, 32) != 0) return 0;
        /* Explicit monotonic scope attenuation: amount_i <= amount_{i-1} AND perm_i subset perm_{i-1} */
        if (hb->max_amount > cur_amt) return 0;
        if ((hb->perm_mask & ~cur_mask) != 0) return 0;
        /* Verify hop signature with caller's static public key */
        if (!verify_msg(st, agents[hb->caller_id].sig_key, (const uint8_t *)hb, sizeof(HopBody),
                        c->hop_sigs[i], c->hop_sig_lens[i])) return 0;

        cur_amt = hb->max_amount;
        cur_mask = hb->perm_mask;
        expected_caller = hb->callee_id;
    }
    return 1;
}

typedef enum {
    ATTACK_NONE = 0,
    ATTACK_TAMPER_ROOT_AMOUNT = 1,
    ATTACK_WIDEN_SCOPE = 2,
    ATTACK_CROSS_CONTEXT = 3,
    ATTACK_REVOKED_EPOCH = 4,
    ATTACK_TAMPER_CONF_TAG = 5
} AttackMode;

/* Execute H authenticated hops between H + 1 agents. */
static int run_ova2a_workflow(SuiteType st, AgentKey *agents, size_t H,
                              AttackMode atk, RunOutcome *out) {
    const EVP_MD *md = (st == SUITE_INT) ? EVP_sha256() : EVP_sm3();
    const char *md_name = (st == SUITE_INT) ? "SHA256" : "SM3";

    DelegationChain c;
    memset(&c, 0, sizeof(c));
    RAND_bytes(c.root.ctx_id, 16);
    c.root.epoch = 100;
    c.root.origin_id = 0;
    c.root.next_id = 1;
    c.root.max_amount = 120;        /* Initial authorization limit. */
    c.root.perm_mask  = 0x0F;       /* 4 permissions */
    c.root.exp_ts     = 1800000000ULL;

    c.root_sig_len = sizeof(c.root_sig);
    sign_msg(st, agents[0].sig_key, (const uint8_t *)&c.root, sizeof(RootBody),
             c.root_sig, &c.root_sig_len);

    uint8_t expected_ctx[16];
    memcpy(expected_ctx, c.root.ctx_id, 16);
    uint64_t revoked_epoch = (atk == ATTACK_REVOKED_EPOCH) ? 100 : 99;

    size_t total_compact_bytes = 0;

    /* Hop 0 carries the root certificate. Hop k adds the kth delegation
     * certificate to the chain from A_k to A_{k+1}. */
    for (size_t hop = 0; hop < H; hop++) {
        uint32_t caller = (uint32_t)hop;
        uint32_t callee = (uint32_t)(hop + 1);

        if (hop > 0) {
            size_t idx = hop - 1;
            c.num_hops = idx + 1;
            HopBody *hb = &c.hops[idx];
            hash_chain(st, &c, idx, hb->prev_hash);
            memcpy(hb->ctx_id, c.root.ctx_id, 16);
            hb->epoch = c.root.epoch;
            hb->caller_id = caller;
            hb->callee_id = callee;
            /* Monotonic attenuation: narrow permissions/amount on each hop */
            hb->max_amount = (idx == 0) ? 120 : 100;
            hb->perm_mask  = (idx == 0) ? 0x07 : 0x03;
            RAND_bytes(hb->nonce, 16);

            /* Apply the selected negative test on the final hop. */
            if (hop == H - 1) {
                if (atk == ATTACK_TAMPER_ROOT_AMOUNT) {
                    c.root.max_amount = 9000; /* EUR 120 -> EUR 9000 */
                } else if (atk == ATTACK_WIDEN_SCOPE) {
                    hb->perm_mask = 0x1F; /* adds unauthorized bit 0x10 */
                } else if (atk == ATTACK_CROSS_CONTEXT) {
                    hb->ctx_id[0] ^= 0xFF; /* cross-client context substitution */
                }
            }

            c.hop_sig_lens[idx] = sizeof(c.hop_sigs[idx]);
            sign_msg(st, agents[caller].sig_key, (const uint8_t *)hb, sizeof(HopBody),
                     c.hop_sigs[idx], &c.hop_sig_lens[idx]);
        }

        /* Compute chain hash for this hop */
        uint8_t h_chain[32];
        hash_chain(st, &c, c.num_hops, h_chain);

        /* Flight 1: Caller generates NAXOS ephemeral X and nonce n1 */
        uint8_t x_rand[32], n1[16], X_pub[65];
        size_t X_len = 0;
        RAND_bytes(x_rand, 32);
        RAND_bytes(n1, 16);
        EphKey *eph_c = naxos_eph_keygen(st, x_rand, agents[caller].sk_seed, X_pub, &X_len);

        /* Flight 2: Callee verifies delegation chain first (fail-closed) */
        if (!verify_chain(st, &c, agents, expected_ctx, revoked_epoch)) {
            eph_key_free(eph_c);
            return 0;
        }

        uint8_t y_rand[32], Y_pub[65];
        size_t Y_len = 0;
        RAND_bytes(y_rand, 32);
        EphKey *eph_s = naxos_eph_keygen(st, y_rand, agents[callee].sk_seed, Y_pub, &Y_len);

        uint8_t dh_s[32];
        ecdh_derive_from_pub(eph_s, X_pub, X_len, dh_s);

        /* Transcript hash tr = H("ov-tr" || caller || callee || ctx || epoch || h_chain || n1 || X || Y) */
        uint8_t tr_buf[5 + 8 + 16 + 8 + 32 + 16 + 65 + 65];
        size_t pos = 0;
        memcpy(tr_buf + pos, "ov-tr", 5); pos += 5;
        memcpy(tr_buf + pos, &caller, 4); pos += 4;
        memcpy(tr_buf + pos, &callee, 4); pos += 4;
        memcpy(tr_buf + pos, c.root.ctx_id, 16); pos += 16;
        memcpy(tr_buf + pos, &c.root.epoch, 8); pos += 8;
        memcpy(tr_buf + pos, h_chain, 32); pos += 32;
        memcpy(tr_buf + pos, n1, 16); pos += 16;
        memcpy(tr_buf + pos, X_pub, X_len); pos += X_len;
        memcpy(tr_buf + pos, Y_pub, Y_len); pos += Y_len;
        uint8_t tr[32];
        do_hash(md, tr_buf, pos, tr);

        /* Domain-separated KDF: SK ("ov-sess") and kappa ("ov-conf") */
        uint8_t sk_s[32], kappa_s[32];
        do_hkdf(md_name, dh_s, 32, tr, 32, "ov-sess", sk_s);
        do_hkdf(md_name, dh_s, 32, tr, 32, "ov-conf", kappa_s);

        uint8_t m2_in[38];
        memcpy(m2_in, "ov-m2:", 6); memcpy(m2_in + 6, tr, 32);
        uint8_t sig2[96]; size_t sig2_len = sizeof(sig2);
        sign_msg(st, agents[callee].sig_key, m2_in, sizeof(m2_in), sig2, &sig2_len);

        uint8_t s2c_in[36];
        memcpy(s2c_in, "s2c:", 4); memcpy(s2c_in + 4, tr, 32);
        uint8_t tag2[32];
        do_hmac(md_name, kappa_s, 32, s2c_in, sizeof(s2c_in), tag2);

        if (hop == H - 1 && atk == ATTACK_TAMPER_CONF_TAG) {
            tag2[0] ^= 0x01;
        }

        /* Flight 3: Caller verifies sig2, derives dh_c, SK, kappa, verifies tag2, sends sig3 + tag3 */
        if (!verify_msg(st, agents[callee].sig_key, m2_in, sizeof(m2_in), sig2, sig2_len)) {
            eph_key_free(eph_c); eph_key_free(eph_s);
            return 0;
        }
        uint8_t dh_c[32];
        ecdh_derive_from_pub(eph_c, Y_pub, Y_len, dh_c);

        uint8_t sk_c[32], kappa_c[32], tag2_chk[32];
        do_hkdf(md_name, dh_c, 32, tr, 32, "ov-sess", sk_c);
        do_hkdf(md_name, dh_c, 32, tr, 32, "ov-conf", kappa_c);
        do_hmac(md_name, kappa_c, 32, s2c_in, sizeof(s2c_in), tag2_chk);
        if (CRYPTO_memcmp(tag2, tag2_chk, 32) != 0) {
            eph_key_free(eph_c); eph_key_free(eph_s);
            return 0;
        }

        uint8_t m3_in[38];
        memcpy(m3_in, "ov-m3:", 6); memcpy(m3_in + 6, tr, 32);
        uint8_t sig3[96]; size_t sig3_len = sizeof(sig3);
        sign_msg(st, agents[caller].sig_key, m3_in, sizeof(m3_in), sig3, &sig3_len);

        uint8_t c2s_in[36];
        memcpy(c2s_in, "c2s:", 4); memcpy(c2s_in + 4, tr, 32);
        uint8_t tag3[32], tag3_chk[32];
        do_hmac(md_name, kappa_c, 32, c2s_in, sizeof(c2s_in), tag3);

        /* Callee verifies sig3 + tag3 */
        if (!verify_msg(st, agents[caller].sig_key, m3_in, sizeof(m3_in), sig3, sig3_len)) {
            eph_key_free(eph_c); eph_key_free(eph_s);
            return 0;
        }
        do_hmac(md_name, kappa_s, 32, c2s_in, sizeof(c2s_in), tag3_chk);
        if (CRYPTO_memcmp(tag3, tag3_chk, 32) != 0) {
            eph_key_free(eph_c); eph_key_free(eph_s);
            return 0;
        }

        /* Count compact payload bytes for the final hop. */
        size_t chain_bytes = sizeof(RootBody) + c.root_sig_len;
        for (size_t j = 0; j < c.num_hops; j++) {
            chain_bytes += sizeof(HopBody) + c.hop_sig_lens[j];
        }
        size_t hop_bytes = chain_bytes + X_len + 16 + Y_len + sig2_len + 32 + sig3_len + 32;
        if (hop == H - 1) {
            total_compact_bytes = hop_bytes;
            memcpy(out->tr_hash, tr, 32);
            memcpy(out->sk_caller, sk_c, 32);
            memcpy(out->sk_callee, sk_s, 32);
        }

        eph_key_free(eph_c);
        eph_key_free(eph_s);
    }

    out->wire_bytes_compact = total_compact_bytes;
    /* Estimate Base64 expansion, 260 bytes of JSON overhead, and a
     * 513-byte application payload. */
    out->wire_bytes_json_est = 513 + (size_t)((double)total_compact_bytes * 1.34) + 260;
    return 1;
}

/* C/OpenSSL benchmark of the C3 baseline from Donno et al.
 * Per hop:
 *   - C1: Ed25519 sign + verify CallerContext (~160B)
 *   - C2: SHA-256 H(C0), H(A) + HMAC-SHA256 sign + verify EA (~320B + 64B*hop)
 *   - C3: SHA-256 H(text), H(metadata) + Ed25519 sign + verify S_ij (~180B)
 */
static void run_baseline_c3_workflow(AgentKey *agents_int, size_t H, const uint8_t kA[32]) {
    uint8_t caller_ctx[160], auth_det[128], req_text[256], ea_buf[1024], s_ij[160];
    uint8_t h_c0[32], h_a[32], h_txt[32], h_meta[32], tau_a[32], tau_chk[32];
    uint8_t sig_c[64], sig_s[64];
    memset(ea_buf, 0, sizeof(ea_buf));
    memset(s_ij, 0, sizeof(s_ij));
    RAND_bytes(caller_ctx, sizeof(caller_ctx));
    RAND_bytes(auth_det, sizeof(auth_det));
    RAND_bytes(req_text, sizeof(req_text));

    for (size_t hop = 0; hop < H; hop++) {
        uint32_t caller = (uint32_t)hop;
        /* C1 construct & verify */
        size_t sc_len = sizeof(sig_c);
        sign_msg(SUITE_INT, agents_int[caller].sig_key, caller_ctx, sizeof(caller_ctx), sig_c, &sc_len);
        /* C2 construct */
        do_hash(EVP_sha256(), caller_ctx, sizeof(caller_ctx), h_c0);
        do_hash(EVP_sha256(), auth_det, sizeof(auth_det), h_a);
        memcpy(ea_buf, h_c0, 32);
        memcpy(ea_buf + 32, h_a, 32);
        size_t ea_len = 160 + 64 * (hop + 1);
        if (ea_len > sizeof(ea_buf)) die_ssl("ea_buf bounds");
        do_hmac("SHA256", kA, 32, ea_buf, ea_len, tau_a);
        /* C3 construct */
        do_hash(EVP_sha256(), req_text, sizeof(req_text), h_txt);
        do_hash(EVP_sha256(), ea_buf, ea_len, h_meta);
        memcpy(s_ij, h_txt, 32);
        memcpy(s_ij + 32, h_meta, 32);
        size_t ss_len = sizeof(sig_s);
        sign_msg(SUITE_INT, agents_int[caller].sig_key, s_ij, sizeof(s_ij), sig_s, &ss_len);

        /* Receiver verifies C3 -> C1 -> C2 */
        if (!verify_msg(SUITE_INT, agents_int[caller].sig_key, s_ij, sizeof(s_ij), sig_s, ss_len)) die_ssl("C3 verify");
        if (!verify_msg(SUITE_INT, agents_int[caller].sig_key, caller_ctx, sizeof(caller_ctx), sig_c, sc_len)) die_ssl("C1 verify");
        do_hmac("SHA256", kA, 32, ea_buf, ea_len, tau_chk);
        if (CRYPTO_memcmp(tau_a, tau_chk, 32) != 0) die_ssl("C2 hmac");
        do_hash(EVP_sha256(), auth_det, sizeof(auth_det), h_a);
    }
}

/* Benchmark individual primitives (microseconds) */
typedef struct {
    double keygen_us;
    double sign_us;
    double verify_us;
    double eph_keygen_us;
    double ecdh_us;
    double hkdf_us;
    double hmac_us;
} PrimStats;

static PrimStats bench_primitives(SuiteType st) {
    PrimStats ps = {0};
    double t[PRIM_TRIALS];
    uint8_t msg[128], sig[96], x[32], sks[32], pub[65], ss[32], out[32];
    RAND_bytes(msg, sizeof(msg));
    RAND_bytes(x, 32);
    RAND_bytes(sks, 32);
    const char *md_name = (st == SUITE_INT) ? "SHA256" : "SM3";

    /* Keygen */
    for (int i = 0; i < PRIM_TRIALS; i++) {
        double t0 = now_us();
        EVP_PKEY *k = gen_sig_key(st);
        t[i] = now_us() - t0;
        EVP_PKEY_free(k);
    }
    ps.keygen_us = compute_stats(t, PRIM_TRIALS).median;

    EVP_PKEY *k = gen_sig_key(st);
    size_t slen = sizeof(sig);
    for (int i = 0; i < PRIM_TRIALS; i++) {
        slen = sizeof(sig);
        double t0 = now_us();
        sign_msg(st, k, msg, sizeof(msg), sig, &slen);
        t[i] = now_us() - t0;
    }
    ps.sign_us = compute_stats(t, PRIM_TRIALS).median;

    for (int i = 0; i < PRIM_TRIALS; i++) {
        double t0 = now_us();
        if (!verify_msg(st, k, msg, sizeof(msg), sig, slen)) die_ssl("prim verify");
        t[i] = now_us() - t0;
    }
    ps.verify_us = compute_stats(t, PRIM_TRIALS).median;
    EVP_PKEY_free(k);

    size_t plen = 0;
    for (int i = 0; i < PRIM_TRIALS; i++) {
        double t0 = now_us();
        EphKey *ek = naxos_eph_keygen(st, x, sks, pub, &plen);
        t[i] = now_us() - t0;
        eph_key_free(ek);
    }
    ps.eph_keygen_us = compute_stats(t, PRIM_TRIALS).median;

    EphKey *ek1 = naxos_eph_keygen(st, x, sks, pub, &plen);
    RAND_bytes(x, 32);
    EphKey *ek2 = naxos_eph_keygen(st, x, sks, pub, &plen);
    for (int i = 0; i < PRIM_TRIALS; i++) {
        double t0 = now_us();
        ecdh_derive_from_pub(ek1, pub, plen, ss);
        t[i] = now_us() - t0;
    }
    ps.ecdh_us = compute_stats(t, PRIM_TRIALS).median;
    eph_key_free(ek1); eph_key_free(ek2);

    for (int i = 0; i < PRIM_TRIALS; i++) {
        double t0 = now_us();
        do_hkdf(md_name, ss, 32, x, 32, "ov-sess", out);
        t[i] = now_us() - t0;
    }
    ps.hkdf_us = compute_stats(t, PRIM_TRIALS).median;

    for (int i = 0; i < PRIM_TRIALS; i++) {
        double t0 = now_us();
        do_hmac(md_name, ss, 32, msg, sizeof(msg), out);
        t[i] = now_us() - t0;
    }
    ps.hmac_us = compute_stats(t, PRIM_TRIALS).median;

    return ps;
}

int main(int argc, char **argv) {
    const char *json_path = (argc > 1) ? argv[1] : "results/ov_a2a_sig_bench.json";
    FILE *fp = fopen(json_path, "w");
    if (!fp) { perror("fopen json"); return 1; }

    AgentKey agents_int[MAX_HOPS + 1];
    AgentKey agents_gm[MAX_HOPS + 1];
    for (int i = 0; i <= MAX_HOPS; i++) {
        agents_int[i].type = SUITE_INT;
        agents_int[i].sig_key = gen_sig_key(SUITE_INT);
        RAND_bytes(agents_int[i].sk_seed, 32);
        agents_int[i].id = (uint32_t)i;

        agents_gm[i].type = SUITE_GM;
        agents_gm[i].sig_key = gen_sig_key(SUITE_GM);
        RAND_bytes(agents_gm[i].sk_seed, 32);
        agents_gm[i].id = (uint32_t)i;
    }

    /* 1. Primitive benchmarks */
    PrimStats p_int = bench_primitives(SUITE_INT);
    PrimStats p_gm  = bench_primitives(SUITE_GM);

    /* Run correctness and rejection trials at three hops. */
    int pass_int = 0, pass_gm = 0;
    int rej_int[6] = {0}, rej_gm[6] = {0};
    RunOutcome ro;

    for (int i = 0; i < CORRECTNESS_TRIALS; i++) {
        if (run_ova2a_workflow(SUITE_INT, agents_int, 3, ATTACK_NONE, &ro) &&
            memcmp(ro.sk_caller, ro.sk_callee, 32) == 0) pass_int++;
        if (run_ova2a_workflow(SUITE_GM, agents_gm, 3, ATTACK_NONE, &ro) &&
            memcmp(ro.sk_caller, ro.sk_callee, 32) == 0) pass_gm++;
        for (int a = 1; a <= 5; a++) {
            if (!run_ova2a_workflow(SUITE_INT, agents_int, 3, (AttackMode)a, &ro)) rej_int[a]++;
            if (!run_ova2a_workflow(SUITE_GM,  agents_gm,  3, (AttackMode)a, &ro)) rej_gm[a]++;
        }
    }

    /* 3. End-to-End Multi-hop Benchmarks (H = 1, 2, 3, 5, 8, 10) */
    size_t hops_list[] = {1, 2, 3, 5, 8, 10};
    size_t n_hops_cfg = sizeof(hops_list) / sizeof(hops_list[0]);
    uint8_t kA[32];
    RAND_bytes(kA, 32);

    fprintf(fp, "{\n");
    fprintf(fp, "  \"primitives_us\": {\n");
    fprintf(fp, "    \"suite_int\": {\"keygen\": %.2f, \"sign\": %.2f, \"verify\": %.2f, \"eph_keygen\": %.2f, \"ecdh\": %.2f, \"hkdf\": %.2f, \"hmac\": %.2f},\n",
            p_int.keygen_us, p_int.sign_us, p_int.verify_us, p_int.eph_keygen_us, p_int.ecdh_us, p_int.hkdf_us, p_int.hmac_us);
    fprintf(fp, "    \"suite_gm\":  {\"keygen\": %.2f, \"sign\": %.2f, \"verify\": %.2f, \"eph_keygen\": %.2f, \"ecdh\": %.2f, \"hkdf\": %.2f, \"hmac\": %.2f}\n",
            p_gm.keygen_us, p_gm.sign_us, p_gm.verify_us, p_gm.eph_keygen_us, p_gm.ecdh_us, p_gm.hkdf_us, p_gm.hmac_us);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"correctness_2000\": {\"suite_int_pass\": %d, \"suite_gm_pass\": %d},\n", pass_int, pass_gm);
    fprintf(fp, "  \"negative_rejection_2000\": {\n");
    fprintf(fp, "    \"suite_int\": {\"tamper_root\": %d, \"widen_scope\": %d, \"cross_ctx\": %d, \"revoked_epoch\": %d, \"tamper_tag\": %d},\n",
            rej_int[1], rej_int[2], rej_int[3], rej_int[4], rej_int[5]);
    fprintf(fp, "    \"suite_gm\":  {\"tamper_root\": %d, \"widen_scope\": %d, \"cross_ctx\": %d, \"revoked_epoch\": %d, \"tamper_tag\": %d}\n",
            rej_gm[1], rej_gm[2], rej_gm[3], rej_gm[4], rej_gm[5]);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"multihop_bench\": [\n");

    printf("=== PRIMITIVES (median us) ===\n");
    printf("Suite-INT (Ed25519+X25519+SHA256): keygen=%.2f sign=%.2f verify=%.2f eph=%.2f ecdh=%.2f hkdf=%.2f hmac=%.2f\n",
           p_int.keygen_us, p_int.sign_us, p_int.verify_us, p_int.eph_keygen_us, p_int.ecdh_us, p_int.hkdf_us, p_int.hmac_us);
    printf("Suite-GM  (SM2+SM2-ECDHE+SM3):     keygen=%.2f sign=%.2f verify=%.2f eph=%.2f ecdh=%.2f hkdf=%.2f hmac=%.2f\n",
           p_gm.keygen_us, p_gm.sign_us, p_gm.verify_us, p_gm.eph_keygen_us, p_gm.ecdh_us, p_gm.hkdf_us, p_gm.hmac_us);
    printf("\n=== CORRECTNESS & NEGATIVE REJECTION (out of %d) ===\n", CORRECTNESS_TRIALS);
    printf("Suite-INT: pass=%d/%d | rej tamper_root=%d widen=%d cross_ctx=%d revoked=%d tag=%d\n",
           pass_int, CORRECTNESS_TRIALS, rej_int[1], rej_int[2], rej_int[3], rej_int[4], rej_int[5]);
    printf("Suite-GM:  pass=%d/%d | rej tamper_root=%d widen=%d cross_ctx=%d revoked=%d tag=%d\n",
           pass_gm, CORRECTNESS_TRIALS, rej_gm[1], rej_gm[2], rej_gm[3], rej_gm[4], rej_gm[5]);
    printf("\n=== END-TO-END MULTIHOP LATENCY (ms, median / P95) & WIRE BYTES ===\n");

    double t_base[BENCH_TRIALS], t_int[BENCH_TRIALS], t_gm[BENCH_TRIALS];
    for (size_t idx = 0; idx < n_hops_cfg; idx++) {
        size_t H = hops_list[idx];
        RunOutcome ro_int = {0}, ro_gm = {0};

        for (int r = 0; r < BENCH_TRIALS; r++) {
            double t0 = now_us();
            run_baseline_c3_workflow(agents_int, H, kA);
            t_base[r] = (now_us() - t0) / 1000.0;

            t0 = now_us();
            if (!run_ova2a_workflow(SUITE_INT, agents_int, H, ATTACK_NONE, &ro_int)) die_ssl("bench int");
            t_int[r] = (now_us() - t0) / 1000.0;

            t0 = now_us();
            if (!run_ova2a_workflow(SUITE_GM, agents_gm, H, ATTACK_NONE, &ro_gm)) die_ssl("bench gm");
            t_gm[r] = (now_us() - t0) / 1000.0;
        }
        Stats sb = compute_stats(t_base, BENCH_TRIALS);
        Stats si = compute_stats(t_int, BENCH_TRIALS);
        Stats sg = compute_stats(t_gm, BENCH_TRIALS);
        double ratio_int = si.median / sb.median;
        double ratio_gm  = sg.median / sb.median;

        printf("H=%2zu | Base-C3(C)=%.3fms(P95=%.3f) | OV-INT=%.3fms(P95=%.3f, %.2fx C3, %zuB bin/%zuB json) | OV-GM=%.3fms(P95=%.3f, %.2fx C3, %zuB bin/%zuB json)\n",
               H, sb.median, sb.p95,
               si.median, si.p95, ratio_int, ro_int.wire_bytes_compact, ro_int.wire_bytes_json_est,
               sg.median, sg.p95, ratio_gm,  ro_gm.wire_bytes_compact,  ro_gm.wire_bytes_json_est);

        fprintf(fp, "    {\"hops\": %zu, \"base_c3_c_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f}, "
                    "\"ov_int_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f, \"ratio_vs_c3_c\": %.4f, \"wire_compact_B\": %zu, \"wire_json_est_B\": %zu}, "
                    "\"ov_gm_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f, \"ratio_vs_c3_c\": %.4f, \"wire_compact_B\": %zu, \"wire_json_est_B\": %zu}}%s\n",
                H, sb.median, sb.iqr, sb.p95,
                si.median, si.iqr, si.p95, ratio_int, ro_int.wire_bytes_compact, ro_int.wire_bytes_json_est,
                sg.median, sg.iqr, sg.p95, ratio_gm,  ro_gm.wire_bytes_compact,  ro_gm.wire_bytes_json_est,
                (idx + 1 < n_hops_cfg) ? "," : "");
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);

    for (int i = 0; i <= MAX_HOPS; i++) {
        EVP_PKEY_free(agents_int[i].sig_key);
        EVP_PKEY_free(agents_gm[i].sig_key);
    }
    return 0;
}
