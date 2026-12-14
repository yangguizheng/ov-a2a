/*
 * OV-A2A benchmark using OpenSSL 3. The international, P-256, and SM2 suites
 * combine signed delegation with NAXOS-3-DH and HMAC key confirmation.
 * Ed25519 and P-256 C3 benchmarks provide local comparison measurements.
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
#include <openssl/err.h>

#define MAX_HOPS 10
#define CORRECTNESS_TRIALS 2000
#define BENCH_TRIALS 500
#define PRIM_TRIALS 1000

static const uint8_t SM2_DEFAULT_ID[] = "1234567812345678";
static const size_t  SM2_DEFAULT_ID_LEN = 16;

/* Reuse provider handles and curve objects across benchmark trials. */
static EVP_MAC  *g_hmac_alg = NULL;
static EVP_KDF  *g_hkdf_alg = NULL;
static EC_GROUP *g_grp_p256 = NULL;
static EC_GROUP *g_grp_sm2  = NULL;
static BN_CTX   *g_bnctx    = NULL;

static void init_crypto_globals(void) {
    g_hmac_alg = EVP_MAC_fetch(NULL, "HMAC", NULL);
    g_hkdf_alg = EVP_KDF_fetch(NULL, "HKDF", NULL);
    g_grp_p256 = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    g_grp_sm2  = EC_GROUP_new_by_curve_name(NID_sm2);
    g_bnctx    = BN_CTX_new();
    if (!g_hmac_alg || !g_hkdf_alg || !g_grp_p256 || !g_grp_sm2 || !g_bnctx) {
        fprintf(stderr, "Failed to initialize OpenSSL globals\n");
        exit(1);
    }
}

static void free_crypto_globals(void) {
    BN_CTX_free(g_bnctx);
    EC_GROUP_free(g_grp_sm2);
    EC_GROUP_free(g_grp_p256);
    EVP_KDF_free(g_hkdf_alg);
    EVP_MAC_free(g_hmac_alg);
}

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
    s.iqr = arr[(3 * n) / 4] - arr[n / 4];
    s.p95 = arr[(size_t)((double)(n - 1) * 0.95)];
    return s;
}

static void die_ssl(const char *msg) {
    fprintf(stderr, "FATAL OpenSSL error at %s:\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void do_hash(const EVP_MD *md, const uint8_t *in, size_t inlen, uint8_t out[32]) {
    unsigned int outlen = 0;
    if (EVP_Digest(in, inlen, out, &outlen, md, NULL) != 1 || outlen != 32) die_ssl("EVP_Digest");
}

static void do_hmac(const char *md_name, const uint8_t *key, size_t keylen,
                    const uint8_t *msg, size_t msglen, uint8_t out[32]) {
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(g_hmac_alg);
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
}

static void do_hkdf(const char *md_name, const uint8_t *ikm, size_t ikmlen,
                    const uint8_t *salt, size_t saltlen,
                    const char *info, uint8_t out[32]) {
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(g_hkdf_alg);
    if (!kctx) die_ssl("EVP_KDF_CTX_new");
    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)md_name, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info));
    params[4] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(kctx, out, 32, params) != 1) die_ssl("EVP_KDF_derive");
    EVP_KDF_CTX_free(kctx);
}

/* ===== Suite Abstraction (INT=Ed25519+X25519, P256=ECDSA-P256+P256, GM=SM2+SM3) ===== */
typedef enum { SUITE_INT = 0, SUITE_P256 = 1, SUITE_GM = 2 } SuiteType;

typedef struct {
    SuiteType type;
    EVP_PKEY *sig_key;
    /* Static DH keypair (sk_dh, pk_dh) for NAXOS-3-DH */
    EVP_PKEY *x25519_dh;
    BIGNUM   *ec_dh_priv;
    EC_POINT *ec_dh_pub_pt;
    uint8_t   dh_pub_bytes[65];
    size_t    dh_pub_len;
    uint8_t   dh_priv_bytes[32]; /* mixed into NAXOS e = H("ov2-eph" || r || sk_dh) */
    uint32_t  id;
} AgentKey;

static const EVP_MD *suite_md(SuiteType st) {
    return (st == SUITE_GM) ? EVP_sm3() : EVP_sha256();
}

static const char *suite_md_name(SuiteType st) {
    return (st == SUITE_GM) ? "SM3" : "SHA256";
}

static EC_GROUP *suite_ec_grp(SuiteType st) {
    return (st == SUITE_P256) ? g_grp_p256 : g_grp_sm2;
}

static void init_agent_key(AgentKey *ag, SuiteType st, uint32_t id) {
    memset(ag, 0, sizeof(*ag));
    ag->type = st;
    ag->id = id;
    if (st == SUITE_INT) {
        ag->sig_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
        RAND_bytes(ag->dh_priv_bytes, 32);
        ag->x25519_dh = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, ag->dh_priv_bytes, 32);
        ag->dh_pub_len = 32;
        if (!ag->sig_key || !ag->x25519_dh ||
            EVP_PKEY_get_raw_public_key(ag->x25519_dh, ag->dh_pub_bytes, &ag->dh_pub_len) != 1)
            die_ssl("init SUITE_INT");
    } else {
        if (st == SUITE_P256) {
            ag->sig_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
        } else {
            ag->sig_key = EVP_PKEY_Q_keygen(NULL, NULL, "SM2");
        }
        if (!ag->sig_key) die_ssl("init sig_key EC/SM2");

        EC_GROUP *grp = suite_ec_grp(st);
        const BIGNUM *order = EC_GROUP_get0_order(grp);
        BIGNUM *ord_m1 = BN_dup(order);
        BN_sub_word(ord_m1, 1);
        RAND_bytes(ag->dh_priv_bytes, 32);
        ag->ec_dh_priv = BN_bin2bn(ag->dh_priv_bytes, 32, NULL);
        BN_mod(ag->ec_dh_priv, ag->ec_dh_priv, ord_m1, g_bnctx);
        BN_add_word(ag->ec_dh_priv, 1);
        BN_bn2binpad(ag->ec_dh_priv, ag->dh_priv_bytes, 32);
        ag->ec_dh_pub_pt = EC_POINT_new(grp);
        if (EC_POINT_mul(grp, ag->ec_dh_pub_pt, ag->ec_dh_priv, NULL, NULL, g_bnctx) != 1)
            die_ssl("init EC dh pub");
        ag->dh_pub_len = EC_POINT_point2oct(grp, ag->ec_dh_pub_pt, POINT_CONVERSION_COMPRESSED,
                                            ag->dh_pub_bytes, 33, g_bnctx);
        if (ag->dh_pub_len != 33) die_ssl("init EC point2oct");
        BN_free(ord_m1);
    }
}

static void free_agent_key(AgentKey *ag) {
    if (ag->sig_key) EVP_PKEY_free(ag->sig_key);
    if (ag->x25519_dh) EVP_PKEY_free(ag->x25519_dh);
    if (ag->ec_dh_priv) BN_clear_free(ag->ec_dh_priv);
    if (ag->ec_dh_pub_pt) EC_POINT_free(ag->ec_dh_pub_pt);
}

static void sign_msg(SuiteType st, EVP_PKEY *key, const uint8_t *msg, size_t msglen,
                     uint8_t *sig, size_t *siglen) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    const EVP_MD *md = (st == SUITE_INT) ? NULL : suite_md(st);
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
    const EVP_MD *md = (st == SUITE_INT) ? NULL : suite_md(st);
    if (EVP_DigestVerifyInit(mctx, &pctx, md, NULL, key) != 1) die_ssl("DigestVerifyInit");
    if (st == SUITE_GM) {
        if (EVP_PKEY_CTX_set1_id(pctx, SM2_DEFAULT_ID, (int)SM2_DEFAULT_ID_LEN) <= 0)
            die_ssl("set1_id verify");
    }
    int ok = EVP_DigestVerify(mctx, sig, siglen, msg, msglen);
    EVP_MD_CTX_free(mctx);
    return (ok == 1);
}

/* Ephemeral NAXOS keypair handle */
typedef struct {
    SuiteType type;
    EVP_PKEY *x25519_eph;
    BIGNUM   *ec_priv;
    EC_POINT *ec_pub_pt;
} EphKey;

static void eph_free(EphKey *e) {
    if (!e) return;
    if (e->x25519_eph) EVP_PKEY_free(e->x25519_eph);
    if (e->ec_priv) BN_clear_free(e->ec_priv);
    if (e->ec_pub_pt) EC_POINT_free(e->ec_pub_pt);
    free(e);
}

static EphKey *naxos_eph_keygen(SuiteType st, const uint8_t r[32], const uint8_t sk_dh[32],
                                uint8_t pub_out[33], size_t *pub_len) {
    uint8_t buf[7 + 32 + 32];
    memcpy(buf, "ov2-eph", 7);
    memcpy(buf + 7, r, 32);
    memcpy(buf + 39, sk_dh, 32);
    uint8_t e_bytes[32];
    do_hash(suite_md(st), buf, sizeof(buf), e_bytes);

    EphKey *ek = (EphKey *)calloc(1, sizeof(EphKey));
    ek->type = st;
    if (st == SUITE_INT) {
        ek->x25519_eph = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, e_bytes, 32);
        *pub_len = 32;
        if (!ek->x25519_eph || EVP_PKEY_get_raw_public_key(ek->x25519_eph, pub_out, pub_len) != 1)
            die_ssl("X25519 eph");
    } else {
        EC_GROUP *grp = suite_ec_grp(st);
        const BIGNUM *order = EC_GROUP_get0_order(grp);
        BIGNUM *ord_m1 = BN_dup(order);
        BN_sub_word(ord_m1, 1);
        ek->ec_priv = BN_bin2bn(e_bytes, 32, NULL);
        BN_mod(ek->ec_priv, ek->ec_priv, ord_m1, g_bnctx);
        BN_add_word(ek->ec_priv, 1);
        ek->ec_pub_pt = EC_POINT_new(grp);
        if (EC_POINT_mul(grp, ek->ec_pub_pt, ek->ec_priv, NULL, NULL, g_bnctx) != 1)
            die_ssl("EC eph mul");
        *pub_len = EC_POINT_point2oct(grp, ek->ec_pub_pt, POINT_CONVERSION_COMPRESSED,
                                      pub_out, 33, g_bnctx);
        if (*pub_len != 33) die_ssl("EC eph oct");
        BN_free(ord_m1);
    }
    return ek;
}

static void x25519_dh_op(EVP_PKEY *priv, EVP_PKEY *peer_pub, uint8_t ss[32]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    size_t l = 32;
    if (!ctx || EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx, peer_pub) <= 0 ||
        EVP_PKEY_derive(ctx, ss, &l) <= 0 || l != 32) {
        die_ssl("x25519_dh_op");
    }
    EVP_PKEY_CTX_free(ctx);
}

static void ec_dh_op(EC_GROUP *grp, const BIGNUM *priv, const EC_POINT *peer_pt, uint8_t ss[32]) {
    EC_POINT *res = EC_POINT_new(grp);
    BIGNUM *x = BN_new();
    if (EC_POINT_mul(grp, res, NULL, peer_pt, priv, g_bnctx) != 1 ||
        EC_POINT_get_affine_coordinates(grp, res, x, NULL, g_bnctx) != 1 ||
        BN_bn2binpad(x, ss, 32) != 32) {
        die_ssl("ec_dh_op");
    }
    BN_free(x);
    EC_POINT_free(res);
}

/* Compute NAXOS-3-DH IKM = (dh_ee || dh_es || dh_se) = 96 bytes
 * is_caller=1: dh_ee=gy^e1, dh_es=pk2^e1, dh_se=gy^sk1
 * is_caller=0: dh_ee=gx^e2, dh_es=gx^sk2, dh_se=pk1^e2
 */
static void compute_naxos_3dh(SuiteType st, int is_caller,
                              const AgentKey *me, const AgentKey *peer,
                              const EphKey *my_eph, const uint8_t *peer_eph_pub, size_t peer_eph_len,
                              uint8_t ikm_out[96]) {
    if (st == SUITE_INT) {
        EVP_PKEY *peer_eph = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_eph_pub, peer_eph_len);
        EVP_PKEY *peer_stat = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer->dh_pub_bytes, peer->dh_pub_len);
        if (!peer_eph || !peer_stat) die_ssl("x25519 import");
        if (is_caller) {
            x25519_dh_op(my_eph->x25519_eph, peer_eph,  ikm_out + 0);   /* dh_ee */
            x25519_dh_op(my_eph->x25519_eph, peer_stat, ikm_out + 32);  /* dh_es */
            x25519_dh_op(me->x25519_dh,      peer_eph,  ikm_out + 64);  /* dh_se */
        } else {
            x25519_dh_op(my_eph->x25519_eph, peer_eph,  ikm_out + 0);   /* dh_ee */
            x25519_dh_op(me->x25519_dh,      peer_eph,  ikm_out + 32);  /* dh_es */
            x25519_dh_op(my_eph->x25519_eph, peer_stat, ikm_out + 64);  /* dh_se */
        }
        EVP_PKEY_free(peer_eph);
        EVP_PKEY_free(peer_stat);
    } else {
        EC_GROUP *grp = suite_ec_grp(st);
        EC_POINT *peer_eph_pt = EC_POINT_new(grp);
        if (EC_POINT_oct2point(grp, peer_eph_pt, peer_eph_pub, peer_eph_len, g_bnctx) != 1)
            die_ssl("ec peer eph oct2point");
        if (is_caller) {
            ec_dh_op(grp, my_eph->ec_priv, peer_eph_pt,       ikm_out + 0);   /* dh_ee */
            ec_dh_op(grp, my_eph->ec_priv, peer->ec_dh_pub_pt, ikm_out + 32); /* dh_es */
            ec_dh_op(grp, me->ec_dh_priv,  peer_eph_pt,       ikm_out + 64);  /* dh_se */
        } else {
            ec_dh_op(grp, my_eph->ec_priv, peer_eph_pt,       ikm_out + 0);   /* dh_ee */
            ec_dh_op(grp, me->ec_dh_priv,  peer_eph_pt,       ikm_out + 32);  /* dh_es */
            ec_dh_op(grp, my_eph->ec_priv, peer->ec_dh_pub_pt, ikm_out + 64); /* dh_se */
        }
        EC_POINT_free(peer_eph_pt);
    }
}

/* ===== OV-A2A Protocol Data Structures ===== */
typedef struct {
    uint8_t  ctx_id[16];
    uint64_t epoch;
    uint32_t origin_id;
    uint32_t next_id;
    uint64_t max_amount;
    uint32_t perm_mask;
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
    uint8_t  sk_caller[32];
    uint8_t  sk_callee[32];
    size_t   wire_bytes_compact;
    size_t   wire_bytes_json_est;
} RunOutcome;

static void hash_chain(SuiteType st, const DelegationChain *c, size_t k, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outlen = 0;
    EVP_DigestInit_ex(ctx, suite_md(st), NULL);
    EVP_DigestUpdate(ctx, &c->root, sizeof(RootBody));
    EVP_DigestUpdate(ctx, c->root_sig, c->root_sig_len);
    for (size_t i = 0; i < k; i++) {
        EVP_DigestUpdate(ctx, &c->hops[i], sizeof(HopBody));
        EVP_DigestUpdate(ctx, c->hop_sigs[i], c->hop_sig_lens[i]);
    }
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
}

static int verify_chain(SuiteType st, const DelegationChain *c, AgentKey *agents,
                        const uint8_t expected_ctx[16], uint64_t revoked_epoch,
                        uint64_t now_ts, uint32_t expected_peer, uint32_t expected_callee) {
    if (c->root.epoch <= revoked_epoch) return 0;
    if (c->root.exp_ts <= now_ts) return 0;
    if (memcmp(c->root.ctx_id, expected_ctx, 16) != 0) return 0;
    if (c->root.origin_id > MAX_HOPS) return 0;
    if (!verify_msg(st, agents[c->root.origin_id].sig_key, (const uint8_t *)&c->root, sizeof(RootBody),
                    c->root_sig, c->root_sig_len)) return 0;

    uint64_t cur_amt = c->root.max_amount;
    uint32_t cur_mask = c->root.perm_mask;
    uint32_t expected_caller = c->root.next_id;
    uint32_t last_signer = c->root.origin_id;

    for (size_t i = 0; i < c->num_hops; i++) {
        const HopBody *hb = &c->hops[i];
        if (hb->caller_id > MAX_HOPS || hb->callee_id > MAX_HOPS) return 0;
        if (memcmp(hb->ctx_id, c->root.ctx_id, 16) != 0) return 0;
        if (hb->epoch != c->root.epoch) return 0;
        if (hb->caller_id != expected_caller) return 0;
        uint8_t prev_h[32];
        hash_chain(st, c, i, prev_h);
        if (memcmp(hb->prev_hash, prev_h, 32) != 0) return 0;
        if (hb->max_amount > cur_amt) return 0;
        if ((hb->perm_mask & ~cur_mask) != 0) return 0;
        if (!verify_msg(st, agents[hb->caller_id].sig_key, (const uint8_t *)hb, sizeof(HopBody),
                        c->hop_sigs[i], c->hop_sig_lens[i])) return 0;
        cur_amt = hb->max_amount;
        cur_mask = hb->perm_mask;
        last_signer = hb->caller_id;
        expected_caller = hb->callee_id;
    }
    if (last_signer != expected_peer) return 0;
    if (expected_caller != expected_callee) return 0;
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

static int run_ova2a_v2_workflow(SuiteType st, AgentKey *agents, size_t H,
                                 AttackMode atk, RunOutcome *out) {
    const EVP_MD *md = suite_md(st);
    const char *md_name = suite_md_name(st);

    DelegationChain c;
    memset(&c, 0, sizeof(c));
    RAND_bytes(c.root.ctx_id, 16);
    c.root.epoch = 100;
    c.root.origin_id = 0;
    c.root.next_id = 1;
    c.root.max_amount = 120;
    c.root.perm_mask  = 0x0F;
    c.root.exp_ts     = 1800000000ULL;

    c.root_sig_len = sizeof(c.root_sig);
    sign_msg(st, agents[0].sig_key, (const uint8_t *)&c.root, sizeof(RootBody),
             c.root_sig, &c.root_sig_len);

    uint8_t expected_ctx[16];
    memcpy(expected_ctx, c.root.ctx_id, 16);
    uint64_t revoked_epoch = (atk == ATTACK_REVOKED_EPOCH) ? 100 : 99;
    size_t final_compact_bytes = 0;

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
            hb->max_amount = (idx == 0) ? 120 : 100;
            hb->perm_mask  = (idx == 0) ? 0x07 : 0x03;
            RAND_bytes(hb->nonce, 16);

            if (hop == H - 1) {
                if (atk == ATTACK_TAMPER_ROOT_AMOUNT) c.root.max_amount = 9000;
                else if (atk == ATTACK_WIDEN_SCOPE)   hb->perm_mask = 0x1F;
                else if (atk == ATTACK_CROSS_CONTEXT) hb->ctx_id[0] ^= 0xFF;
            }
            c.hop_sig_lens[idx] = sizeof(c.hop_sigs[idx]);
            sign_msg(st, agents[caller].sig_key, (const uint8_t *)hb, sizeof(HopBody),
                     c.hop_sigs[idx], &c.hop_sig_lens[idx]);
        }

        uint8_t h_chain[32];
        hash_chain(st, &c, c.num_hops, h_chain);

        /* Flight 1: Caller NAXOS ephemeral gx + nonce n1 */
        uint8_t rx[32], n1[16], gx_pub[33];
        size_t gx_len = 0;
        RAND_bytes(rx, 32);
        RAND_bytes(n1, 16);
        EphKey *eph_c = naxos_eph_keygen(st, rx, agents[caller].dh_priv_bytes, gx_pub, &gx_len);

        /* Flight 2 carries the callee's DH share and key-confirmation tag. */
        if (!verify_chain(st, &c, agents, expected_ctx, revoked_epoch, 1700000000ULL, caller, callee)) {
            OPENSSL_cleanse(rx, sizeof(rx));
            eph_free(eph_c);
            return 0;
        }
        uint8_t ry[32], gy_pub[33];
        size_t gy_len = 0;
        RAND_bytes(ry, 32);
        EphKey *eph_s = naxos_eph_keygen(st, ry, agents[callee].dh_priv_bytes, gy_pub, &gy_len);

        uint8_t ikm_s[96];
        compute_naxos_3dh(st, 0, &agents[callee], &agents[caller], eph_s, gx_pub, gx_len, ikm_s);

        uint8_t tr_buf[6 + 8 + 16 + 8 + 32 + 16 + 33 + 33];
        size_t pos = 0;
        memcpy(tr_buf + pos, "ov2-tr", 6); pos += 6;
        memcpy(tr_buf + pos, &caller, 4); pos += 4;
        memcpy(tr_buf + pos, &callee, 4); pos += 4;
        memcpy(tr_buf + pos, c.root.ctx_id, 16); pos += 16;
        memcpy(tr_buf + pos, &c.root.epoch, 8); pos += 8;
        memcpy(tr_buf + pos, h_chain, 32); pos += 32;
        memcpy(tr_buf + pos, n1, 16); pos += 16;
        memcpy(tr_buf + pos, gx_pub, gx_len); pos += gx_len;
        memcpy(tr_buf + pos, gy_pub, gy_len); pos += gy_len;
        uint8_t tr[32];
        do_hash(md, tr_buf, pos, tr);

        uint8_t sk_s[32], kappa_s[32];
        do_hkdf(md_name, ikm_s, 96, tr, 32, "ov2-sess", sk_s);
        do_hkdf(md_name, ikm_s, 96, tr, 32, "ov2-conf", kappa_s);

        uint8_t s2c_in[36];
        memcpy(s2c_in, "s2c:", 4); memcpy(s2c_in + 4, tr, 32);
        uint8_t tag2[32];
        do_hmac(md_name, kappa_s, 32, s2c_in, sizeof(s2c_in), tag2);
        if (hop == H - 1 && atk == ATTACK_TAMPER_CONF_TAG) tag2[0] ^= 0x01;

        /* The caller verifies the callee's tag and sends its confirmation tag. */
        uint8_t ikm_c[96];
        compute_naxos_3dh(st, 1, &agents[caller], &agents[callee], eph_c, gy_pub, gy_len, ikm_c);

        uint8_t sk_c[32], kappa_c[32], tag2_chk[32];
        do_hkdf(md_name, ikm_c, 96, tr, 32, "ov2-sess", sk_c);
        do_hkdf(md_name, ikm_c, 96, tr, 32, "ov2-conf", kappa_c);
        do_hmac(md_name, kappa_c, 32, s2c_in, sizeof(s2c_in), tag2_chk);
        if (CRYPTO_memcmp(tag2, tag2_chk, 32) != 0) {
            eph_free(eph_c); eph_free(eph_s);
            return 0;
        }

        uint8_t c2s_in[36];
        memcpy(c2s_in, "c2s:", 4); memcpy(c2s_in + 4, tr, 32);
        uint8_t tag3[32], tag3_chk[32];
        do_hmac(md_name, kappa_c, 32, c2s_in, sizeof(c2s_in), tag3);

        /* Callee verifies tag3 */
        do_hmac(md_name, kappa_s, 32, c2s_in, sizeof(c2s_in), tag3_chk);
        if (CRYPTO_memcmp(tag3, tag3_chk, 32) != 0) {
            eph_free(eph_c); eph_free(eph_s);
            return 0;
        }

        size_t chain_bytes = sizeof(RootBody) + c.root_sig_len;
        for (size_t j = 0; j < c.num_hops; j++) chain_bytes += sizeof(HopBody) + c.hop_sig_lens[j];
        /* Count the chain, two DH shares, a 16-byte nonce, and two 32-byte tags. */
        size_t hop_bytes = chain_bytes + gx_len + 16 + gy_len + 32 + 32;
        if (hop == H - 1) {
            final_compact_bytes = hop_bytes;
            memcpy(out->sk_caller, sk_c, 32);
            memcpy(out->sk_callee, sk_s, 32);
        }
        OPENSSL_cleanse(rx, sizeof(rx));
        OPENSSL_cleanse(ry, sizeof(ry));
        OPENSSL_cleanse(ikm_s, sizeof(ikm_s));
        OPENSSL_cleanse(ikm_c, sizeof(ikm_c));
        eph_free(eph_c);
        eph_free(eph_s);
    }

    out->wire_bytes_compact = final_compact_bytes;
    out->wire_bytes_json_est = 513 + (size_t)((double)final_compact_bytes * 1.34) + 220;
    return 1;
}

/* Same-machine C/OpenSSL primitive-cost proxy for Baseline-C3 (bounded & initialized) */
static void run_baseline_c3_workflow(SuiteType st, AgentKey *agents, size_t H, const uint8_t kA[32]) {
    uint8_t caller_ctx[160], auth_det[128], req_text[256], ea_buf[1024], s_ij[160];
    uint8_t h_c0[32], h_a[32], h_txt[32], h_meta[32], tau_a[32], tau_chk[32];
    uint8_t sig_c[96], sig_s[96];
    memset(ea_buf, 0, sizeof(ea_buf));
    memset(s_ij, 0, sizeof(s_ij));
    RAND_bytes(caller_ctx, sizeof(caller_ctx));
    RAND_bytes(auth_det, sizeof(auth_det));
    RAND_bytes(req_text, sizeof(req_text));

    for (size_t hop = 0; hop < H; hop++) {
        uint32_t caller = (uint32_t)hop;
        size_t sc_len = sizeof(sig_c), ss_len = sizeof(sig_s);
        sign_msg(st, agents[caller].sig_key, caller_ctx, sizeof(caller_ctx), sig_c, &sc_len);
        do_hash(EVP_sha256(), caller_ctx, sizeof(caller_ctx), h_c0);
        do_hash(EVP_sha256(), auth_det, sizeof(auth_det), h_a);
        memcpy(ea_buf, h_c0, 32); memcpy(ea_buf + 32, h_a, 32);
        size_t ea_len = 160 + 64 * (hop + 1);
        if (ea_len > sizeof(ea_buf)) die_ssl("ea_buf bounds");
        do_hmac("SHA256", kA, 32, ea_buf, ea_len, tau_a);
        do_hash(EVP_sha256(), req_text, sizeof(req_text), h_txt);
        do_hash(EVP_sha256(), ea_buf, ea_len, h_meta);
        memcpy(s_ij, h_txt, 32); memcpy(s_ij + 32, h_meta, 32);
        sign_msg(st, agents[caller].sig_key, s_ij, sizeof(s_ij), sig_s, &ss_len);

        if (!verify_msg(st, agents[caller].sig_key, s_ij, sizeof(s_ij), sig_s, ss_len)) die_ssl("C3 v");
        if (!verify_msg(st, agents[caller].sig_key, caller_ctx, sizeof(caller_ctx), sig_c, sc_len)) die_ssl("C1 v");
        do_hmac("SHA256", kA, 32, ea_buf, ea_len, tau_chk);
        if (CRYPTO_memcmp(tau_a, tau_chk, 32) != 0) die_ssl("C2 hmac");
        do_hash(EVP_sha256(), auth_det, sizeof(auth_det), h_a);
    }
}

int main(int argc, char **argv) {
    const char *json_path = (argc > 1) ? argv[1] : "results/ov_a2a_bench.json";
    init_crypto_globals();

    AgentKey ag_int[MAX_HOPS + 1], ag_p256[MAX_HOPS + 1], ag_gm[MAX_HOPS + 1];
    for (int i = 0; i <= MAX_HOPS; i++) {
        init_agent_key(&ag_int[i],  SUITE_INT,  (uint32_t)i);
        init_agent_key(&ag_p256[i], SUITE_P256, (uint32_t)i);
        init_agent_key(&ag_gm[i],   SUITE_GM,   (uint32_t)i);
    }

    /* Run correctness and rejection trials for each suite. */
    int pass[3] = {0}, rej[3][6] = {{0}};
    AgentKey *sets[3] = {ag_int, ag_p256, ag_gm};
    SuiteType types[3] = {SUITE_INT, SUITE_P256, SUITE_GM};
    const char *names[3] = {"Suite-INT(Ed25519+X25519)", "Suite-P256(ECDSA+P256)", "Suite-GM(SM2+SM3)"};
    RunOutcome ro;

    for (int s = 0; s < 3; s++) {
        for (int i = 0; i < CORRECTNESS_TRIALS; i++) {
            if (run_ova2a_v2_workflow(types[s], sets[s], 3, ATTACK_NONE, &ro) &&
                memcmp(ro.sk_caller, ro.sk_callee, 32) == 0) pass[s]++;
            for (int a = 1; a <= 5; a++) {
                if (!run_ova2a_v2_workflow(types[s], sets[s], 3, (AttackMode)a, &ro)) rej[s][a]++;
            }
        }
    }

    printf("=== V2 CORRECTNESS & NEGATIVE REJECTION (out of %d, H=3) ===\n", CORRECTNESS_TRIALS);
    for (int s = 0; s < 3; s++) {
        printf("%-26s: pass=%d/%d | rej tamper=%d widen=%d ctx=%d rev=%d tag=%d\n",
               names[s], pass[s], CORRECTNESS_TRIALS,
               rej[s][1], rej[s][2], rej[s][3], rej[s][4], rej[s][5]);
    }

    /* 2. Multihop latency & wire bytes */
    FILE *fp = fopen(json_path, "w");
    if (!fp) { perror("fopen"); return 1; }
    fprintf(fp, "{\n  \"correctness_2000\": {\"int\": %d, \"p256\": %d, \"gm\": %d},\n", pass[0], pass[1], pass[2]);
    fprintf(fp, "  \"negative_rejection_2000\": {\n");
    for (int s = 0; s < 3; s++) {
        const char *k = (s == 0) ? "int" : (s == 1 ? "p256" : "gm");
        fprintf(fp, "    \"%s\": {\"tamper_root\": %d, \"widen_scope\": %d, \"cross_ctx\": %d, \"revoked_epoch\": %d, \"tamper_tag\": %d}%s\n",
                k, rej[s][1], rej[s][2], rej[s][3], rej[s][4], rej[s][5], (s < 2 ? "," : ""));
    }
    fprintf(fp, "  },\n  \"multihop_bench\": [\n");

    size_t hops_list[] = {1, 2, 3, 5, 8, 10};
    size_t n_cfg = sizeof(hops_list) / sizeof(hops_list[0]);
    uint8_t kA[32];
    RAND_bytes(kA, 32);

    printf("\n=== V2 END-TO-END MULTIHOP LATENCY (ms, median) & WIRE BYTES ===\n");
    double tb_ed[BENCH_TRIALS], tb_p256[BENCH_TRIALS], t_int[BENCH_TRIALS], t_p256[BENCH_TRIALS], t_gm[BENCH_TRIALS];

    for (size_t idx = 0; idx < n_cfg; idx++) {
        size_t H = hops_list[idx];
        RunOutcome ro_int = {0}, ro_p256 = {0}, ro_gm = {0};
        for (int r = 0; r < BENCH_TRIALS; r++) {
            double t0 = now_us();
            run_baseline_c3_workflow(SUITE_INT, ag_int, H, kA);
            tb_ed[r] = (now_us() - t0) / 1000.0;

            t0 = now_us();
            run_baseline_c3_workflow(SUITE_P256, ag_p256, H, kA);
            tb_p256[r] = (now_us() - t0) / 1000.0;

            t0 = now_us();
            if (!run_ova2a_v2_workflow(SUITE_INT, ag_int, H, ATTACK_NONE, &ro_int)) die_ssl("v2 int");
            t_int[r] = (now_us() - t0) / 1000.0;

            t0 = now_us();
            if (!run_ova2a_v2_workflow(SUITE_P256, ag_p256, H, ATTACK_NONE, &ro_p256)) die_ssl("v2 p256");
            t_p256[r] = (now_us() - t0) / 1000.0;

            t0 = now_us();
            if (!run_ova2a_v2_workflow(SUITE_GM, ag_gm, H, ATTACK_NONE, &ro_gm)) die_ssl("v2 gm");
            t_gm[r] = (now_us() - t0) / 1000.0;
        }
        Stats sbe = compute_stats(tb_ed, BENCH_TRIALS);
        Stats sbp = compute_stats(tb_p256, BENCH_TRIALS);
        Stats si  = compute_stats(t_int, BENCH_TRIALS);
        Stats sp  = compute_stats(t_p256, BENCH_TRIALS);
        Stats sg  = compute_stats(t_gm, BENCH_TRIALS);

        printf("H=%2zu | Base-C3(Ed)=%.3fms Base-C3(P256)=%.3fms | OV2-INT=%.3fms(%.2fx Ed, %zuB/%zuB) | OV2-P256=%.3fms(%.2fx Ed/%.2fx P256, %zuB/%zuB) | OV2-GM=%.3fms(%zuB/%zuB)\n",
               H, sbe.median, sbp.median,
               si.median, si.median / sbe.median, ro_int.wire_bytes_compact, ro_int.wire_bytes_json_est,
               sp.median, sp.median / sbe.median, sp.median / sbp.median, ro_p256.wire_bytes_compact, ro_p256.wire_bytes_json_est,
               sg.median, ro_gm.wire_bytes_compact, ro_gm.wire_bytes_json_est);

        fprintf(fp, "    {\"hops\": %zu, "
                    "\"base_c3_ed_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f}, "
                    "\"base_c3_p256_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f}, "
                    "\"ov2_int_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f, \"ratio_vs_c3_ed\": %.4f, \"wire_compact_B\": %zu, \"wire_json_est_B\": %zu}, "
                    "\"ov2_p256_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f, \"ratio_vs_c3_ed\": %.4f, \"ratio_vs_c3_p256\": %.4f, \"wire_compact_B\": %zu, \"wire_json_est_B\": %zu}, "
                    "\"ov2_gm_ms\": {\"median\": %.4f, \"iqr\": %.4f, \"p95\": %.4f, \"ratio_vs_c3_ed\": %.4f, \"wire_compact_B\": %zu, \"wire_json_est_B\": %zu}}%s\n",
                H, sbe.median, sbe.iqr, sbe.p95,
                sbp.median, sbp.iqr, sbp.p95,
                si.median, si.iqr, si.p95, si.median / sbe.median, ro_int.wire_bytes_compact, ro_int.wire_bytes_json_est,
                sp.median, sp.iqr, sp.p95, sp.median / sbe.median, sp.median / sbp.median, ro_p256.wire_bytes_compact, ro_p256.wire_bytes_json_est,
                sg.median, sg.iqr, sg.p95, sg.median / sbe.median, ro_gm.wire_bytes_compact, ro_gm.wire_bytes_json_est,
                (idx + 1 < n_cfg) ? "," : "");
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);

    for (int i = 0; i <= MAX_HOPS; i++) {
        free_agent_key(&ag_int[i]);
        free_agent_key(&ag_p256[i]);
        free_agent_key(&ag_gm[i]);
    }
    free_crypto_globals();
    return 0;
}
