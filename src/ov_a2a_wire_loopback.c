/*
 * Measure Base64url JSON-RPC payload sizes for OV-A2A at six delegation depths.
 * Separately, measure the three-flight binary handshake over IPv4 loopback,
 * including the server's final admission acknowledgment.
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#define MAX_HOPS 10
#define LOOPBACK_TRIALS 200

static const uint8_t SM2_DEFAULT_ID[] = "1234567812345678";
static EVP_MAC  *g_hmac_alg = NULL;
static EVP_KDF  *g_hkdf_alg = NULL;
static EC_GROUP *g_grp_p256 = NULL;
static EC_GROUP *g_grp_sm2  = NULL;
static BN_CTX   *g_bnctx    = NULL;

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void die_err(const char *m) {
    perror(m);
    ERR_print_errors_fp(stderr);
    exit(1);
}

/* Base64url encoder (no padding) */
static size_t b64url_encode(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0, j = 0;
    while (i + 2 < len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[j++] = tbl[(v >> 18) & 63];
        out[j++] = tbl[(v >> 12) & 63];
        out[j++] = tbl[(v >> 6) & 63];
        out[j++] = tbl[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        out[j++] = tbl[(v >> 18) & 63];
        out[j++] = tbl[(v >> 12) & 63];
        if (i + 1 < len) out[j++] = tbl[(v >> 6) & 63];
    }
    out[j] = '\0';
    return j;
}

static void write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) die_err("send");
        p += (size_t)n;
        len -= (size_t)n;
    }
}

static void read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n <= 0) die_err("recv");
        p += (size_t)n;
        len -= (size_t)n;
    }
}

static void send_frame(int fd, const void *buf, uint32_t len) {
    uint32_t netlen = htonl(len);
    write_all(fd, &netlen, 4);
    write_all(fd, buf, len);
}

static uint32_t recv_frame(int fd, void *buf, uint32_t maxlen) {
    uint32_t netlen = 0;
    read_all(fd, &netlen, 4);
    uint32_t len = ntohl(netlen);
    if (len > maxlen) { fprintf(stderr, "frame too large: %u\n", len); exit(1); }
    read_all(fd, buf, len);
    return len;
}

static void do_hash(const EVP_MD *md, const uint8_t *in, size_t len, uint8_t out[32]) {
    unsigned int ol = 0;
    if (EVP_Digest(in, len, out, &ol, md, NULL) != 1 || ol != 32) die_err("EVP_Digest");
}

static void do_hmac(const char *mdn, const uint8_t *k, size_t kl, const uint8_t *m, size_t ml, uint8_t out[32]) {
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(g_hmac_alg);
    OSSL_PARAM p[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)mdn, 0),
        OSSL_PARAM_construct_end()
    };
    size_t ol = 0;
    if (EVP_MAC_init(ctx, k, kl, p) != 1 || EVP_MAC_update(ctx, m, ml) != 1 ||
        EVP_MAC_final(ctx, out, &ol, 32) != 1) die_err("HMAC");
    EVP_MAC_CTX_free(ctx);
}

static void do_hkdf(const char *mdn, const uint8_t *ikm, size_t il, const uint8_t *salt, size_t sl,
                    const char *info, uint8_t out[32]) {
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(g_hkdf_alg);
    OSSL_PARAM p[5] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)mdn, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, il),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, sl),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info)),
        OSSL_PARAM_construct_end()
    };
    if (EVP_KDF_derive(ctx, out, 32, p) != 1) die_err("HKDF");
    EVP_KDF_CTX_free(ctx);
}

typedef struct {
    EVP_PKEY *ed;
    EVP_PKEY *x25519;
    uint8_t   dh_priv[32];
    uint8_t   dh_pub[32];
} IntAgent;

static void ed_sign(EVP_PKEY *k, const uint8_t *m, size_t ml, uint8_t sig[64]) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t sl = 64;
    if (EVP_DigestSignInit(c, NULL, NULL, NULL, k) != 1 || EVP_DigestSign(c, sig, &sl, m, ml) != 1)
        die_err("ed_sign");
    EVP_MD_CTX_free(c);
}

static int ed_verify(EVP_PKEY *k, const uint8_t *m, size_t ml, const uint8_t sig[64]) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) != 1) die_err("ed_verify init");
    int ok = EVP_DigestVerify(c, sig, 64, m, ml);
    EVP_MD_CTX_free(c);
    return ok == 1;
}

static void x25519_dh(EVP_PKEY *priv, const uint8_t peer_raw[32], uint8_t ss[32]) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_raw, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    size_t l = 32;
    if (!peer || !ctx || EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_derive_set_peer(ctx, peer) <= 0 ||
        EVP_PKEY_derive(ctx, ss, &l) <= 0) die_err("x25519_dh");
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
}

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

/* Serialize the three JSON-RPC messages and count their payload bytes. */
static void measure_exact_json_sizes(size_t H, size_t sig_len, size_t eph_len,
                                     size_t *out_m1_json, size_t *out_m2_json, size_t *out_m3_json,
                                     size_t *out_total_json_with_c0, size_t *out_total_json_sec_only) {
    char buf[16384];
    uint8_t dummy_sig[72], dummy_eph[33], dummy_hash[32], dummy_id[16], dummy_tag[32];
    RAND_bytes(dummy_sig, sizeof(dummy_sig));
    RAND_bytes(dummy_eph, sizeof(dummy_eph));
    RAND_bytes(dummy_hash, sizeof(dummy_hash));
    RAND_bytes(dummy_id, sizeof(dummy_id));
    RAND_bytes(dummy_tag, sizeof(dummy_tag));

    char b_ctx[32], b_sig[128], b_eph[64], b_hash[64], b_n1[32], b_tag[64];
    b64url_encode(dummy_id, 16, b_ctx);
    b64url_encode(dummy_sig, sig_len, b_sig);
    b64url_encode(dummy_eph, eph_len, b_eph);
    b64url_encode(dummy_hash, 32, b_hash);
    b64url_encode(dummy_id, 16, b_n1);
    b64url_encode(dummy_tag, 32, b_tag);

    /* Use a fixed 513-byte application payload in the serialization fixture. */
    char app_payload[514];
    memset(app_payload, 'a', 513);
    app_payload[513] = '\0';

    /* Flight 1 JSON-RPC 2.0 envelope carrying A2A task + OV-A2A extension (root + H-1 hops + gx + n1) */
    size_t pos = 0;
    pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos,
        "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"tasks/send\",\"params\":{\"payload\":\"%s\","
        "\"ov_a2a\":{\"root\":{\"ctx\":\"%s\",\"ep\":100,\"orig\":\"A0\",\"next\":\"A1\",\"amt\":120,\"mask\":15,\"exp\":1800000000,\"sig\":\"%s\"},\"hops\":[",
        app_payload, b_ctx, b_sig);
    for (size_t i = 0; i + 1 < H; i++) {
        pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos,
            "%s{\"ph\":\"%s\",\"c\":\"A%zu\",\"t\":\"A%zu\",\"amt\":100,\"mask\":3,\"n\":\"%s\",\"sig\":\"%s\"}",
            (i > 0 ? "," : ""), b_hash, i + 1, i + 2, b_n1, b_sig);
    }
    pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos,
        "],\"gx\":\"%s\",\"n1\":\"%s\"}}}", b_eph, b_n1);
    *out_m1_json = pos;

    /* Flight 2 JSON envelope: gy + tag2 */
    size_t m2_len = (size_t)snprintf(buf, sizeof(buf),
        "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"ov_a2a\":{\"gy\":\"%s\",\"tag2\":\"%s\"}}}",
        b_eph, b_tag);
    *out_m2_json = m2_len;

    /* Flight 3 JSON envelope: tag3 */
    size_t m3_len = (size_t)snprintf(buf, sizeof(buf),
        "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"ov_a2a/confirm\",\"params\":{\"tag3\":\"%s\"}}",
        b_tag);
    *out_m3_json = m3_len;

    *out_total_json_with_c0 = pos + m2_len + m3_len;
    *out_total_json_sec_only = *out_total_json_with_c0 - 513;
}

/* ===== Localhost TCP Loopback 3-Flight Server Thread ===== */
typedef struct {
    int listen_fd;
    IntAgent *agents;
    size_t H;
    int total_conns;
} ServerArgs;

static void *loopback_server_thread(void *arg) {
    ServerArgs *sa = (ServerArgs *)arg;
    int cfd = accept(sa->listen_fd, NULL, NULL);
    if (cfd < 0) die_err("accept");
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    const uint64_t revoked_epoch = 99;
    const uint64_t now_ts = 1700000000ULL;
    uint8_t fbuf[8192];
    for (int iter = 0; iter < sa->total_conns; iter++) {
        uint8_t expected_ctx[16];
        for (size_t hop = 0; hop < sa->H; hop++) {
            uint32_t caller = (uint32_t)hop;
            uint32_t callee = (uint32_t)(hop + 1);
            uint32_t flen = recv_frame(cfd, fbuf, sizeof(fbuf));
            size_t expected_len = sizeof(RootBody) + 64 + hop * (sizeof(HopBody) + 64) + 32 + 16;
            if ((size_t)flen != expected_len) { fprintf(stderr, "bad m1 len %u != %zu\n", flen, expected_len); exit(1); }

            /* Parse compact M1: RootBody + sig0(64) + hop*(HopBody + sig(64)) + gx(32) + n1(16) */
            size_t p = 0;
            RootBody rb; memcpy(&rb, fbuf + p, sizeof(rb)); p += sizeof(rb);
            uint8_t sig0[64]; memcpy(sig0, fbuf + p, 64); p += 64;
            if (hop == 0) memcpy(expected_ctx, rb.ctx_id, 16);
            if (rb.epoch <= revoked_epoch || rb.exp_ts <= now_ts) die_err("srv root epoch/exp");
            if (memcmp(rb.ctx_id, expected_ctx, 16) != 0) die_err("srv root ctx");
            if (rb.origin_id > MAX_HOPS) die_err("srv origin id");
            if (!ed_verify(sa->agents[rb.origin_id].ed, (const uint8_t *)&rb, sizeof(rb), sig0)) die_err("srv sig0");

            uint64_t cur_amt = rb.max_amount;
            uint32_t cur_mask = rb.perm_mask;
            uint32_t exp_caller = rb.next_id;
            uint32_t last_signer = rb.origin_id;
            EVP_MD_CTX *hctx = EVP_MD_CTX_new();
            EVP_DigestInit_ex(hctx, EVP_sha256(), NULL);
            EVP_DigestUpdate(hctx, &rb, sizeof(rb));
            EVP_DigestUpdate(hctx, sig0, 64);

            for (size_t j = 0; j < hop; j++) {
                uint8_t prev_h[32]; unsigned int pl = 0;
                EVP_MD_CTX *hcopy = EVP_MD_CTX_new();
                EVP_MD_CTX_copy_ex(hcopy, hctx);
                EVP_DigestFinal_ex(hcopy, prev_h, &pl);
                EVP_MD_CTX_free(hcopy);

                HopBody hb; memcpy(&hb, fbuf + p, sizeof(hb)); p += sizeof(hb);
                uint8_t hsig[64]; memcpy(hsig, fbuf + p, 64); p += 64;
                if (hb.caller_id > MAX_HOPS || hb.callee_id > MAX_HOPS) die_err("srv id bounds");
                if (memcmp(hb.ctx_id, rb.ctx_id, 16) != 0 || hb.epoch != rb.epoch) die_err("srv hop ctx/ep");
                if (hb.caller_id != exp_caller) die_err("srv hop route");
                if (memcmp(hb.prev_hash, prev_h, 32) != 0) die_err("srv prev_hash");
                if (hb.max_amount > cur_amt || (hb.perm_mask & ~cur_mask) != 0) die_err("srv mono");
                if (!ed_verify(sa->agents[hb.caller_id].ed, (const uint8_t *)&hb, sizeof(hb), hsig)) die_err("srv hsig");
                EVP_DigestUpdate(hctx, &hb, sizeof(hb));
                EVP_DigestUpdate(hctx, hsig, 64);
                cur_amt = hb.max_amount; cur_mask = hb.perm_mask;
                last_signer = hb.caller_id; exp_caller = hb.callee_id;
            }
            if (last_signer != caller || exp_caller != callee) die_err("srv final peer/callee");
            uint8_t h_chain[32]; unsigned int hl = 0;
            EVP_DigestFinal_ex(hctx, h_chain, &hl);
            EVP_MD_CTX_free(hctx);

            uint8_t gx[32], n1[16];
            memcpy(gx, fbuf + p, 32); p += 32;
            memcpy(n1, fbuf + p, 16); p += 16;

            /* NAXOS-3-DH on server side */
            uint8_t ry[32], e2_in[7 + 64], e2_bytes[32], gy[32];
            RAND_bytes(ry, 32);
            memcpy(e2_in, "ov2-eph", 7); memcpy(e2_in + 7, ry, 32); memcpy(e2_in + 39, sa->agents[callee].dh_priv, 32);
            do_hash(EVP_sha256(), e2_in, sizeof(e2_in), e2_bytes);
            EVP_PKEY *eph_s = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, e2_bytes, 32);
            size_t gl = 32; EVP_PKEY_get_raw_public_key(eph_s, gy, &gl);

            uint8_t ikm[96];
            x25519_dh(eph_s, gx, ikm + 0);
            x25519_dh(sa->agents[callee].x25519, gx, ikm + 32);
            x25519_dh(eph_s, sa->agents[caller].dh_pub, ikm + 64);
            EVP_PKEY_free(eph_s);

            uint8_t tr_buf[6 + 8 + 16 + 8 + 32 + 16 + 32 + 32], tr[32];
            size_t tp = 0;
            memcpy(tr_buf + tp, "ov2-tr", 6); tp += 6;
            memcpy(tr_buf + tp, &caller, 4); tp += 4;
            memcpy(tr_buf + tp, &callee, 4); tp += 4;
            memcpy(tr_buf + tp, rb.ctx_id, 16); tp += 16;
            memcpy(tr_buf + tp, &rb.epoch, 8); tp += 8;
            memcpy(tr_buf + tp, h_chain, 32); tp += 32;
            memcpy(tr_buf + tp, n1, 16); tp += 16;
            memcpy(tr_buf + tp, gx, 32); tp += 32;
            memcpy(tr_buf + tp, gy, 32); tp += 32;
            do_hash(EVP_sha256(), tr_buf, tp, tr);

            uint8_t sk_s[32], kappa_s[32], tag2[32], tag3_chk[32], m2[64], m3[32];
            do_hkdf("SHA256", ikm, 96, tr, 32, "ov2-sess", sk_s);
            do_hkdf("SHA256", ikm, 96, tr, 32, "ov2-conf", kappa_s);
            uint8_t s2c[36]; memcpy(s2c, "s2c:", 4); memcpy(s2c + 4, tr, 32);
            do_hmac("SHA256", kappa_s, 32, s2c, 36, tag2);
            OPENSSL_cleanse(ry, sizeof(ry));
            OPENSSL_cleanse(e2_in, sizeof(e2_in));
            OPENSSL_cleanse(e2_bytes, sizeof(e2_bytes));
            OPENSSL_cleanse(ikm, sizeof(ikm));
            memcpy(m2, gy, 32); memcpy(m2 + 32, tag2, 32);
            send_frame(cfd, m2, 64);

            uint32_t m3len = recv_frame(cfd, m3, 32);
            if (m3len != 32) die_err("m3len");
            uint8_t c2s[36]; memcpy(c2s, "c2s:", 4); memcpy(c2s + 4, tr, 32);
            do_hmac("SHA256", kappa_s, 32, c2s, 36, tag3_chk);
            if (CRYPTO_memcmp(m3, tag3_chk, 32) != 0 || rb.epoch <= revoked_epoch) die_err("srv tag3/epoch mismatch");
            /* Send 1-byte server admission confirmation so client timer includes final M3 verification */
            uint8_t ack = 1;
            send_frame(cfd, &ack, 1);
        }
    }
    close(cfd);
    return NULL;
}

static void run_loopback_bench(IntAgent *agents, size_t H, double *med_ms, double *p95_ms) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; /* ephemeral port */
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) die_err("bind/listen");
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) die_err("getsockname");

    ServerArgs sa = {lfd, agents, H, LOOPBACK_TRIALS};
    pthread_t th;
    pthread_create(&th, NULL, loopback_server_thread, &sa);

    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) die_err("connect");

    double times[LOOPBACK_TRIALS];
    uint8_t fbuf[8192];

    for (int iter = 0; iter < LOOPBACK_TRIALS; iter++) {
        double t0 = now_us();
        RootBody rb;
        memset(&rb, 0, sizeof(rb));
        RAND_bytes(rb.ctx_id, 16);
        rb.epoch = 100; rb.origin_id = 0; rb.next_id = 1; rb.max_amount = 120; rb.perm_mask = 0x0F; rb.exp_ts = 1800000000ULL;
        uint8_t sig0[64];
        ed_sign(agents[0].ed, (const uint8_t *)&rb, sizeof(rb), sig0);

        HopBody hops[MAX_HOPS];
        uint8_t hsigs[MAX_HOPS][64];

        for (size_t hop = 0; hop < H; hop++) {
            uint32_t caller = (uint32_t)hop;
            uint32_t callee = (uint32_t)(hop + 1);
            if (hop > 0) {
                size_t idx = hop - 1;
                memset(&hops[idx], 0, sizeof(HopBody));
                EVP_MD_CTX *pctx = EVP_MD_CTX_new();
                unsigned int pl = 0;
                EVP_DigestInit_ex(pctx, EVP_sha256(), NULL);
                EVP_DigestUpdate(pctx, &rb, sizeof(rb));
                EVP_DigestUpdate(pctx, sig0, 64);
                for (size_t j = 0; j < idx; j++) {
                    EVP_DigestUpdate(pctx, &hops[j], sizeof(HopBody));
                    EVP_DigestUpdate(pctx, hsigs[j], 64);
                }
                EVP_DigestFinal_ex(pctx, hops[idx].prev_hash, &pl);
                EVP_MD_CTX_free(pctx);

                memcpy(hops[idx].ctx_id, rb.ctx_id, 16);
                hops[idx].epoch = rb.epoch;
                hops[idx].caller_id = caller;
                hops[idx].callee_id = callee;
                hops[idx].max_amount = (idx == 0) ? 120 : 100;
                hops[idx].perm_mask  = (idx == 0) ? 0x07 : 0x03;
                RAND_bytes(hops[idx].nonce, 16);
                ed_sign(agents[caller].ed, (const uint8_t *)&hops[idx], sizeof(HopBody), hsigs[idx]);
            }

            /* Serialize M1 */
            size_t p = 0;
            memcpy(fbuf + p, &rb, sizeof(rb)); p += sizeof(rb);
            memcpy(fbuf + p, sig0, 64); p += 64;
            EVP_MD_CTX *hctx = EVP_MD_CTX_new();
            EVP_DigestInit_ex(hctx, EVP_sha256(), NULL);
            EVP_DigestUpdate(hctx, &rb, sizeof(rb));
            EVP_DigestUpdate(hctx, sig0, 64);
            for (size_t j = 0; j < hop; j++) {
                memcpy(fbuf + p, &hops[j], sizeof(HopBody)); p += sizeof(HopBody);
                memcpy(fbuf + p, hsigs[j], 64); p += 64;
                EVP_DigestUpdate(hctx, &hops[j], sizeof(HopBody));
                EVP_DigestUpdate(hctx, hsigs[j], 64);
            }
            uint8_t h_chain[32]; unsigned int hl = 0;
            EVP_DigestFinal_ex(hctx, h_chain, &hl);
            EVP_MD_CTX_free(hctx);

            uint8_t rx[32], n1[16], e1_in[7 + 64], e1_bytes[32], gx[32];
            RAND_bytes(rx, 32); RAND_bytes(n1, 16);
            memcpy(e1_in, "ov2-eph", 7); memcpy(e1_in + 7, rx, 32); memcpy(e1_in + 39, agents[caller].dh_priv, 32);
            do_hash(EVP_sha256(), e1_in, sizeof(e1_in), e1_bytes);
            EVP_PKEY *eph_c = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, e1_bytes, 32);
            size_t gl = 32; EVP_PKEY_get_raw_public_key(eph_c, gx, &gl);
            memcpy(fbuf + p, gx, 32); p += 32;
            memcpy(fbuf + p, n1, 16); p += 16;

            /* Send Flight 1 over TCP */
            send_frame(cfd, fbuf, (uint32_t)p);

            /* Receive flight 2 over TCP. */
            uint8_t m2[64];
            if (recv_frame(cfd, m2, 64) != 64) die_err("cli m2");
            uint8_t gy[32], tag2[32];
            memcpy(gy, m2, 32); memcpy(tag2, m2 + 32, 32);

            uint8_t ikm[96];
            x25519_dh(eph_c, gy, ikm + 0);
            x25519_dh(eph_c, agents[callee].dh_pub, ikm + 32);
            x25519_dh(agents[caller].x25519, gy, ikm + 64);
            EVP_PKEY_free(eph_c);

            uint8_t tr_buf[6 + 8 + 16 + 8 + 32 + 16 + 32 + 32], tr[32];
            size_t tp = 0;
            memcpy(tr_buf + tp, "ov2-tr", 6); tp += 6;
            memcpy(tr_buf + tp, &caller, 4); tp += 4;
            memcpy(tr_buf + tp, &callee, 4); tp += 4;
            memcpy(tr_buf + tp, rb.ctx_id, 16); tp += 16;
            memcpy(tr_buf + tp, &rb.epoch, 8); tp += 8;
            memcpy(tr_buf + tp, h_chain, 32); tp += 32;
            memcpy(tr_buf + tp, n1, 16); tp += 16;
            memcpy(tr_buf + tp, gx, 32); tp += 32;
            memcpy(tr_buf + tp, gy, 32); tp += 32;
            do_hash(EVP_sha256(), tr_buf, tp, tr);

            uint8_t sk_c[32], kappa_c[32], tag2_chk[32], tag3[32];
            do_hkdf("SHA256", ikm, 96, tr, 32, "ov2-sess", sk_c);
            do_hkdf("SHA256", ikm, 96, tr, 32, "ov2-conf", kappa_c);
            uint8_t s2c[36]; memcpy(s2c, "s2c:", 4); memcpy(s2c + 4, tr, 32);
            do_hmac("SHA256", kappa_c, 32, s2c, 36, tag2_chk);
            if (CRYPTO_memcmp(tag2, tag2_chk, 32) != 0) die_err("cli tag2 mismatch");
            OPENSSL_cleanse(rx, sizeof(rx));
            OPENSSL_cleanse(e1_in, sizeof(e1_in));
            OPENSSL_cleanse(e1_bytes, sizeof(e1_bytes));
            OPENSSL_cleanse(ikm, sizeof(ikm));

            uint8_t c2s[36]; memcpy(c2s, "c2s:", 4); memcpy(c2s + 4, tr, 32);
            do_hmac("SHA256", kappa_c, 32, c2s, 36, tag3);
            /* Send Flight 3 over TCP and await server admission ACK */
            send_frame(cfd, tag3, 32);
            uint8_t ack = 0;
            if (recv_frame(cfd, &ack, 1) != 1 || ack != 1) die_err("cli ack");
        }
        times[iter] = (now_us() - t0) / 1000.0;
    }

    close(cfd);
    pthread_join(th, NULL);
    close(lfd);

    qsort(times, LOOPBACK_TRIALS, sizeof(double), cmp_d);
    *med_ms = 0.5 * (times[LOOPBACK_TRIALS / 2 - 1] + times[LOOPBACK_TRIALS / 2]);
    *p95_ms = times[(size_t)((LOOPBACK_TRIALS - 1) * 0.95)];
}

int main(int argc, char **argv) {
    const char *json_out = (argc > 1) ? argv[1] : "results/ov_a2a_wire_loopback.json";
    g_hmac_alg = EVP_MAC_fetch(NULL, "HMAC", NULL);
    g_hkdf_alg = EVP_KDF_fetch(NULL, "HKDF", NULL);
    g_grp_p256 = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    g_grp_sm2  = EC_GROUP_new_by_curve_name(NID_sm2);
    g_bnctx    = BN_CTX_new();
    (void)SM2_DEFAULT_ID;

    IntAgent agents[MAX_HOPS + 1];
    for (int i = 0; i <= MAX_HOPS; i++) {
        agents[i].ed = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
        RAND_bytes(agents[i].dh_priv, 32);
        agents[i].x25519 = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, agents[i].dh_priv, 32);
        size_t l = 32;
        EVP_PKEY_get_raw_public_key(agents[i].x25519, agents[i].dh_pub, &l);
    }

    FILE *fp = fopen(json_out, "w");
    fprintf(fp, "{\n  \"measured_json_wire_bytes\": [\n");
    printf("=== MEASURED RFC 8259 BASE64URL-JSON WIRE BYTES (incl. 513B C0 app payload) ===\n");
    size_t hs[] = {1, 2, 3, 5, 8, 10};
    for (size_t i = 0; i < 6; i++) {
        size_t H = hs[i];
        size_t m1_i, m2_i, m3_i, tot_i, sec_i;
        size_t m1_p, m2_p, m3_p, tot_p, sec_p;
        size_t m1_g, m2_g, m3_g, tot_g, sec_g;
        measure_exact_json_sizes(H, 64, 32, &m1_i, &m2_i, &m3_i, &tot_i, &sec_i);
        measure_exact_json_sizes(H, 71, 33, &m1_p, &m2_p, &m3_p, &tot_p, &sec_p);
        measure_exact_json_sizes(H, 71, 33, &m1_g, &m2_g, &m3_g, &tot_g, &sec_g);
        printf("H=%2zu | INT: M1=%zu M2=%zu M3=%zu Total(w/C0)=%zuB SecOnly=%zuB | P256/GM: Total(w/C0)=%zuB SecOnly=%zuB\n",
               H, m1_i, m2_i, m3_i, tot_i, sec_i, tot_p, sec_p);
        fprintf(fp, "    {\"hops\": %zu, \"int\": {\"m1_B\": %zu, \"m2_B\": %zu, \"m3_B\": %zu, \"total_with_c0_B\": %zu, \"sec_only_B\": %zu}, "
                    "\"p256_gm\": {\"m1_B\": %zu, \"m2_B\": %zu, \"m3_B\": %zu, \"total_with_c0_B\": %zu, \"sec_only_B\": %zu}}%s\n",
                H, m1_i, m2_i, m3_i, tot_i, sec_i, m1_g, m2_g, m3_g, tot_g, sec_g, (i < 5 ? "," : ""));
    }
    fprintf(fp, "  ],\n  \"tcp_loopback_3flight_int\": [\n");
    printf("\n=== LOCALHOST TCP (127.0.0.1) 3-FLIGHT END-TO-END LATENCY (Suite-INT, N=%d) ===\n", LOOPBACK_TRIALS);
    size_t lbs[] = {1, 2, 3, 5};
    for (size_t i = 0; i < 4; i++) {
        double med = 0, p95 = 0;
        run_loopback_bench(agents, lbs[i], &med, &p95);
        printf("H=%zu | TCP Loopback Median=%.4f ms | P95=%.4f ms\n", lbs[i], med, p95);
        fprintf(fp, "    {\"hops\": %zu, \"median_ms\": %.4f, \"p95_ms\": %.4f}%s\n",
                lbs[i], med, p95, (i < 3 ? "," : ""));
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);

    for (int i = 0; i <= MAX_HOPS; i++) { EVP_PKEY_free(agents[i].ed); EVP_PKEY_free(agents[i].x25519); }
    BN_CTX_free(g_bnctx); EC_GROUP_free(g_grp_sm2); EC_GROUP_free(g_grp_p256);
    EVP_KDF_free(g_hkdf_alg); EVP_MAC_free(g_hmac_alg);
    return 0;
}
