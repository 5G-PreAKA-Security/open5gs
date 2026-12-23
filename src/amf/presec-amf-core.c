/*
 * presec-amf-core.c - AMF-side presec (V13) NAS bootstrap (see header).
 */
#include "presec-amf-core.h"

#include <string.h>

void presec_amf_erase(presec_amf_ue_t *s)
{
    presec_cleanse(s, sizeof(*s));
    s->stage = PRESEC_AMF_OFF;
}

void presec_amf_fail(presec_amf_ue_t *s)
{
    uint8_t mode = s->rej_mode;
    uint8_t th[PRESEC_HASH_LEN], key[PRESEC_KEY_LEN];

    memcpy(th, s->rej_th, sizeof(th));
    memcpy(key, s->rej_key, sizeof(key));
    presec_cleanse(s, sizeof(*s));
    s->stage = PRESEC_AMF_FAILED;
    s->rej_mode = mode;
    memcpy(s->rej_th, th, sizeof(th));
    memcpy(s->rej_key, key, sizeof(key));
    presec_cleanse(th, sizeof(th));
    presec_cleanse(key, sizeof(key));
}

int presec_amf_reject_auth(presec_amf_ue_t *s,
        const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN],
        const uint8_t *r, size_t r_len, uint8_t out[PRESEC_SIG_LEN],
        size_t *out_len)
{
    int rc = -1;

    if (s->rej_mode == PRESEC_AMF_REJ_SIG) {
        rc = presec_nas_reject_sign(sk_amf_sig, s->rej_th, r, r_len, out);
        *out_len = PRESEC_SIG_LEN;
    } else if (s->rej_mode == PRESEC_AMF_REJ_MAC) {
        rc = presec_nas_reject_mac(s->rej_key, 0, s->rej_th, r, r_len, out);
        *out_len = PRESEC_TAG_LEN;
    }
    /* single use: a reject ends the procedure */
    s->rej_mode = PRESEC_AMF_REJ_NONE;
    presec_cleanse(s->rej_th, sizeof(s->rej_th));
    presec_cleanse(s->rej_key, sizeof(s->rej_key));
    return rc;
}

int presec_amf_verify_ul_reject(const presec_amf_ue_t *s,
        const uint8_t *r, size_t r_len, const uint8_t *val, size_t val_len)
{
    uint8_t tag[PRESEC_TAG_LEN];
    int ok;

    if (s->rej_mode != PRESEC_AMF_REJ_MAC || !val || val_len != PRESEC_TAG_LEN)
        return 0;
    if (presec_nas_reject_mac(s->rej_key, 1, s->rej_th, r, r_len, tag) != 0)
        return 0;
    ok = presec_ct_equal(tag, val, PRESEC_TAG_LEN);
    presec_cleanse(tag, sizeof(tag));
    return ok;
}

int presec_amf_regreq(presec_amf_ue_t *s,
        const uint8_t th0_ue[PRESEC_HASH_LEN],
        const uint8_t th0_gnb[PRESEC_HASH_LEN],
        const uint8_t pk_ue[PRESEC_ECDH_PK_LEN],
        const uint8_t nonce_ue[PRESEC_NONCE_LEN],
        const uint8_t *m0, size_t m0_len, const char **why)
{
    presec_amf_erase(s);
    /* evidence lines (amf.presec.log_pdus only; no-ops otherwise) */
    presec_evidence_value("TH0_UE", th0_ue, PRESEC_HASH_LEN);
    presec_evidence_value("TH0_GNB", th0_gnb, PRESEC_HASH_LEN);
    /* TH1 over M0 with the UE's own TH0: also protects the reject (D10) */
    if (presec_th_next(m0, m0_len, th0_ue, s->th) != 0) {
        *why = "crypto failure (TH1)";
        presec_amf_fail(s);
        return -1;
    }
    presec_evidence_value("TH1", s->th, PRESEC_HASH_LEN);
    s->rej_mode = PRESEC_AMF_REJ_SIG;
    memcpy(s->rej_th, s->th, PRESEC_HASH_LEN);
    if (!presec_ct_equal(th0_ue, th0_gnb, PRESEC_HASH_LEN)) {
        *why = "TH0 mismatch (UE TH0 != TH0_gNB)";
        presec_amf_fail(s);
        return -1;
    }
    memcpy(s->pk_ue, pk_ue, PRESEC_ECDH_PK_LEN);
    memcpy(s->nonce_ue, nonce_ue, PRESEC_NONCE_LEN);
    s->stage = PRESEC_AMF_M0;
    return 0;
}

int presec_amf_authreq_keys(presec_amf_ue_t *s,
        const uint8_t *sk, const uint8_t *nonce)
{
    int rc;
    if (s->stage != PRESEC_AMF_M0)
        return -1;
    if (sk) {
        memcpy(s->sk_amf, sk, PRESEC_ECDH_SK_LEN);
        rc = presec_ecdh_pub_from_priv(s->sk_amf, s->pk_amf);
    } else {
        rc = presec_ecdh_keygen(s->sk_amf, s->pk_amf);
    }
    if (rc == 0) {
        if (nonce)
            memcpy(s->nonce_amf, nonce, PRESEC_NONCE_LEN);
        else
            rc = presec_random(s->nonce_amf, PRESEC_NONCE_LEN);
    }
    if (rc != 0) {
        presec_amf_fail(s);
        return -1;
    }
    s->stage = PRESEC_AMF_M1_KEYS;
    return 0;
}

int presec_amf_authreq_sign(presec_amf_ue_t *s,
        const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN],
        const uint8_t *m1, size_t m1_len, uint8_t sig[PRESEC_SIG_LEN])
{
    uint8_t th2[PRESEC_HASH_LEN], dh[PRESEC_KEY_LEN];
    int ok;
    if (s->stage != PRESEC_AMF_M1_KEYS)
        return -1;
    ok = presec_th_next(m1, m1_len, s->th, th2) == 0 &&
        (presec_evidence_value("TH2", th2, PRESEC_HASH_LEN), 1) &&
        presec_authreq_sign(sk_amf_sig, s->pk_ue, s->nonce_ue,
                s->pk_amf, s->nonce_amf, th2, sig) == 0 &&
        presec_ecdh(s->sk_amf, s->pk_ue, dh) == 0 &&
        presec_kprenas(dh, s->th, s->pk_ue, s->nonce_ue,
                s->pk_amf, s->nonce_amf, s->kprenas) == 0;
    presec_cleanse(dh, sizeof(dh));
    presec_cleanse(s->sk_amf, sizeof(s->sk_amf)); /* single use (4.9) */
    if (!ok) {
        presec_amf_fail(s);
        return -1;
    }
    memcpy(s->th, th2, PRESEC_HASH_LEN);
    s->rej_mode = PRESEC_AMF_REJ_MAC;
    memcpy(s->rej_th, th2, PRESEC_HASH_LEN);
    memcpy(s->rej_key, s->kprenas, PRESEC_KEY_LEN);
    s->stage = PRESEC_AMF_M1_SENT;
    return 0;
}

int presec_amf_authresp(presec_amf_ue_t *s,
        const uint8_t *m2, size_t m2_len,
        const uint8_t tag[PRESEC_TAG_LEN], const char **why)
{
    uint8_t th3[PRESEC_HASH_LEN], exp[PRESEC_TAG_LEN];
    if (s->stage != PRESEC_AMF_M1_SENT) {
        *why = "unexpected Authentication Response";
        presec_amf_fail(s);
        return -1;
    }
    if (presec_th_next(m2, m2_len, s->th, th3) != 0 ||
        (presec_evidence_value("TH3", th3, PRESEC_HASH_LEN), 0) ||
        presec_authresp_tag(s->kprenas, th3, exp) != 0) {
        *why = "crypto failure (TH3)";
        presec_amf_fail(s);
        return -1;
    }
    if (!presec_ct_equal(exp, tag, PRESEC_TAG_LEN)) {
        *why = "AuthTag_UE_2 mismatch";
        presec_cleanse(exp, sizeof(exp));
        presec_amf_fail(s);
        return -1;
    }
    presec_cleanse(exp, sizeof(exp));
    memcpy(s->th, th3, PRESEC_HASH_LEN);
    s->stage = PRESEC_AMF_M2_OK;
    return 0;
}

void presec_amf_set_kseaf(presec_amf_ue_t *s, const uint8_t kseaf[PRESEC_KEY_LEN])
{
    memcpy(s->kseaf, kseaf, PRESEC_KEY_LEN);
    s->kseaf_set = true;
}

static int next(presec_amf_ue_t *s, presec_amf_stage_t expect,
        const uint8_t *m, size_t m_len)
{
    uint8_t th[PRESEC_HASH_LEN];
    if (s->stage != expect || presec_th_next(m, m_len, s->th, th) != 0) {
        presec_amf_fail(s);
        return -1;
    }
    presec_evidence_value(expect == PRESEC_AMF_M2_OK ? "TH4" :
            expect == PRESEC_AMF_M3 ? "TH5" : "TH6", th, PRESEC_HASH_LEN);
    memcpy(s->th, th, PRESEC_HASH_LEN);
    s->stage = (presec_amf_stage_t)(expect + 1);
    return 0;
}

int presec_amf_smc(presec_amf_ue_t *s, const uint8_t *m3, size_t m3_len)
{
    return next(s, PRESEC_AMF_M2_OK, m3, m3_len);
}

int presec_amf_smc_complete(presec_amf_ue_t *s, const uint8_t *m4, size_t m4_len)
{
    return next(s, PRESEC_AMF_M3, m4, m4_len);
}

int presec_amf_reg_accept(presec_amf_ue_t *s,
        const uint8_t *m5, size_t m5_len, uint32_t tac)
{
    uint8_t binding[PRESEC_KEY_LEN];
    int ok;
    if (!s->kseaf_set) {
        presec_amf_fail(s);
        return -1;
    }
    if (next(s, PRESEC_AMF_M4, m5, m5_len) != 0)
        return -1;
    ok = presec_aka_binding(s->kseaf, tac, binding) == 0 &&
        presec_ck_nas0(s->kprenas, binding, s->th, s->ck_nas0) == 0 &&
        presec_fingerprint(s->ck_nas0, s->ck_fp) == 0;
    presec_cleanse(binding, sizeof(binding));
    presec_cleanse(s->kprenas, sizeof(s->kprenas)); /* 4.14 */
    presec_cleanse(s->kseaf, sizeof(s->kseaf));
    s->kseaf_set = false;
    s->rej_mode = PRESEC_AMF_REJ_NONE; /* NAS security is active from here */
    presec_cleanse(s->rej_th, sizeof(s->rej_th));
    presec_cleanse(s->rej_key, sizeof(s->rej_key));
    if (!ok) {
        presec_amf_fail(s);
        return -1;
    }
    return 0; /* stage DONE (set by next) */
}

int presec_amf_crypto_warmup(uint64_t *elapsed_ns)
{
    uint8_t sk[PRESEC_ECDH_SK_LEN], pk[PRESEC_ECDH_PK_LEN];
    uint8_t sk2[PRESEC_ECDH_SK_LEN], pk2[PRESEC_ECDH_PK_LEN];
    uint8_t key[PRESEC_KEY_LEN], seed[PRESEC_SIG_SK_LEN];
    uint8_t pk_sig[PRESEC_SIG_PK_LEN], sig[PRESEC_SIG_LEN];
    uint8_t h[PRESEC_HASH_LEN], tag[PRESEC_TAG_LEN];
    static const uint8_t msg[] = "presec warm-up";
    uint64_t t0 = presec_monotonic_ns();
    int ok = presec_ecdh_keygen(sk, pk) == 0 &&
        presec_ecdh_keygen(sk2, pk2) == 0 &&
        presec_ecdh(sk, pk2, key) == 0 &&
        presec_random(seed, sizeof(seed)) == 0 &&
        presec_sign_pub_from_priv(seed, pk_sig) == 0 &&
        presec_sign(seed, msg, sizeof(msg), sig) == 0 &&
        presec_verify(pk_sig, msg, sizeof(msg), sig) == 1 &&
        presec_hash(msg, sizeof(msg), h) == 0 &&
        presec_kdf(key, sizeof(key), msg, sizeof(msg), h) == 0 &&
        presec_mac(key, msg, sizeof(msg), tag) == 0;

    if (elapsed_ns)
        *elapsed_ns = presec_monotonic_ns() - t0;
    presec_cleanse(sk, sizeof(sk));
    presec_cleanse(sk2, sizeof(sk2));
    presec_cleanse(key, sizeof(key));
    presec_cleanse(seed, sizeof(seed));
    return ok ? 0 : -1;
}
