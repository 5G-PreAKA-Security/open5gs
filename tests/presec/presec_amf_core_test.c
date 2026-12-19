/*
 * presec_amf_core_test.c - the AMF-side presec (V13) NAS logic
 * (src/amf/presec-amf-core.c) reproduces the shared vectors (T7).
 * Exit code 0 = pass.
 */
#include <stdio.h>
#include <string.h>

#include "presec-amf-core.h"
#include "presec_vectors.h"

static int failures, checks;

#define CHECK(name, cond)                \
    do {                                 \
        checks++;                        \
        if (cond) {                      \
            printf("ok   %s\n", name);   \
        } else {                         \
            printf("FAIL %s\n", name);   \
            failures++;                  \
        }                                \
    } while (0)

static const uint8_t zero[32];

/* run the vector flow up to M1_SENT */
static int to_m1(presec_amf_ue_t *s, uint8_t sig[64])
{
    const char *why = "";
    return presec_amf_regreq(s, PV_th0, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas,
                PV_m0, sizeof(PV_m0), &why) == 0 &&
        presec_amf_authreq_keys(s, PV_sk_amf_eph_nas, PV_nonce_amf_nas) == 0 &&
        presec_amf_authreq_sign(s, PV_sk_amf_sig, PV_m1, sizeof(PV_m1), sig) == 0;
}

int main(void)
{
    presec_amf_ue_t s, c;
    uint8_t sig[64], th0x[32], tag[16], m2x[sizeof(PV_m2)];
    const char *why = "";

    /* 4.9 Registration Request */
    memcpy(th0x, PV_th0, 32);
    th0x[0] ^= 1;
    CHECK("regreq: TH0 mismatch rejected",
            presec_amf_regreq(&s, th0x, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas,
                PV_m0, sizeof(PV_m0), &why) != 0 && s.stage == PRESEC_AMF_FAILED);
    CHECK("regreq: TH1 == vector",
            presec_amf_regreq(&s, PV_th0, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas,
                PV_m0, sizeof(PV_m0), &why) == 0 && memcmp(s.th, PV_th1, 32) == 0);

    /* 4.9 Authentication Request */
    CHECK("authreq: sign before keys rejected",
            presec_amf_authreq_sign(&s, PV_sk_amf_sig, PV_m1, sizeof(PV_m1), sig) != 0);
    presec_amf_regreq(&s, PV_th0, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas,
            PV_m0, sizeof(PV_m0), &why);
    CHECK("authreq: keys, pk_amf_eph_nas == vector",
            presec_amf_authreq_keys(&s, PV_sk_amf_eph_nas, PV_nonce_amf_nas) == 0 &&
            memcmp(s.pk_amf, PV_pk_amf_eph_nas, 32) == 0);
    CHECK("authreq: Sig_AMF_NAS == vector (Ed25519 deterministic)",
            presec_amf_authreq_sign(&s, PV_sk_amf_sig, PV_m1, sizeof(PV_m1), sig) == 0 &&
            memcmp(sig, PV_sig_amf_nas, 64) == 0);
    CHECK("authreq: TH2 == vector", memcmp(s.th, PV_th2, 32) == 0);
    CHECK("authreq: KpreNAS == vector", memcmp(s.kprenas, PV_kprenas, 32) == 0);
    CHECK("authreq: sk_amf_eph_nas erased", memcmp(s.sk_amf, zero, 32) == 0);

    /* 4.12 Authentication Response: negative cases on copies */
    c = s;
    memcpy(tag, PV_auth_tag_ue_2, 16);
    tag[15] ^= 1;
    CHECK("authresp: corrupted tag rejected",
            presec_amf_authresp(&c, PV_m2, sizeof(PV_m2), tag, &why) != 0 &&
            c.stage == PRESEC_AMF_FAILED && memcmp(c.kprenas, zero, 32) == 0);
    c = s;
    memcpy(m2x, PV_m2, sizeof(PV_m2));
    m2x[10] ^= 1; /* RES* changed */
    CHECK("authresp: tampered M2 rejected",
            presec_amf_authresp(&c, m2x, sizeof(m2x), PV_auth_tag_ue_2, &why) != 0);
    CHECK("authresp: valid tag accepted, TH3 == vector",
            presec_amf_authresp(&s, PV_m2, sizeof(PV_m2), PV_auth_tag_ue_2, &why) == 0 &&
            memcmp(s.th, PV_th3, 32) == 0);
    CHECK("authresp: replay rejected (stage)",
            (c = s, presec_amf_authresp(&c, PV_m2, sizeof(PV_m2), PV_auth_tag_ue_2, &why) != 0));

    /* 4.13 / 4.14 */
    presec_amf_set_kseaf(&s, PV_kseaf);
    CHECK("smc: TH4 == vector",
            presec_amf_smc(&s, PV_m3, sizeof(PV_m3)) == 0 && memcmp(s.th, PV_th4, 32) == 0);
    CHECK("smc complete: TH5 == vector",
            presec_amf_smc_complete(&s, PV_m4, sizeof(PV_m4)) == 0 && memcmp(s.th, PV_th5, 32) == 0);
    CHECK("reg accept: TH6 + CK_NAS_0 == vector",
            presec_amf_reg_accept(&s, PV_m5, sizeof(PV_m5), PV_TAC) == 0 &&
            s.stage == PRESEC_AMF_DONE && memcmp(s.th, PV_th6, 32) == 0 &&
            memcmp(s.ck_nas0, PV_ck_nas_0, 32) == 0);
    CHECK("reg accept: CK_NAS_0 fingerprint == vector", strcmp(s.ck_fp, PV_ck_nas_0_fp) == 0);
    CHECK("reg accept: KpreNAS and K_SEAF copy erased",
            memcmp(s.kprenas, zero, 32) == 0 && memcmp(s.kseaf, zero, 32) == 0 && !s.kseaf_set);

    /* order / missing K_SEAF */
    CHECK("order: Registration Accept before SMC Complete rejected",
            to_m1(&c, sig) && presec_amf_authresp(&c, PV_m2, sizeof(PV_m2), PV_auth_tag_ue_2, &why) == 0 &&
            (presec_amf_set_kseaf(&c, PV_kseaf), presec_amf_smc(&c, PV_m3, sizeof(PV_m3)) == 0) &&
            presec_amf_reg_accept(&c, PV_m5, sizeof(PV_m5), PV_TAC) != 0 && c.stage == PRESEC_AMF_FAILED);
    CHECK("order: CK_NAS_0 without K_SEAF rejected",
            to_m1(&c, sig) && presec_amf_authresp(&c, PV_m2, sizeof(PV_m2), PV_auth_tag_ue_2, &why) == 0 &&
            presec_amf_smc(&c, PV_m3, sizeof(PV_m3)) == 0 &&
            presec_amf_smc_complete(&c, PV_m4, sizeof(PV_m4)) == 0 &&
            presec_amf_reg_accept(&c, PV_m5, sizeof(PV_m5), PV_TAC) != 0);
    CHECK("order: wrong TAC gives a different CK_NAS_0",
            to_m1(&c, sig) && presec_amf_authresp(&c, PV_m2, sizeof(PV_m2), PV_auth_tag_ue_2, &why) == 0 &&
            (presec_amf_set_kseaf(&c, PV_kseaf), presec_amf_smc(&c, PV_m3, sizeof(PV_m3)) == 0) &&
            presec_amf_smc_complete(&c, PV_m4, sizeof(PV_m4)) == 0 &&
            presec_amf_reg_accept(&c, PV_m5, sizeof(PV_m5), PV_TAC + 1) == 0 &&
            memcmp(c.ck_nas0, PV_ck_nas_0, 32) != 0);

    /* D10 pre-security rejects */
    {
        uint8_t out[64], bad[16];
        size_t n = 0;
        /* Registration Reject before KpreNAS: AMF signature over TH1 */
        presec_amf_regreq(&c, PV_th0, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas, PV_m0, sizeof(PV_m0), &why);
        CHECK("reject: RegReject sig (TH1) == vector",
                presec_amf_reject_auth(&c, PV_sk_amf_sig, PV_rej_reg_r, sizeof(PV_rej_reg_r), out, &n) == 0 &&
                n == 64 && memcmp(out, PV_sig_rej_reg_dl, 64) == 0);
        CHECK("reject: material single use",
                presec_amf_reject_auth(&c, PV_sk_amf_sig, PV_rej_reg_r, sizeof(PV_rej_reg_r), out, &n) != 0);
        /* TH0 mismatch: still signed, with TH1 from the UE's own TH0 */
        presec_amf_regreq(&c, PV_th0, th0x, PV_pk_ue_eph_nas, PV_nonce_ue_nas, PV_m0, sizeof(PV_m0), &why);
        CHECK("reject: after TH0 mismatch, RegReject sig == vector",
                c.stage == PRESEC_AMF_FAILED &&
                presec_amf_reject_auth(&c, PV_sk_amf_sig, PV_rej_reg_r, sizeof(PV_rej_reg_r), out, &n) == 0 &&
                n == 64 && memcmp(out, PV_sig_rej_reg_dl, 64) == 0);
        /* with KpreNAS: MAC over TH2 */
        to_m1(&c, sig);
        CHECK("reject: UL AuthFailure tag verifies",
                presec_amf_verify_ul_reject(&c, PV_rej_authfail_r, sizeof(PV_rej_authfail_r),
                    PV_tag_rej_authfail_ul, 16) == 1);
        CHECK("reject: UL SMR tag verifies",
                presec_amf_verify_ul_reject(&c, PV_rej_smr_r, sizeof(PV_rej_smr_r), PV_tag_rej_smr_ul, 16) == 1);
        memcpy(bad, PV_tag_rej_smr_ul, 16);
        bad[0] ^= 1;
        CHECK("reject: UL bad tag rejected",
                presec_amf_verify_ul_reject(&c, PV_rej_smr_r, sizeof(PV_rej_smr_r), bad, 16) == 0);
        CHECK("reject: UL tag on other message rejected",
                presec_amf_verify_ul_reject(&c, PV_rej_authfail_r, sizeof(PV_rej_authfail_r), PV_tag_rej_smr_ul, 16) == 0);
        CHECK("reject: UL missing tag rejected",
                presec_amf_verify_ul_reject(&c, PV_rej_smr_r, sizeof(PV_rej_smr_r), NULL, 0) == 0);
        /* bad AuthResp -> FAILED, AuthReject still MAC'd */
        memcpy(tag, PV_auth_tag_ue_2, 16);
        tag[0] ^= 1;
        presec_amf_authresp(&c, PV_m2, sizeof(PV_m2), tag, &why);
        CHECK("reject: after bad AuthResp, AuthReject tag (TH2) == vector",
                c.stage == PRESEC_AMF_FAILED && memcmp(c.kprenas, zero, 32) == 0 &&
                presec_amf_reject_auth(&c, PV_sk_amf_sig, PV_rej_auth_r, sizeof(PV_rej_auth_r), out, &n) == 0 &&
                n == 16 && memcmp(out, PV_tag_rej_auth_dl, 16) == 0);
        presec_amf_erase(&c);
        CHECK("reject: none after erase (OFF)",
                presec_amf_reject_auth(&c, PV_sk_amf_sig, PV_rej_auth_r, sizeof(PV_rej_auth_r), out, &n) != 0);
    }

    /* random keys */
    presec_amf_regreq(&c, PV_th0, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas, PV_m0, sizeof(PV_m0), &why);
    CHECK("random AMF eph keys",
            presec_amf_authreq_keys(&c, NULL, NULL) == 0 && memcmp(c.pk_amf, PV_pk_amf_eph_nas, 32) != 0);
    presec_amf_erase(&c);
    presec_amf_erase(&s);

    /* crypto warm-up: succeeds, repeatable */
    {
        uint64_t ns1 = 0, ns2 = 0;
        CHECK("crypto warm-up", presec_amf_crypto_warmup(&ns1) == 0 && ns1 > 0);
        CHECK("crypto warm-up repeatable", presec_amf_crypto_warmup(&ns2) == 0 && ns2 > 0);
        printf("  (warm-up %llu ns, again %llu ns)\n", (unsigned long long)ns1, (unsigned long long)ns2);
    }

    printf("%d/%d checks passed\n", checks - failures, checks);
    return failures == 0 ? 0 : 1;
}
