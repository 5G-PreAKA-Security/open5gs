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

    /* random keys */
    presec_amf_regreq(&c, PV_th0, PV_th0, PV_pk_ue_eph_nas, PV_nonce_ue_nas, PV_m0, sizeof(PV_m0), &why);
    CHECK("random AMF eph keys",
            presec_amf_authreq_keys(&c, NULL, NULL) == 0 && memcmp(c.pk_amf, PV_pk_amf_eph_nas, 32) != 0);
    presec_amf_erase(&c);
    presec_amf_erase(&s);

    printf("%d/%d checks passed\n", checks - failures, checks);
    return failures == 0 ? 0 : 1;
}
