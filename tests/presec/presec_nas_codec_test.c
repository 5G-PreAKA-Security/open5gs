/*
 * presec_nas_codec_test.c - the generated Open5GS 5GMM codec handles the presec
 * (V13) NAS IEs (T4). Decodes the vector messages M0 (Registration Request),
 * M1_full (Authentication Request) and M2_full (Authentication Response),
 * checks every presec field, re-encodes and requires identical bytes.
 * Also checks that the standard parts (no presec IEs) round-trip unchanged.
 * Exit code 0 = pass.
 */
#include <stdio.h>
#include <string.h>

#include "ogs-nas-5gs.h"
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

#define TLVE_LEN(n) (3 + (n))

static ogs_pkbuf_t *buf_from(const uint8_t *b, size_t n)
{
    ogs_pkbuf_t *p = ogs_pkbuf_alloc(NULL, OGS_MAX_SDU_LEN);
    ogs_assert(p);
    ogs_pkbuf_put_data(p, b, n);
    return p;
}

static int field_eq(uint16_t len, const void *buf, const uint8_t *exp, size_t n)
{
    return len == n && buf && memcmp(buf, exp, n) == 0;
}

/* decode b, run check(), re-encode, compare with b */
static int roundtrip(const uint8_t *b, size_t n, ogs_nas_5gs_message_t *m,
        ogs_pkbuf_t **keep)
{
    ogs_pkbuf_t *in = buf_from(b, n), *out;
    int same;

    memset(m, 0, sizeof(*m));
    if (ogs_nas_5gmm_decode(m, in) != OGS_OK) {
        ogs_pkbuf_free(in);
        *keep = NULL;
        return -1;
    }
    out = ogs_nas_5gmm_encode(m);
    same = out && out->len == n && memcmp(out->data, b, n) == 0;
    if (out)
        ogs_pkbuf_free(out);
    *keep = in; /* decoded fields point into it */
    return same ? 1 : 0;
}

static void test_regreq(void)
{
    ogs_nas_5gs_message_t m;
    ogs_nas_5gs_registration_request_t *r = &m.gmm.registration_request;
    ogs_pkbuf_t *keep;
    const size_t std_len = sizeof(PV_m0) - TLVE_LEN(32) - TLVE_LEN(16) - TLVE_LEN(32);
    const uint64_t presec_bits =
        OGS_NAS_5GS_REGISTRATION_REQUEST_PRESEC_UE_NAS_PUBLIC_KEY_PRESENT |
        OGS_NAS_5GS_REGISTRATION_REQUEST_PRESEC_UE_NAS_NONCE_PRESENT |
        OGS_NAS_5GS_REGISTRATION_REQUEST_PRESEC_TH0_PRESENT;
    int rt;

    rt = roundtrip(PV_m0, sizeof(PV_m0), &m, &keep);
    CHECK("RegReq M0 decodes", rt >= 0 && m.gmm.h.message_type == OGS_NAS_5GS_REGISTRATION_REQUEST);
    CHECK("RegReq M0 re-encodes byte-identical", rt == 1);
    CHECK("RegReq presec presence bits", (r->presencemask & presec_bits) == presec_bits);
    CHECK("RegReq 0x7C pk_ue_eph_nas",
            field_eq(r->presec_ue_nas_public_key.length, r->presec_ue_nas_public_key.buffer,
                PV_pk_ue_eph_nas, 32));
    CHECK("RegReq 0x7D nonce_ue_nas",
            field_eq(r->presec_ue_nas_nonce.length, r->presec_ue_nas_nonce.buffer,
                PV_nonce_ue_nas, 16));
    CHECK("RegReq 0x7E TH0",
            field_eq(r->presec_th0.length, r->presec_th0.buffer, PV_th0, 32));
    if (keep) ogs_pkbuf_free(keep);

    rt = roundtrip(PV_m0, std_len, &m, &keep);
    CHECK("RegReq standard part round-trips, no presec bits",
            rt == 1 && (r->presencemask & presec_bits) == 0);
    if (keep) ogs_pkbuf_free(keep);
}

static void test_authreq(void)
{
    ogs_nas_5gs_message_t m;
    ogs_nas_5gs_authentication_request_t *a = &m.gmm.authentication_request;
    ogs_pkbuf_t *keep;
    const size_t std_len = sizeof(PV_m1) - TLVE_LEN(1) - TLVE_LEN(32) - TLVE_LEN(16);
    const uint64_t presec_bits =
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_MODE_INDICATOR_PRESENT |
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_AMF_NAS_PUBLIC_KEY_PRESENT |
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_AMF_NAS_NONCE_PRESENT |
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_SIGNATURE_PRESENT;
    static const uint8_t bootstrap = 0x01;
    int rt;

    rt = roundtrip(PV_m1_full, sizeof(PV_m1_full), &m, &keep);
    CHECK("AuthReq M1_full decodes", rt >= 0 && m.gmm.h.message_type == OGS_NAS_5GS_AUTHENTICATION_REQUEST);
    CHECK("AuthReq M1_full re-encodes byte-identical (0x7F last)", rt == 1);
    CHECK("AuthReq presec presence bits", (a->presencemask & presec_bits) == presec_bits);
    CHECK("AuthReq 0x7A mode = Bootstrap",
            field_eq(a->presec_mode_indicator.length, a->presec_mode_indicator.buffer, &bootstrap, 1));
    CHECK("AuthReq 0x7C pk_amf_eph_nas",
            field_eq(a->presec_amf_nas_public_key.length, a->presec_amf_nas_public_key.buffer,
                PV_pk_amf_eph_nas, 32));
    CHECK("AuthReq 0x7D nonce_amf_nas",
            field_eq(a->presec_amf_nas_nonce.length, a->presec_amf_nas_nonce.buffer,
                PV_nonce_amf_nas, 16));
    CHECK("AuthReq 0x7F Sig_AMF_NAS",
            field_eq(a->presec_signature.length, a->presec_signature.buffer, PV_sig_amf_nas, 64));
    CHECK("AuthReq standard RAND/AUTN still decoded",
            (a->presencemask & OGS_NAS_5GS_AUTHENTICATION_REQUEST_AUTHENTICATION_PARAMETER_RAND_PRESENT) &&
            (a->presencemask & OGS_NAS_5GS_AUTHENTICATION_REQUEST_AUTHENTICATION_PARAMETER_AUTN_PRESENT));
    if (keep) ogs_pkbuf_free(keep);

    /* M1 (before the signature is appended) is the signed message: also a valid PDU */
    rt = roundtrip(PV_m1, sizeof(PV_m1), &m, &keep);
    CHECK("AuthReq M1 (no 0x7F) round-trips",
            rt == 1 && !(a->presencemask & OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_SIGNATURE_PRESENT));
    if (keep) ogs_pkbuf_free(keep);

    rt = roundtrip(PV_m1, std_len, &m, &keep);
    CHECK("AuthReq standard part round-trips, no presec bits",
            rt == 1 && (a->presencemask & presec_bits) == 0);
    if (keep) ogs_pkbuf_free(keep);
}

static void test_authresp(void)
{
    ogs_nas_5gs_message_t m;
    ogs_nas_5gs_authentication_response_t *a = &m.gmm.authentication_response;
    ogs_pkbuf_t *keep;
    int rt;

    rt = roundtrip(PV_m2_full, sizeof(PV_m2_full), &m, &keep);
    CHECK("AuthResp M2_full decodes", rt >= 0 && m.gmm.h.message_type == OGS_NAS_5GS_AUTHENTICATION_RESPONSE);
    CHECK("AuthResp M2_full re-encodes byte-identical", rt == 1);
    CHECK("AuthResp 0x7F AuthTag_UE_2",
            (a->presencemask & OGS_NAS_5GS_AUTHENTICATION_RESPONSE_PRESEC_AUTH_TAG_PRESENT) &&
            field_eq(a->presec_auth_tag.length, a->presec_auth_tag.buffer, PV_auth_tag_ue_2, 16));
    CHECK("AuthResp RES* still decoded",
            (a->presencemask & OGS_NAS_5GS_AUTHENTICATION_RESPONSE_AUTHENTICATION_RESPONSE_PARAMETER_PRESENT) &&
            a->authentication_response_parameter.length == 16);
    if (keep) ogs_pkbuf_free(keep);

    rt = roundtrip(PV_m2, sizeof(PV_m2), &m, &keep);
    CHECK("AuthResp standard M2 round-trips, no tag",
            rt == 1 && !(a->presencemask & OGS_NAS_5GS_AUTHENTICATION_RESPONSE_PRESEC_AUTH_TAG_PRESENT));
    if (keep) ogs_pkbuf_free(keep);
}

/* D10: protected pre-security rejects round-trip, 0x7F decoded, last */
static void test_rejects(void)
{
    struct { const char *name; const uint8_t *full; size_t full_len, r_len; const uint8_t *val; size_t vlen; } t[] = {
        {"RegReject + Sig_Rej_DL", PV_rej_reg_full, sizeof(PV_rej_reg_full), sizeof(PV_rej_reg_r), PV_sig_rej_reg_dl, 64},
        {"AuthReject + Tag_Rej_DL", PV_rej_auth_full, sizeof(PV_rej_auth_full), sizeof(PV_rej_auth_r), PV_tag_rej_auth_dl, 16},
        {"AuthFailure + Tag_Rej_UL", PV_rej_authfail_full, sizeof(PV_rej_authfail_full), sizeof(PV_rej_authfail_r), PV_tag_rej_authfail_ul, 16},
        {"SMR + Tag_Rej_UL", PV_rej_smr_full, sizeof(PV_rej_smr_full), sizeof(PV_rej_smr_r), PV_tag_rej_smr_ul, 16},
    };
    char name[96];
    size_t i;
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        ogs_nas_5gs_message_t m;
        ogs_pkbuf_t *keep;
        ogs_nas_presec_reject_auth_t *f;
        int rt = roundtrip(t[i].full, t[i].full_len, &m, &keep);
        switch (m.gmm.h.message_type) {
        case OGS_NAS_5GS_REGISTRATION_REJECT: f = &m.gmm.registration_reject.presec_reject_auth; break;
        case OGS_NAS_5GS_AUTHENTICATION_REJECT: f = &m.gmm.authentication_reject.presec_reject_auth; break;
        case OGS_NAS_5GS_AUTHENTICATION_FAILURE: f = &m.gmm.authentication_failure.presec_reject_auth; break;
        default: f = &m.gmm.security_mode_reject.presec_reject_auth; break;
        }
        snprintf(name, sizeof(name), "%s: decode + byte-identical re-encode", t[i].name);
        CHECK(name, rt == 1);
        snprintf(name, sizeof(name), "%s: 0x7F value, last IE", t[i].name);
        CHECK(name, keep && field_eq(f->length, f->buffer, t[i].val, t[i].vlen) &&
                (const uint8_t *)f->buffer == (const uint8_t *)keep->data + t[i].full_len - t[i].vlen);
        if (keep) ogs_pkbuf_free(keep);
        rt = roundtrip(t[i].full, t[i].r_len, &m, &keep);
        snprintf(name, sizeof(name), "%s: standard part round-trips", t[i].name);
        CHECK(name, rt == 1);
        if (keep) ogs_pkbuf_free(keep);
    }
}

static void test_truncated(void)
{
    ogs_nas_5gs_message_t m;
    ogs_pkbuf_t *in;
    /* cut inside the trailing 0x7F IE: the decoder must fail, not read past the end */
    in = buf_from(PV_m1_full, sizeof(PV_m1_full) - 10);
    memset(&m, 0, sizeof(m));
    CHECK("AuthReq truncated 0x7F IE rejected", ogs_nas_5gmm_decode(&m, in) != OGS_OK);
    ogs_pkbuf_free(in);
    in = buf_from(PV_m2_full, sizeof(PV_m2_full) - 1);
    memset(&m, 0, sizeof(m));
    CHECK("AuthResp truncated 0x7F IE rejected", ogs_nas_5gmm_decode(&m, in) != OGS_OK);
    ogs_pkbuf_free(in);
}

int main(void)
{
    ogs_pkbuf_config_t config;

    ogs_core_initialize();
    ogs_log_install_domain(&__ogs_nas_domain, "nas", OGS_LOG_FATAL);
    ogs_pkbuf_default_init(&config);
    ogs_pkbuf_default_create(&config);

    test_regreq();
    test_authreq();
    test_authresp();
    test_rejects();
    test_truncated();

    printf("%d/%d checks passed\n", checks - failures, checks);
    ogs_pkbuf_default_destroy();
    ogs_core_terminate();
    return failures == 0 ? 0 : 1;
}
