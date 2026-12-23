/*
 * presec-amf.c - presec (V13) glue in the Open5GS AMF (see header).
 * Logs: PRESEC <EVENT> OK|FAIL <reason>, PRESEC CK_NAS_0_FP <hex>. Never keys.
 */
#include "presec-amf.h"

#define PRESEC_TLVE_HDR_LEN 3

/* evidence lines (amf.presec.log_pdus only): derived values by name, see presec_crypto.h */
static void presec_amf_evidence(const char *name, const char *kind,
        const char *hex, void *ctx)
{
    (void)ctx;
    ogs_info("PRESEC EVIDENCE %s %s %s", name, kind, hex);
}

static void presec_amf_crypto_ts(const char *name, uint64_t elapsed_ns, void *ctx)
{
    (void)ctx;
    ogs_info("PRESEC_TS AMF CRYPTO_%s %llu - %llu", name,
            (unsigned long long)presec_monotonic_ns(),
            (unsigned long long)elapsed_ns);
}

/* A.6.1: ... <elapsed_ns> <cycles> <instructions> ("- -" if the counters are unavailable) */
static void presec_amf_crypto_ts_cycles(const char *name, uint64_t elapsed_ns,
        int64_t cycles, int64_t instr, void *ctx)
{
    (void)ctx;
    if (cycles < 0)
        ogs_info("PRESEC_TS AMF CRYPTO_%s %llu - %llu - -", name,
                (unsigned long long)presec_monotonic_ns(),
                (unsigned long long)elapsed_ns);
    else
        ogs_info("PRESEC_TS AMF CRYPTO_%s %llu - %llu %lld %lld", name,
                (unsigned long long)presec_monotonic_ns(),
                (unsigned long long)elapsed_ns,
                (long long)cycles, (long long)instr);
}

void presec_amf_ts(const char *event, uint64_t key, size_t bytes)
{
    if (amf_self()->presec.measure)
        ogs_info("PRESEC_TS AMF %s %llu amf%llu %zu", event,
                (unsigned long long)presec_monotonic_ns(),
                (unsigned long long)key, bytes);
}

void presec_amf_ts_nas(const char *dir, uint64_t key, const ogs_pkbuf_t *pdu)
{
    char ev[48];
    if (!amf_self()->presec.measure || !pdu)
        return;
    ogs_snprintf(ev, sizeof(ev), "NAS_%s_%s",
            presec_nas_msg_name(pdu->data, pdu->len), dir);
    presec_amf_ts(ev, key, pdu->len);
}

void presec_amf_pdu(const char *layer, const char *dir, const char *msg,
        const uint8_t *data, size_t len)
{
    char hex[2 * PRESEC_PDU_CHUNK + 1];
    uint64_t ns;
    size_t k, n;

    if (!amf_self()->presec.log_pdus || !data)
        return;
    ns = presec_monotonic_ns();
    n = len ? (len + PRESEC_PDU_CHUNK - 1) / PRESEC_PDU_CHUNK : 1;
    for (k = 0; k < n; k++) {
        size_t off = k * PRESEC_PDU_CHUNK;
        presec_hex(hex, sizeof(hex), data + off, len - off);
        ogs_info("PRESEC_PDU AMF %s %s %s %llu - %zu %zu/%zu %s",
                layer, dir, msg, (unsigned long long)ns, len, k + 1, n, hex);
    }
}

void presec_amf_pdu_nas(const char *dir, const ogs_pkbuf_t *pdu)
{
    if (!amf_self()->presec.log_pdus || !pdu)
        return;
    presec_amf_pdu("NAS", dir, presec_nas_msg_name(pdu->data, pdu->len),
            pdu->data, pdu->len);
}

bool presec_amf_test_hook(const char *name)
{
    const char *h = amf_self()->presec.test_hook;
    return h && name && strstr(h, name) != NULL;
}

/* T9 (PLAN §7.25): the drop_* hooks drop the first matching uplink message
 * once per AMF run, as if it were lost, so the AMF retransmits (T3560 /
 * T3550) */
static const char *const presec_amf_hooks[] = {
    "strip_reject_protection", "drop_authresp", "drop_smc_complete",
    "drop_reg_complete",
};

bool presec_amf_test_drop_once(const char *name)
{
    static unsigned dropped;
    unsigned bit = 0;
    int i;

    if (!presec_amf_test_hook(name))
        return false;
    for (i = 0; i < (int)OGS_ARRAY_SIZE(presec_amf_hooks); i++)
        if (!strcmp(presec_amf_hooks[i], name))
            bit = 1u << i;
    if (!bit || (dropped & bit))
        return false;
    dropped |= bit;
    return true;
}

int presec_amf_init(void)
{
    char hex[2 * PRESEC_SIG_PK_LEN + 1];
    const char *h = amf_self()->presec.test_hook;

    if (h && *h) {
        bool known = false;
        int i;
        for (i = 0; i < (int)OGS_ARRAY_SIZE(presec_amf_hooks); i++)
            if (!strcmp(h, presec_amf_hooks[i]))
                known = true;
        if (!known) {
            ogs_fatal("PRESEC INIT FAIL: unknown amf.presec.test_hook '%s'", h);
            return OGS_ERROR;
        }
        ogs_warn("PRESEC TEST_HOOK active: %s (negative test, never in "
                "normal operation)", h);
    }

    /* before the timing callbacks: the warm-up gives no CRYPTO_ lines */
    if (amf_self()->presec.enabled && amf_self()->presec.crypto_warmup) {
        uint64_t warmup_ns = 0;
        if (presec_amf_crypto_warmup(&warmup_ns) != 0) {
            ogs_fatal("PRESEC WARMUP FAIL");
            return OGS_ERROR;
        }
        ogs_info("PRESEC WARMUP done thread=main %llu ns",
                (unsigned long long)warmup_ns);
    }

    if (amf_self()->presec.measure) {
        presec_set_timing_cb(presec_amf_crypto_ts, NULL);
        ogs_info("PRESEC MEASURE on (PRESEC_TS lines)");
        if (amf_self()->presec.measure_cycles) {
            /* this is the AMF main thread, which also runs the primitives */
            presec_set_timing_ex_cb(presec_amf_crypto_ts_cycles, NULL);
            ogs_info("PRESEC CYCLES on method=%s",
                    presec_cycle_counting_method());
        }
    }
    if (amf_self()->presec.log_pdus) {
        presec_set_evidence_cb(presec_amf_evidence, NULL);
        ogs_info("PRESEC LOG_PDUS on (PRESEC_PDU lines, NAS hex; "
                "PRESEC EVIDENCE lines)");
    }

    if (!amf_self()->presec.enabled) {
        ogs_info("PRESEC INIT OK enabled=0");
        return OGS_OK;
    }
    if (!amf_self()->presec.sk_sig_file ||
        presec_load_sig_sk_pem(amf_self()->presec.sk_sig_file,
            amf_self()->presec.sk_sig) != 0 ||
        presec_sign_pub_from_priv(amf_self()->presec.sk_sig,
            amf_self()->presec.pk_sig) != 0) {
        ogs_fatal("PRESEC INIT FAIL: amf.presec.sk_sig_file missing or "
                "invalid [%s]",
                amf_self()->presec.sk_sig_file ?
                    amf_self()->presec.sk_sig_file : "(none)");
        return OGS_ERROR;
    }
    presec_hex_encode(amf_self()->presec.pk_sig, PRESEC_SIG_PK_LEN, hex);
    ogs_info("PRESEC INIT OK enabled=1 crypto_warmup=%d pk_AMF_sig=%s",
            amf_self()->presec.crypto_warmup ? 1 : 0, hex);
    return OGS_OK;
}

static const char *ue_id(amf_ue_t *amf_ue)
{
    return amf_ue->supi ? amf_ue->supi :
        (amf_ue->suci ? amf_ue->suci : "unknown");
}

static bool tlve_ok(uint16_t length, const void *buffer, uint16_t want)
{
    return length == want && buffer != NULL;
}

ogs_nas_5gmm_cause_t presec_amf_handle_registration_request(
        amf_ue_t *amf_ue, ogs_nas_security_header_type_t h,
        NGAP_ProcedureCode_t ngap_code,
        ogs_nas_5gs_registration_request_t *rr, ogs_pkbuf_t *pkbuf)
{
    ran_ue_t *ran_ue = NULL;
    const char *why = "";
    const uint64_t presec_bits =
        OGS_NAS_5GS_REGISTRATION_REQUEST_PRESEC_UE_NAS_PUBLIC_KEY_PRESENT|
        OGS_NAS_5GS_REGISTRATION_REQUEST_PRESEC_UE_NAS_NONCE_PRESENT|
        OGS_NAS_5GS_REGISTRATION_REQUEST_PRESEC_TH0_PRESENT;

    if (!presec_amf_enabled()) {
        presec_amf_erase(&amf_ue->presec);
        return OGS_5GMM_CAUSE_REQUEST_ACCEPTED;
    }

    ran_ue = ran_ue_find_by_id(amf_ue->ran_ue_id);
    if (ngap_code != NGAP_ProcedureCode_id_InitialUEMessage ||
        h.integrity_protected || h.ciphered)
        why = "only the plain initial SUCI Registration Request is "
            "supported (GUTI / protected path out of scope)";
    else if ((rr->presencemask & presec_bits) != presec_bits)
        why = "missing presec IEs (UE not presec-capable?)";
    else if (!tlve_ok(rr->presec_ue_nas_public_key.length,
                rr->presec_ue_nas_public_key.buffer, PRESEC_ECDH_PK_LEN) ||
            !tlve_ok(rr->presec_ue_nas_nonce.length,
                rr->presec_ue_nas_nonce.buffer, PRESEC_NONCE_LEN) ||
            !tlve_ok(rr->presec_th0.length,
                rr->presec_th0.buffer, PRESEC_HASH_LEN))
        why = "malformed presec IEs";
    else if (!ran_ue || !ran_ue->presec_th0_present)
        why = "no TH0_gNB from the gNB (gNB not presec-capable?)";
    else if (!pkbuf || pkbuf->len == 0)
        why = "no M0 bytes";
    else if (presec_amf_regreq(&amf_ue->presec,
                rr->presec_th0.buffer, ran_ue->presec_th0,
                rr->presec_ue_nas_public_key.buffer,
                rr->presec_ue_nas_nonce.buffer,
                pkbuf->data, pkbuf->len, &why) == 0) {
        ogs_info("[%s] PRESEC REGREQ OK (TH0 == TH0_gNB, M0 %d B, TH1)",
                ue_id(amf_ue), (int)pkbuf->len);
        return OGS_5GMM_CAUSE_REQUEST_ACCEPTED;
    }

    ogs_error("[%s] PRESEC REGREQ_FAIL %s: Registration Reject",
            ue_id(amf_ue), why);
    presec_amf_fail(&amf_ue->presec);
    return OGS_5GMM_CAUSE_PROTOCOL_ERROR_UNSPECIFIED;
}

ogs_pkbuf_t *presec_amf_build_authentication_request(
        amf_ue_t *amf_ue, ogs_nas_5gs_message_t *message)
{
    static const uint8_t mode = PRESEC_NAS_MODE_BOOTSTRAP;
    ogs_nas_5gs_authentication_request_t *ar =
        &message->gmm.authentication_request;
    presec_amf_ue_t *s = &amf_ue->presec;
    ogs_pkbuf_t *m1 = NULL, *m1_full = NULL;
    uint8_t sig[PRESEC_SIG_LEN];

    if (s->stage != PRESEC_AMF_M0) {
        /* e.g. re-authentication after Synch / ngKSI failure */
        ogs_error("[%s] PRESEC AUTHREQ_FAIL presec state %d: only one "
                "Authentication Request per bootstrap", ue_id(amf_ue), s->stage);
        presec_amf_fail(s);
        return NULL;
    }
    if (presec_amf_authreq_keys(s, NULL, NULL) != 0) {
        ogs_error("[%s] PRESEC AUTHREQ_FAIL crypto failure (AMF eph key)",
                ue_id(amf_ue));
        return NULL;
    }

    ar->presencemask |=
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_MODE_INDICATOR_PRESENT|
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_AMF_NAS_PUBLIC_KEY_PRESENT|
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_AMF_NAS_NONCE_PRESENT;
    ar->presec_mode_indicator.length = 1;
    ar->presec_mode_indicator.buffer = (void *)&mode;
    ar->presec_amf_nas_public_key.length = PRESEC_ECDH_PK_LEN;
    ar->presec_amf_nas_public_key.buffer = s->pk_amf;
    ar->presec_amf_nas_nonce.length = PRESEC_NONCE_LEN;
    ar->presec_amf_nas_nonce.buffer = s->nonce_amf;

    /* M1 = the AuthReq without the signature IE */
    m1 = ogs_nas_5gs_plain_encode(message);
    if (!m1 || presec_amf_authreq_sign(s, amf_self()->presec.sk_sig,
                m1->data, m1->len, sig) != 0) {
        ogs_error("[%s] PRESEC AUTHREQ_FAIL encoding / signing",
                ue_id(amf_ue));
        presec_amf_fail(s);
        if (m1) ogs_pkbuf_free(m1);
        return NULL;
    }

    ar->presencemask |=
        OGS_NAS_5GS_AUTHENTICATION_REQUEST_PRESEC_SIGNATURE_PRESENT;
    ar->presec_signature.length = PRESEC_SIG_LEN;
    ar->presec_signature.buffer = sig;
    m1_full = ogs_nas_5gs_plain_encode(message);

    /* the signature IE must be last and M1 unchanged */
    if (!m1_full ||
        m1_full->len != m1->len + PRESEC_TLVE_HDR_LEN + PRESEC_SIG_LEN ||
        memcmp(m1_full->data, m1->data, m1->len) != 0) {
        ogs_error("[%s] PRESEC AUTHREQ_FAIL encoding (signature IE not last)",
                ue_id(amf_ue));
        presec_amf_fail(s);
        ogs_pkbuf_free(m1);
        if (m1_full) ogs_pkbuf_free(m1_full);
        return NULL;
    }
    ogs_info("[%s] PRESEC AUTHREQ_SIGN OK (M1 %d B + Sig IE, TH2, KpreNAS)",
            ue_id(amf_ue), (int)m1->len);
    ogs_pkbuf_free(m1);
    return m1_full;
}

int presec_amf_handle_authentication_response(amf_ue_t *amf_ue,
        ogs_nas_5gs_authentication_response_t *resp, ogs_pkbuf_t *pkbuf)
{
    presec_amf_ue_t *s = &amf_ue->presec;
    const char *why = "";
    const size_t tag_ie = PRESEC_TLVE_HDR_LEN + PRESEC_TAG_LEN;

    if (!presec_amf_enabled() && s->stage == PRESEC_AMF_OFF)
        return OGS_OK;

    if (!(resp->presencemask &
            OGS_NAS_5GS_AUTHENTICATION_RESPONSE_PRESEC_AUTH_TAG_PRESENT))
        why = "missing AuthTag_UE_2";
    else if (!pkbuf || pkbuf->len <= tag_ie ||
            resp->presec_auth_tag.length != PRESEC_TAG_LEN ||
            (const uint8_t *)resp->presec_auth_tag.buffer !=
                (const uint8_t *)pkbuf->data + pkbuf->len - PRESEC_TAG_LEN ||
            ((const uint8_t *)pkbuf->data)[pkbuf->len - tag_ie] !=
                PRESEC_NAS_IEI_CRYPTO)
        why = "malformed AuthTag_UE_2 (must be the last IE)";
    else if (presec_amf_authresp(s, pkbuf->data, pkbuf->len - tag_ie,
                resp->presec_auth_tag.buffer, &why) == 0) {
        ogs_info("[%s] PRESEC AUTHRESP_TAG OK (TH3)", ue_id(amf_ue));
        return OGS_OK;
    }

    ogs_error("[%s] PRESEC AUTHRESP_TAG_FAIL %s: Authentication Reject",
            ue_id(amf_ue), why);
    presec_amf_fail(s);
    return OGS_ERROR;
}

void presec_amf_on_kseaf(amf_ue_t *amf_ue, const uint8_t *kseaf)
{
    if (amf_ue->presec.stage == PRESEC_AMF_M2_OK)
        presec_amf_set_kseaf(&amf_ue->presec, kseaf);
}

int presec_amf_on_dl_plain(amf_ue_t *amf_ue, const ogs_pkbuf_t *plain)
{
    presec_amf_ue_t *s = &amf_ue->presec;
    const uint8_t *b;

    if (s->stage == PRESEC_AMF_OFF)
        return OGS_OK;
    if (!plain || plain->len < 3)
        return OGS_OK;
    b = plain->data;
    if (b[0] != OGS_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM)
        return OGS_OK;

    switch (b[2]) {
    case OGS_NAS_5GS_SECURITY_MODE_COMMAND:
        if (presec_amf_smc(s, plain->data, plain->len) != 0) {
            ogs_error("[%s] PRESEC TH4_FAIL Security Mode Command out of "
                    "sequence: not sent", ue_id(amf_ue));
            return OGS_ERROR;
        }
        return OGS_OK;
    case OGS_NAS_5GS_REGISTRATION_ACCEPT:
        if (presec_amf_reg_accept(s, plain->data, plain->len,
                    amf_ue->nr_tai.tac.v) != 0) {
            ogs_error("[%s] PRESEC CK_NAS_0_FAIL Registration Accept out of "
                    "sequence or no K_SEAF: not sent", ue_id(amf_ue));
            return OGS_ERROR;
        }
        ogs_info("[%s] PRESEC CK_NAS_0_FP %s", ue_id(amf_ue), s->ck_fp);
        return OGS_OK;
    default:
        return OGS_OK;
    }
}

int presec_amf_on_security_mode_complete(amf_ue_t *amf_ue,
        const ogs_pkbuf_t *plain)
{
    presec_amf_ue_t *s = &amf_ue->presec;

    if (s->stage == PRESEC_AMF_OFF)
        return OGS_OK;
    if (amf_ue->mac_failed || !plain ||
        presec_amf_smc_complete(s, plain->data, plain->len) != 0) {
        ogs_error("[%s] PRESEC TH5_FAIL Security Mode Complete rejected",
                ue_id(amf_ue));
        presec_amf_fail(s);
        return OGS_ERROR;
    }
    return OGS_OK;
}

ogs_pkbuf_t *presec_amf_encode_reject(amf_ue_t *amf_ue,
        ogs_nas_5gs_message_t *message, ogs_nas_presec_reject_auth_t *field,
        uint64_t *presencemask, uint64_t present_bit, const char *what)
{
    ogs_pkbuf_t *r = NULL, *full = NULL;
    uint8_t out[PRESEC_SIG_LEN];
    size_t n = 0;

    r = ogs_nas_5gs_plain_encode(message);
    if (r && amf_ue && amf_ue->presec.rej_mode != PRESEC_AMF_REJ_NONE &&
        presec_amf_test_hook("strip_reject_protection")) {
        ogs_warn("[%s] PRESEC TEST_HOOK strip_reject_protection: %s sent "
                "unprotected", ue_id(amf_ue), what);
        presec_amf_ts_nas("TX", amf_ue->ran_ue_id, r);
        return r;
    }
    if (!r || !amf_ue || amf_ue->presec.rej_mode == PRESEC_AMF_REJ_NONE) {
        if (r && amf_ue)
            presec_amf_ts_nas("TX", amf_ue->ran_ue_id, r); /* T8 */
        return r;
    }

    if (presec_amf_reject_auth(&amf_ue->presec, amf_self()->presec.sk_sig,
                r->data, r->len, out, &n) != 0) {
        ogs_error("[%s] PRESEC REJECT_PROTECT_FAIL %s: sent unprotected",
                ue_id(amf_ue), what);
        return r;
    }
    field->length = n;
    field->buffer = out;
    *presencemask |= present_bit;
    full = ogs_nas_5gs_plain_encode(message);
    if (!full || full->len != r->len + PRESEC_TLVE_HDR_LEN + n ||
        memcmp(full->data, r->data, r->len) != 0) {
        ogs_error("[%s] PRESEC REJECT_PROTECT_FAIL %s: encoding",
                ue_id(amf_ue), what);
        if (full) ogs_pkbuf_free(full);
        return r;
    }
    ogs_info("[%s] PRESEC REJECT_PROTECT OK %s (%s, %d B)", ue_id(amf_ue),
            what, n == PRESEC_SIG_LEN ? "Sig_Rej_DL" : "Tag_Rej_DL", (int)n);
    presec_amf_ts_nas("TX", amf_ue->ran_ue_id, full); /* T8 */
    ogs_pkbuf_free(r);
    presec_cleanse(out, sizeof(out));
    return full;
}

int presec_amf_check_ul_reject(amf_ue_t *amf_ue, bool present,
        const ogs_nas_presec_reject_auth_t *field, const ogs_pkbuf_t *pkbuf,
        const char *what)
{
    const char *why = NULL;
    size_t ie;

    if (!presec_amf_enabled() || amf_ue->presec.stage == PRESEC_AMF_OFF)
        return OGS_OK;
    if (amf_ue->presec.stage == PRESEC_AMF_DONE)
        return OGS_OK; /* NAS security active: standard protection */

    if (!present)
        why = "missing Tag_Rej_UL";
    else if (!pkbuf || field->length != PRESEC_TAG_LEN ||
            pkbuf->len <= (ie = PRESEC_TLVE_HDR_LEN + PRESEC_TAG_LEN) ||
            (const uint8_t *)field->buffer !=
                (const uint8_t *)pkbuf->data + pkbuf->len - PRESEC_TAG_LEN ||
            ((const uint8_t *)pkbuf->data)[pkbuf->len - ie] !=
                PRESEC_NAS_IEI_CRYPTO)
        why = "malformed Tag_Rej_UL (must be the last IE)";
    else if (presec_amf_verify_ul_reject(&amf_ue->presec, pkbuf->data,
                pkbuf->len - ie, field->buffer, field->length) != 1)
        why = "Tag_Rej_UL invalid";

    if (why) {
        ogs_error("[%s] PRESEC REJECT_SIG_FAIL %s: %s ignored",
                ue_id(amf_ue), why, what);
        return OGS_ERROR;
    }
    ogs_info("[%s] PRESEC REJECT_SIG OK %s (Tag_Rej_UL)", ue_id(amf_ue), what);
    return OGS_OK;
}
