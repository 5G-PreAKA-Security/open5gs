/*
 * presec-amf.h - presec (V13) glue in the Open5GS AMF: config/keys and the
 * hooks in the 5GMM procedures. The protocol logic is in presec-amf-core.c.
 *
 * With amf.presec.enabled = false (default) every hook is a no-op and the AMF
 * behaves as the standard one. With it on, the AMF requires presec on every
 * Registration Request and fails closed (Q10).
 */
#ifndef PRESEC_AMF_H
#define PRESEC_AMF_H

#include "context.h"

#ifdef __cplusplus
extern "C" {
#endif

/* load amf.presec.sk_sig_file; OGS_ERROR stops the AMF (fail closed) */
int presec_amf_init(void);

/* T8: "PRESEC_TS AMF <event> <monotonic_ns> <key> <bytes>" when amf.presec.measure */
void presec_amf_ts(const char *event, uint64_t key, size_t bytes);
/* T8: NAS_<msg>_<dir> for a plain (or 7-byte-header) 5GMM PDU */
void presec_amf_ts_nas(const char *dir, uint64_t key, const ogs_pkbuf_t *pdu);

/* PDU logging (amf.presec.log_pdus, any mode): "PRESEC_PDU AMF <layer> <UL|DL> <message> <monotonic_ns> -
 * <bytes> <k>/<n> <hex>", PDUs over PRESEC_PDU_CHUNK bytes in n lines */
void presec_amf_pdu(const char *layer, const char *dir, const char *msg,
        const uint8_t *data, size_t len);
/* the NAS PDU of a pkbuf (as built for NGAP) */
void presec_amf_pdu_nas(const char *dir, const ogs_pkbuf_t *pdu);

/* T9: negative-test hook active ("strip_reject_protection") */
bool presec_amf_test_hook(const char *name);
/* T9: true the first time a drop_* hook matches (drop that uplink message) */
bool presec_amf_test_drop_once(const char *name);

static ogs_inline bool presec_amf_enabled(void)
{
    return amf_self()->presec.enabled;
}

/* after the standard Registration Request checks passed (4.9) */
ogs_nas_5gmm_cause_t presec_amf_handle_registration_request(
        amf_ue_t *amf_ue, ogs_nas_security_header_type_t h,
        NGAP_ProcedureCode_t ngap_code,
        ogs_nas_5gs_registration_request_t *registration_request,
        ogs_pkbuf_t *pkbuf);

/* 4.9: encode the Authentication Request with the presec IEs and signature.
 * Returns the encoded PDU (M1_full) or NULL (fail closed). */
ogs_pkbuf_t *presec_amf_build_authentication_request(
        amf_ue_t *amf_ue, ogs_nas_5gs_message_t *message);

/* 4.12: verify AuthTag_UE_2 before the standard RES* check. OGS_OK = continue. */
int presec_amf_handle_authentication_response(amf_ue_t *amf_ue,
        ogs_nas_5gs_authentication_response_t *authentication_response,
        ogs_pkbuf_t *pkbuf);

/* K_SEAF from the AUSF 5G-AKA confirmation */
void presec_amf_on_kseaf(amf_ue_t *amf_ue, const uint8_t *kseaf);

/* 4.13/4.14: plain DL 5GMM message just encoded (before protection).
 * OGS_ERROR = do not send (fail closed). */
int presec_amf_on_dl_plain(amf_ue_t *amf_ue, const ogs_pkbuf_t *plain);

/* 4.13: plain (deciphered) SecurityModeComplete. OGS_ERROR = reject. */
int presec_amf_on_security_mode_complete(amf_ue_t *amf_ue,
        const ogs_pkbuf_t *plain);

/* D10: encode a DL pre-security reject, adding Sig_Rej_DL / Tag_Rej_DL as the
 * last IE when reject material exists (otherwise the plain standard reject). */
ogs_pkbuf_t *presec_amf_encode_reject(amf_ue_t *amf_ue,
        ogs_nas_5gs_message_t *message, ogs_nas_presec_reject_auth_t *field,
        uint64_t *presencemask, uint64_t present_bit, const char *what);

/* D10: UL pre-security reject (Authentication Failure, Security Mode Reject).
 * OGS_OK = process it, OGS_ERROR = ignore it (no valid Tag_Rej_UL). */
int presec_amf_check_ul_reject(amf_ue_t *amf_ue, bool present,
        const ogs_nas_presec_reject_auth_t *field, const ogs_pkbuf_t *pkbuf,
        const char *what);

#ifdef __cplusplus
}
#endif

#endif /* PRESEC_AMF_H */
