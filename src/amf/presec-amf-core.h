/*
 * presec-amf-core.h - AMF-side presec (V13) NAS bootstrap, spec 4.9, 4.12,
 * 4.13, 4.14. Pure logic on top of lib/presec (no AMF types), unit-tested
 * against the shared vectors (tests/presec/presec-amf-core).
 *
 * Stages: each step requires the previous one; any failure moves to FAILED
 * (secrets erased, every later presec step refused).
 */
#ifndef PRESEC_AMF_CORE_H
#define PRESEC_AMF_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "presec_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PRESEC_AMF_OFF = 0,     /* presec not used for this UE */
    PRESEC_AMF_M0,          /* Registration Request checked: TH1 */
    PRESEC_AMF_M1_KEYS,     /* AMF eph NAS key pair + nonce created */
    PRESEC_AMF_M1_SENT,     /* AuthReq signed: TH2, KpreNAS */
    PRESEC_AMF_M2_OK,       /* AuthTag_UE_2 verified: TH3 */
    PRESEC_AMF_M3,          /* SecurityModeCommand: TH4 */
    PRESEC_AMF_M4,          /* SecurityModeComplete: TH5 */
    PRESEC_AMF_DONE,        /* RegistrationAccept: TH6, CK_NAS_0 */
    PRESEC_AMF_FAILED,
} presec_amf_stage_t;

typedef struct presec_amf_ue_s {
    presec_amf_stage_t stage;
    uint8_t th[PRESEC_HASH_LEN];                 /* latest TH_i */
    uint8_t pk_ue[PRESEC_ECDH_PK_LEN], nonce_ue[PRESEC_NONCE_LEN];
    uint8_t sk_amf[PRESEC_ECDH_SK_LEN], pk_amf[PRESEC_ECDH_PK_LEN];
    uint8_t nonce_amf[PRESEC_NONCE_LEN];
    uint8_t kprenas[PRESEC_KEY_LEN];
    bool kseaf_set;
    uint8_t kseaf[PRESEC_KEY_LEN];               /* copy, erased after CK_NAS_0 */
    uint8_t ck_nas0[PRESEC_KEY_LEN];             /* memory only, never sent */
    char ck_fp[PRESEC_FP_HEX_LEN + 1];
    /* D10: material to protect a pre-security reject; survives FAILED, single use */
    uint8_t rej_mode;                            /* PRESEC_AMF_REJ_* */
    uint8_t rej_th[PRESEC_HASH_LEN];             /* TH1 (SIG) or TH2 (MAC) */
    uint8_t rej_key[PRESEC_KEY_LEN];             /* KpreNAS (MAC) */
} presec_amf_ue_t;

#define PRESEC_AMF_REJ_NONE 0
#define PRESEC_AMF_REJ_SIG 1  /* before KpreNAS: AMF signature over TH1 */
#define PRESEC_AMF_REJ_MAC 2  /* with KpreNAS: MAC over TH2 */

void presec_amf_erase(presec_amf_ue_t *s);   /* -> OFF, everything erased */
void presec_amf_fail(presec_amf_ue_t *s);    /* -> FAILED, only the reject material is kept */

/* D10: protection field for a DL pre-security reject. r = reject PDU without
 * the field. out: 64 B signature or 16 B tag, *out_len set. Erases the reject
 * material (single use). -1 if there is none (reject goes out unprotected). */
int presec_amf_reject_auth(presec_amf_ue_t *s,
        const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN],
        const uint8_t *r, size_t r_len, uint8_t out[PRESEC_SIG_LEN],
        size_t *out_len);
/* D10: verify the tag of an UL pre-security reject (Authentication Failure,
 * Security Mode Reject). 1 = valid. */
int presec_amf_verify_ul_reject(const presec_amf_ue_t *s,
        const uint8_t *r, size_t r_len, const uint8_t *val, size_t val_len);

/* 4.9: TH0 binding (UE TH0 == TH0_gNB from NGAP) and TH1 over M0_bytes. */
int presec_amf_regreq(presec_amf_ue_t *s,
        const uint8_t th0_ue[PRESEC_HASH_LEN],
        const uint8_t th0_gnb[PRESEC_HASH_LEN],
        const uint8_t pk_ue[PRESEC_ECDH_PK_LEN],
        const uint8_t nonce_ue[PRESEC_NONCE_LEN],
        const uint8_t *m0, size_t m0_len, const char **why);
/* 4.9: create (sk, pk)_amf_eph_nas, nonce_amf_nas. sk/nonce non-NULL = given (tests). */
int presec_amf_authreq_keys(presec_amf_ue_t *s,
        const uint8_t *sk, const uint8_t *nonce);
/* 4.9: TH2 over M1_bytes, Sig_AMF_NAS, DH_NAS, KpreNAS; erase sk_amf_eph_nas. */
int presec_amf_authreq_sign(presec_amf_ue_t *s,
        const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN],
        const uint8_t *m1, size_t m1_len, uint8_t sig[PRESEC_SIG_LEN]);
/* 4.12: TH3 over M2_bytes, verify AuthTag_UE_2 (constant time). */
int presec_amf_authresp(presec_amf_ue_t *s,
        const uint8_t *m2, size_t m2_len,
        const uint8_t tag[PRESEC_TAG_LEN], const char **why);
/* K_SEAF from the AUSF (5G-AKA confirmation) */
void presec_amf_set_kseaf(presec_amf_ue_t *s, const uint8_t kseaf[PRESEC_KEY_LEN]);
/* 4.13: TH4 (M3 = plain SMC), TH5 (M4 = plain SMC Complete) */
int presec_amf_smc(presec_amf_ue_t *s, const uint8_t *m3, size_t m3_len);
int presec_amf_smc_complete(presec_amf_ue_t *s, const uint8_t *m4, size_t m4_len);
/* 4.13/4.14: TH6 (M5 = plain RegistrationAccept), CK_NAS_0; erase KpreNAS, K_SEAF copy. */
int presec_amf_reg_accept(presec_amf_ue_t *s,
        const uint8_t *m5, size_t m5_len, uint32_t tac);

/* Crypto warm-up (amf.presec.crypto_warmup): runs every primitive once with
 * throw-away keys, so that OpenSSL's one-time set-up (method fetch, random
 * generator) is not paid by the first registration. Same set as the gNB and
 * UE warm-ups. 0 on success; *elapsed_ns = wall time of the warm-up. */
int presec_amf_crypto_warmup(uint64_t *elapsed_ns);

#ifdef __cplusplus
}
#endif

#endif /* PRESEC_AMF_CORE_H */
