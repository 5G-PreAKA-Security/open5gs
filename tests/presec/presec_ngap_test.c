/*
 * presec_ngap_test.c - Open5GS asn1c NGAP decodes the presec (V13) IE
 * id-PreSecTH0 (60000, criticality ignore, OCTET STRING (SIZE(32))) in
 * InitialUEMessage (T5). The input bytes were produced by the OCUDU gNB encoder
 * (asn1_ngap_presec_test), so this is a cross-implementation check.
 * Exit code 0 = pass.
 */
#include <stdio.h>
#include <string.h>

#include "ogs-ngap.h"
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

/* standard InitialUEMessage, 4 IEs (as in OCUDU asn1_ngap_test) */
static const char *std_hex =
    "000f4080a20000040055000200010026007d7c7e00417100760100f110000001014d436f77"
    "425159444b325675417945416e363648396b7a485461465a4b30353741497237412b6e6c73"
    "6149587852334e6973364c566f75466942343ddfabf5cd652eb2541491484d41432d534841"
    "00858bbb1f42f1256f9a37531a772a2cf2b78ff160488402ed489399b6b737420079000f40"
    "00f110000000001000f110000075005a400118";
/* same message + id-PreSecTH0 = vector TH0, encoded by OCUDU */
static const char *th0_hex =
    "000f4080c60000050055000200010026007d7c7e00417100760100f110000001014d436f77"
    "425159444b325675417945416e363648396b7a485461465a4b30353741497237412b6e6c73"
    "6149587852334e6973364c566f75466942343ddfabf5cd652eb2541491484d41432d534841"
    "00858bbb1f42f1256f9a37531a772a2cf2b78ff160488402ed489399b6b737420079000f40"
    "00f110000000001000f110000075005a400118ea604020af0908cc9634b1cd67c0d8dd976b"
    "e236f2ac98afb08a8985f77b411263f3acea";

static ogs_pkbuf_t *from_hex(const char *hex)
{
    char buf[OGS_HUGE_LEN];
    size_t n = strlen(hex) / 2;
    ogs_pkbuf_t *p = ogs_pkbuf_alloc(NULL, OGS_MAX_SDU_LEN);
    ogs_assert(p);
    ogs_pkbuf_put_data(p, ogs_hex_from_string(hex, buf, sizeof(buf)), n);
    return p;
}

/* decode; return the TH0 IE (or NULL) and the number of IEs */
static int decode(const char *hex, ogs_ngap_message_t *m, NGAP_PreSecTH0_t **th0, int *n_ies)
{
    ogs_pkbuf_t *p = from_hex(hex);
    NGAP_InitialUEMessage_t *msg;
    int rv, i;

    memset(m, 0, sizeof(*m));
    *th0 = NULL;
    *n_ies = 0;
    rv = ogs_ngap_decode(m, p);
    ogs_pkbuf_free(p);
    if (rv != OGS_OK)
        return rv;
    if (m->present != NGAP_NGAP_PDU_PR_initiatingMessage ||
        m->choice.initiatingMessage->value.present !=
            NGAP_InitiatingMessage__value_PR_InitialUEMessage)
        return OGS_ERROR;
    msg = m->choice.initiatingMessage->value.choice.InitialUEMessage;
    *n_ies = OGS_ASN_LIST_COUNT(msg->protocolIEs);
    for (i = 0; i < OGS_ASN_LIST_COUNT(msg->protocolIEs); i++) {
        NGAP_InitialUEMessage_IEs_t *ie = OGS_ASN_LIST_GET(msg->protocolIEs, i);
        if (ie->id == NGAP_ProtocolIE_ID_id_PreSecTH0) {
            if (ie->criticality != NGAP_Criticality_ignore ||
                ie->value.present != NGAP_InitialUEMessage_IEs__value_PR_PreSecTH0)
                return OGS_ERROR;
            *th0 = ie->value.choice.PreSecTH0;
        }
    }
    return OGS_OK;
}

static int reencode_equals(ogs_ngap_message_t *m, const char *hex)
{
    char buf[OGS_HUGE_LEN];
    size_t n = strlen(hex) / 2;
    ogs_pkbuf_t *p = ogs_ngap_encode(m);
    int same;
    if (!p)
        return 0;
    same = p->len == n && memcmp(p->data, ogs_hex_from_string(hex, buf, sizeof(buf)), n) == 0;
    ogs_pkbuf_free(p);
    return same;
}

int main(void)
{
    ogs_pkbuf_config_t config;
    ogs_ngap_message_t m;
    NGAP_PreSecTH0_t *th0;
    int n_ies;

    ogs_core_initialize();
    ogs_log_install_domain(&__ogs_ngap_domain, "ngap", OGS_LOG_FATAL);
    ogs_pkbuf_default_init(&config);
    ogs_pkbuf_default_create(&config);

    CHECK("standard InitialUEMessage decodes", decode(std_hex, &m, &th0, &n_ies) == OGS_OK);
    CHECK("standard: 4 IEs, no PreSecTH0", n_ies == 4 && th0 == NULL);
    /* ogs_ngap_encode() frees the decoded message */
    CHECK("standard: re-encodes byte-identical", reencode_equals(&m, std_hex));

    CHECK("OCUDU InitialUEMessage + PreSecTH0 decodes", decode(th0_hex, &m, &th0, &n_ies) == OGS_OK);
    CHECK("PreSecTH0 present, 5 IEs", n_ies == 5 && th0 != NULL);
    CHECK("PreSecTH0 == vector TH0 (32 B)",
            th0 && th0->size == 32 && memcmp(th0->buf, PV_th0, 32) == 0);
    CHECK("PreSecTH0 message re-encodes byte-identical", reencode_equals(&m, th0_hex));

    printf("%d/%d checks passed\n", checks - failures, checks);
    ogs_pkbuf_default_destroy();
    ogs_core_terminate();
    return failures == 0 ? 0 : 1;
}
