/* Host-only sequence reservation plumbing on stock libcoap. As in upstream
 * tests/test_oscore.c, construct local sessions without sockets. Reboot Echo
 * is outside this sender-only control. Never use these public inputs in service. */
#include <coap3/coap_internal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    coap_session_t session;
    uint64_t next;
    unsigned calls;
} role_t;

static int save_next(uint64_t value, void *param) {
    role_t *role = param;
    ++role->calls;
    role->next = value;
    return 1;
}

static int setup(role_t *role, int client, uint64_t first) {
    char text[256];
    int n = snprintf(text, sizeof(text),
        "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
        "master_salt,hex,\"9e7ca92223786340\"\n"
        "sender_id,hex,\"%s\"\nrecipient_id,hex,\"%s\"\n"
        "ssn_freq,integer,10\nrfc8613_b_1_2,bool,false\n",
        client ? "" : "01", client ? "01" : "");
    if (n <= 0 || (size_t)n >= sizeof(text)) return 0;
    const coap_str_const_t conf = {(size_t)n, (const uint8_t *)text};
    coap_session_t *s = &role->session;
    s->context = coap_new_context(NULL);
    if (!s->context) return 0;
    coap_oscore_conf_t *p = coap_new_oscore_conf(conf, save_next, role, first);
    if (!p || !coap_context_oscore_server(s->context, p)) return 0;
    s->proto = COAP_PROTO_UDP;
    s->type = client ? COAP_SESSION_TYPE_CLIENT : COAP_SESSION_TYPE_SERVER;
    s->recipient_ctx = s->context->p_osc_ctx->recipient_chain;
    return s->recipient_ctx != NULL;
}

static int transfer(role_t *from, role_t *to, const uint8_t *plain, size_t length,
                    oscore_partial_iv_t mode) {
    coap_pdu_t *pdu = coap_pdu_init(0, 0, 0, COAP_DEFAULT_MTU);
    coap_pdu_t *wire = NULL, *received = NULL;
    int ok = 0;
    if (!pdu || !coap_pdu_parse(COAP_PROTO_UDP, plain, length, pdu)) goto out;
    wire = coap_oscore_new_pdu_encrypted(&from->session, pdu, NULL, mode);
    if (!wire || !coap_pdu_encode_header(wire, COAP_PROTO_UDP)) goto out;
    printf("%u %llu ", from->calls, (unsigned long long)from->next);
    for (size_t i = 0; i < wire->hdr_size + wire->used_size; ++i)
        printf("%02x", (wire->token - wire->hdr_size)[i]);
    putchar('\n');
    coap_lock_lock(to->session.context, goto out);
    received = coap_oscore_decrypt_pdu(&to->session, wire);
    coap_lock_unlock(to->session.context);
    if (!received || !coap_pdu_encode_header(received, COAP_PROTO_UDP)) goto out;
    ok = received->hdr_size + received->used_size == length &&
         memcmp(received->token - received->hdr_size, plain, length) == 0;
out:
    coap_delete_pdu(received);
    coap_delete_pdu(wire);
    coap_delete_pdu(pdu);
    return ok;
}

static void finish(role_t *role) {
    if (!role->session.context) return;
    oscore_delete_server_associations(&role->session);
    coap_free_context(role->session.context);
}

int main(int argc, char **argv) {
    const uint8_t get[] = {0x41, 1, 0, 1, 0x61, 0xb1, 'r'};
    const uint8_t reply[] = {0x61, 69, 0, 1, 0x61, 0xff, 'o', 'k'};
    role_t client = {0}, server = {0};
    if (argc != 3) return 2;
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    int ok = setup(&client, 1, strtoull(argv[1], NULL, 10)) &&
             setup(&server, 0, strtoull(argv[2], NULL, 10)) &&
             transfer(&client, &server, get, sizeof(get), OSCORE_SEND_NO_IV) &&
             transfer(&server, &client, reply, sizeof(reply), OSCORE_SEND_PARTIAL_IV);
    finish(&server);
    finish(&client);
    coap_cleanup();
    return ok ? 0 : 1;
}
