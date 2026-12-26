/* Stock libcoap owns message validation, retransmission and acknowledgement. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int delivered;
static uint8_t token[8];
static size_t token_len;

static coap_response_t received(coap_session_t *s, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t mid) {
    coap_bin_const_t actual = coap_pdu_get_token(reply);
    if (delivered || actual.length != token_len || memcmp(actual.s, token, token_len))
        return COAP_RESPONSE_FAIL;
    const uint8_t *bytes = NULL;
    size_t size = 0;
    coap_get_data(reply, &size, &bytes);
    printf("RESULT %u ", (unsigned)coap_pdu_get_code(reply));
    for (size_t i = 0; i < size; ++i)
        printf("%02x", (unsigned)bytes[i]);
    putchar('\n');
    delivered = 1;
    return COAP_RESPONSE_OK;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *end;
    unsigned long port = strtoul(argv[1], &end, 10);
    if (*end || !port || port > 65535) return 2;
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    coap_context_t *ctx = coap_new_context(NULL);
    if (!ctx) return 2;
    coap_register_response_handler(ctx, received);
    coap_address_t target;
    coap_address_init(&target);
    target.addr.sin.sin_family = AF_INET;
    target.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target.addr.sin.sin_port = htons((uint16_t)port);
    coap_session_t *s = coap_new_client_session(ctx, NULL, &target, COAP_PROTO_UDP);
    int status = 2;
    if (!s) goto finish;
    coap_pdu_t *request = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_POST, s);
    if (!request) goto finish;
    coap_session_new_token(s, &token_len, token);
    if (!coap_add_token(request, token_len, token) ||
        !coap_add_option(request, COAP_OPTION_URI_PATH, 6, (const uint8_t *)"create")) {
        coap_delete_pdu(request);
        goto finish;
    }
    if (coap_send(s, request) == COAP_INVALID_MID) goto finish;
    coap_tick_t start, now;
    coap_ticks(&start);
    do {
        if (coap_io_process(ctx, 50) < 0) goto finish;
        coap_ticks(&now);
    } while (!delivered && now - start < 3 * COAP_TICKS_PER_SECOND);
    if (!delivered) puts("NO_RESULT");
    status = 0;
finish:
    if (s) coap_session_release(s);
    coap_free_context(ctx);
    coap_cleanup();
    return status;
}
