/* One native GET per process. Use the verified stock unprotected archive. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t token[8];
static size_t token_length;
static int complete;

static coap_response_t received(coap_session_t *session, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t mid) {
    (void)session;
    (void)sent;
    (void)mid;
    coap_bin_const_t actual = coap_pdu_get_token(reply);
    if (complete || actual.length != token_length || memcmp(actual.s, token, token_length))
        return COAP_RESPONSE_FAIL;
    const uint8_t *bytes = NULL;
    size_t length = 0, offset = 0, total = 0;
    if (coap_get_data_large(reply, &length, &bytes, &offset, &total) &&
        (offset || length != total))
        return COAP_RESPONSE_FAIL;
    printf("RESULT %u ", (unsigned)coap_pdu_get_code(reply));
    for (size_t i = 0; i < length; ++i)
        printf("%02x", (unsigned)bytes[i]);
    putchar('\n');
    complete = 1;
    return COAP_RESPONSE_OK;
}

static int get(coap_session_t *session, const char *query) {
    coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    if (!pdu) return 2;
    coap_session_new_token(session, &token_length, token);
    if (!coap_add_token(pdu, token_length, token) ||
        !coap_add_option(pdu, COAP_OPTION_URI_PATH, 11, (const uint8_t *)".well-known") ||
        !coap_add_option(pdu, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"core") ||
        !coap_add_option(pdu, COAP_OPTION_URI_QUERY, strlen(query), (const uint8_t *)query)) {
        coap_delete_pdu(pdu);
        return 2;
    }
    if (coap_send(session, pdu) == COAP_INVALID_MID) return 2;
    coap_tick_t start, now;
    coap_ticks(&start);
    do {
        if (coap_io_process(coap_session_get_context(session), 100) < 0) break;
        coap_ticks(&now);
    } while (!complete && now - start < 7 * COAP_TICKS_PER_SECOND);
    return complete ? 0 : 1;
}

int main(int argc, char **argv) {
    static const char host[] = "127.0.0.1:";
    static const char path[] = ".well-known/core?";
    if (argc != 4 || strcmp(argv[1], "benchmark-get") ||
        strncmp(argv[2], host, sizeof(host)-1) || strncmp(argv[3], path, sizeof(path)-1))
        return 2;
    const char *query = argv[3] + sizeof(path)-1;
    if (strcmp(query, "href=/nested/test") && strcmp(query, "href=/nested*") &&
        strcmp(query, "href=/nested")) return 2;
    const char *field = argv[2] + sizeof(host)-1;
    size_t digits = strspn(field, "0123456789");
    if (!digits || digits > 5 || field[digits]) return 2;
    unsigned long port = strtoul(field, NULL, 10);
    if (!port || port > 65535) return 2;
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    int result = 2;
    coap_context_t *context = coap_new_context(NULL);
    if (!context) goto done;
    coap_context_set_block_mode(context, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
    if (!coap_context_set_max_block_size(context, 64)) goto done;
    coap_register_response_handler(context, received);
    coap_address_t dest;
    coap_address_init(&dest);
    dest.addr.sin.sin_family = AF_INET;
    dest.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dest.addr.sin.sin_port = htons((uint16_t)port);
    coap_session_t *session = coap_new_client_session(context, NULL, &dest, COAP_PROTO_UDP);
    if (session) {
        result = get(session, query);
        coap_session_release(session);
    }
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
