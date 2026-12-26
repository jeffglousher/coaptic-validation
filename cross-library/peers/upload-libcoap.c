/* Atomic PUT fixture. Stock libcoap owns Block1 and dispatches whole bodies. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t body[1024];
static unsigned long effects;

static void sink(coap_resource_t *resource, coap_session_t *session,
                 const coap_pdu_t *request, const coap_string_t *query,
                 coap_pdu_t *response) {
    (void)resource;
    (void)session;
    (void)query;
    if (coap_pdu_get_code(request) == COAP_REQUEST_CODE_GET) {
        char text[32];
        int n = snprintf(text, sizeof(text), "%lu", effects);
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
        if (n < 0 || (size_t)n >= sizeof(text) ||
            !coap_add_data(response, (size_t)n, (const uint8_t *)text))
            coap_pdu_set_code(response, COAP_RESPONSE_CODE_INTERNAL_ERROR);
        return;
    }

    const uint8_t *data = NULL;
    size_t length = 0, offset = 0, total = 0;
    if (!coap_get_data_large(request, &length, &data, &offset, &total) ||
        offset || length != sizeof(body) || total != length || memcmp(data, body, length)) {
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_BAD_REQUEST);
        return;
    }
    /* Count every successful dispatch. The application never hides duplicates. */
    ++effects;
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CHANGED);
    if (!coap_add_data(response, 6, (const uint8_t *)"stored"))
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_INTERNAL_ERROR);
}

static int serve(coap_context_t *context, const coap_address_t *address) {
    coap_resource_t *resource = coap_resource_init(coap_make_str_const("sink"), 0);
    if (!resource) return 2;
    coap_register_handler(resource, COAP_REQUEST_PUT, sink);
    coap_register_handler(resource, COAP_REQUEST_GET, sink);
    coap_add_resource(context, resource);
    coap_endpoint_t *endpoint = coap_new_endpoint(context, address, COAP_PROTO_UDP);
    if (!endpoint) return 2;
    const char *bound = coap_endpoint_str(endpoint);
    const char *colon = bound ? strchr(bound, ':') : NULL;
    if (!colon) return 2;
    char *end;
    unsigned long port = strtoul(colon + 1, &end, 10);
    if (!port || port > 65535 || strcmp(end, " UDP") != 0) return 2;
    printf("READY %lu\n", port);
    fflush(stdout);
    while (coap_io_process(context, COAP_IO_WAIT) >= 0) {}
    return 1;
}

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
    const uint8_t *data = NULL;
    size_t length = 0, offset = 0, total = 0;
    if (coap_get_data_large(reply, &length, &data, &offset, &total) &&
        (offset || length != total))
        return COAP_RESPONSE_FAIL;
    printf("RESULT %u ", (unsigned)coap_pdu_get_code(reply));
    for (size_t i = 0; i < length; ++i)
        printf("%02x", (unsigned)data[i]);
    putchar('\n');
    complete = 1;
    return COAP_RESPONSE_OK;
}

static int upload(coap_context_t *context, coap_address_t *address, const char *peer) {
    static const char prefix[] = "127.0.0.1:";
    if (strncmp(peer, prefix, sizeof(prefix) - 1)) return 2;
    const char *digits = peer + sizeof(prefix) - 1;
    if (strspn(digits, "0123456789") != strlen(digits)) return 2;
    unsigned long port = strtoul(digits, NULL, 10);
    if (!port || port > 65535) return 2;
    address->addr.sin.sin_port = htons((uint16_t)port);
    coap_register_response_handler(context, received);
    coap_session_t *session = coap_new_client_session(context, NULL, address, COAP_PROTO_UDP);
    if (!session) return 2;
    int result = 2;
    coap_pdu_t *request = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT, session);
    if (!request) goto done;
    coap_session_new_token(session, &token_length, token);
    const uint8_t format = COAP_MEDIATYPE_APPLICATION_OCTET_STREAM;
    /* The 1024-byte body fits one UDP PDU. As in stock coap-client -b 64,
     * request block zero explicitly so the library starts a Block1 exchange. */
    const uint8_t first_block = (1u << 3) | 2u;
    if (!coap_add_token(request, token_length, token) ||
        !coap_add_option(request, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"sink") ||
        !coap_add_option(request, COAP_OPTION_CONTENT_FORMAT, 1, &format) ||
        !coap_add_option(request, COAP_OPTION_BLOCK1, 1, &first_block) ||
        !coap_add_data_large_request(session, request, sizeof(body), body, NULL, NULL)) {
        coap_delete_pdu(request);
        goto done;
    }
    if (coap_send(session, request) == COAP_INVALID_MID) goto done;
    coap_tick_t start, now;
    coap_ticks(&start);
    do {
        if (coap_io_process(context, 100) < 0) break;
        coap_ticks(&now);
    } while (!complete && now - start < 12 * COAP_TICKS_PER_SECOND);
    result = complete ? 0 : 1;
done:
    coap_session_release(session);
    return result;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "version") == 0) {
        puts(coap_package_version());
        return 0;
    }
    for (size_t i = 0; i < sizeof(body); ++i)
        body[i] = (uint8_t)(i + 53 * (i / 256));
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    int result = 2;
    coap_context_t *context = coap_new_context(NULL);
    if (!context) goto done;
    coap_context_set_block_mode(context, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
    if (!coap_context_set_max_block_size(context, 64)) goto done;
    coap_address_t address;
    coap_address_init(&address);
    address.addr.sin.sin_family = AF_INET;
    address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.addr.sin.sin_port = 0;
    if (argc == 2 && strcmp(argv[1], "serve") == 0)
        result = serve(context, &address);
    else if (argc == 3 && strcmp(argv[1], "put") == 0)
        result = upload(context, &address, argv[2]);
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
