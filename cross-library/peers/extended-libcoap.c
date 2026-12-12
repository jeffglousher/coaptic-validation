/* RFC 8974 on IPv4 loopback. libcoap owns token encoding, feature discovery
 * and message matching. The adapter never rewrites an on-wire byte. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t token[32];
static size_t token_length;
static int complete;

static void serve_test(coap_resource_t *resource, coap_session_t *session,
                       const coap_pdu_t *request, const coap_string_t *query,
                       coap_pdu_t *response) {
    (void)resource;
    (void)session;
    (void)request;
    (void)query;
    static const uint8_t body[] = "qualification";
    const uint8_t format = COAP_MEDIATYPE_APPLICATION_OCTET_STREAM;
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
    if (!coap_add_option(response, COAP_OPTION_CONTENT_FORMAT, 1, &format) ||
        !coap_add_data(response, sizeof(body) - 1, body))
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_INTERNAL_ERROR);
}

static int serve(coap_context_t *context, const coap_address_t *address) {
    /* GET / with If-None-Match uses libcoap's native response for an
     * absent resource. The matching token is what matters for discovery. */
    coap_resource_t *resource = coap_resource_init(coap_make_str_const("test"), 0);
    if (!resource) return 2;
    coap_register_handler(resource, COAP_REQUEST_GET, serve_test);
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

static coap_response_t received(coap_session_t *session, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t mid) {
    (void)session;
    (void)sent;
    (void)mid;
    coap_bin_const_t actual = coap_pdu_get_token(reply);
    if (complete || actual.length != token_length || memcmp(actual.s, token, token_length))
        return COAP_RESPONSE_FAIL;
    const uint8_t *data = NULL;
    size_t length = 0;
    coap_get_data(reply, &length, &data);
    printf("RESULT %u ", (unsigned)coap_pdu_get_code(reply));
    for (size_t i = 0; i < length; ++i)
        printf("%02x", (unsigned)data[i]);
    putchar('\n');
    complete = 1;
    return COAP_RESPONSE_OK;
}

static int get_test(coap_context_t *context, coap_address_t *address,
                    const char *peer, const char *length) {
    static const char prefix[] = "127.0.0.1:";
    if (strncmp(peer, prefix, sizeof(prefix) - 1)) return 2;
    const char *digits = peer + sizeof(prefix) - 1;
    if (strspn(digits, "0123456789") != strlen(digits)) return 2;
    unsigned long port = strtoul(digits, NULL, 10);
    if (!port || port > 65535) return 2;
    if (strcmp(length, "8") && strcmp(length, "9") && strcmp(length, "12") &&
        strcmp(length, "13") && strcmp(length, "32"))
        return 2;
    token_length = (size_t)strtoul(length, NULL, 10);
    /* Deterministic fixture tokens differ from the library's discovery token. */
    for (size_t i = 0; i < token_length; ++i)
        token[i] = (uint8_t)(0xa0 + i);

    address->addr.sin.sin_port = htons((uint16_t)port);
    coap_register_response_handler(context, received);
    coap_session_t *session = coap_new_client_session(context, NULL, address, COAP_PROTO_UDP);
    if (!session) return 2;
    int result = 2;
    coap_pdu_t *request = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    if (!request) goto done;
    if (!coap_add_token(request, token_length, token) ||
        !coap_add_option(request, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"test")) {
        coap_delete_pdu(request);
        goto done;
    }
    if (coap_send(session, request) == COAP_INVALID_MID) goto done;
    coap_tick_t start, now;
    coap_ticks(&start);
    do {
        if (coap_io_process(context, 100) < 0) break;
        coap_ticks(&now);
    } while (!complete && now - start < 10 * COAP_TICKS_PER_SECOND);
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
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    int result = 2;
    coap_context_t *context = coap_new_context(NULL);
    if (!context) goto done;
    coap_context_set_max_token_size(context, sizeof(token));
    coap_address_t address;
    coap_address_init(&address);
    address.addr.sin.sin_family = AF_INET;
    address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.addr.sin.sin_port = 0;
    if (argc == 2 && strcmp(argv[1], "benchmark-serve") == 0)
        result = serve(context, &address);
    else if (argc == 5 && strcmp(argv[1], "benchmark-get") == 0 && strcmp(argv[3], "test") == 0)
        result = get_test(context, &address, argv[2], argv[4]);
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
