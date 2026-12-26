/* Stock libcoap drives the observation. The fixture reports each application
 * delivery and changes the resource twice after the first read. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned value, deliveries;
static coap_tick_t started;
static int registered;

static void read_value(coap_resource_t *resource, coap_session_t *session,
                       const coap_pdu_t *request, const coap_string_t *query,
                       coap_pdu_t *reply) {
    (void)resource; (void)session; (void)query; (void)request;
    const uint8_t body = (uint8_t)('0' + value);
    coap_pdu_set_code(reply, COAP_RESPONSE_CODE_CONTENT);
    if (!coap_add_option(reply, COAP_OPTION_CONTENT_FORMAT, 0, NULL) ||
        !coap_add_data(reply, 1, &body)) {
        coap_pdu_set_code(reply, COAP_RESPONSE_CODE_INTERNAL_ERROR);
        return;
    }
    if (!registered) {
        coap_ticks(&started);
        registered = 1;
    }
}

static int serve(coap_context_t *ctx, coap_address_t *addr) {
    coap_resource_t *r = coap_resource_init(coap_make_str_const("obs-non"), 0);
    if (!r) return 2;
    coap_register_handler(r, COAP_REQUEST_GET, read_value);
    coap_resource_set_get_observable(r, 1);
    coap_add_resource(ctx, r);
    coap_endpoint_t *ep = coap_new_endpoint(ctx, addr, COAP_PROTO_UDP);
    if (!ep) return 2;
    unsigned port;
    if (sscanf(coap_endpoint_str(ep), "127.0.0.1:%u UDP", &port) != 1 ||
        port == 0 || port > 65535) return 2;
    printf("READY %u\n", port);
    coap_tick_t now, init;
    coap_ticks(&init);
    do {
        if (coap_io_process(ctx, 20) < 0) return 2;
        coap_ticks(&now);
        if (!registered) continue;
        if (value < 2 && now - started >= 5 * (value + 1) * COAP_TICKS_PER_SECOND) {
            ++value;
            if (!coap_resource_notify_observers(r, NULL)) return 1;
        }
        if (now - started >= 11 * COAP_TICKS_PER_SECOND) return 0;
    } while (now - init < 16 * COAP_TICKS_PER_SECOND);
    return 1;
}

static coap_response_t delivery(coap_session_t *session, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t id) {
    (void)session; (void)sent; (void)id;
    const uint8_t *bytes = NULL;
    size_t len = 0;
    coap_bin_const_t token = coap_pdu_get_token(reply);
    printf("RECEIVED %u %u ", (unsigned)coap_pdu_get_code(reply), (unsigned)coap_pdu_get_mid(reply));
    for (size_t i = 0; i < token.length; ++i) printf("%02x", (unsigned)token.s[i]);
    putchar(' ');
    if (coap_get_data(reply, &len, &bytes))
        for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)bytes[i]);
    putchar('\n');
    ++deliveries;
    return COAP_RESPONSE_OK;
}

static int watch(coap_context_t *ctx, coap_address_t *address) {
    coap_register_response_handler(ctx, delivery);
    coap_session_t *session = coap_new_client_session(ctx, NULL, address, COAP_PROTO_UDP);
    if (!session) return 2;
    int result = 2;
    coap_pdu_t *req = coap_new_pdu(COAP_MESSAGE_NON, COAP_REQUEST_CODE_GET, session);
    if (!req) goto done;
    uint8_t token[8];
    size_t length = 0;
    coap_session_new_token(session, &length, token);
    if (!length || !coap_add_token(req, length, token) ||
        !coap_add_option(req, COAP_OPTION_OBSERVE, 0, NULL) ||
        !coap_add_option(req, COAP_OPTION_URI_PATH, 7, (const uint8_t *)"obs-non")) {
        coap_delete_pdu(req);
        goto done;
    }
    if (coap_send(session, req) == COAP_INVALID_MID) goto done;
    coap_tick_t now, init;
    coap_ticks(&init);
    do {
        if (coap_io_process(ctx, 20) < 0) goto done;
        coap_ticks(&now);
    } while (now - init < 11 * COAP_TICKS_PER_SECOND);
    result = deliveries == 3 ? 0 : 1;
done:
    coap_session_release(session);
    return result;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "version")) {
        puts(coap_package_version());
        return 0;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    coap_context_t *ctx = coap_new_context(NULL);
    int rc = 2;
    if (ctx) {
        coap_address_t address;
        coap_address_init(&address);
        address.addr.sin.sin_family = AF_INET;
        address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.addr.sin.sin_port = 0;
        if (argc == 2 && !strcmp(argv[1], "serve")) rc = serve(ctx, &address);
        if (argc == 3 && !strcmp(argv[1], "watch")) {
            char *end;
            unsigned long port = strtoul(argv[2], &end, 10);
            if (*end == 0 && port && port <= 65535) {
                address.addr.sin.sin_port = htons((uint16_t)port);
                rc = watch(ctx, &address);
            }
        }
        coap_free_context(ctx);
    }
    coap_cleanup();
    return rc;
}
