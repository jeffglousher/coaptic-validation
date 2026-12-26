/* Host-only, direct IPv4 loopback GET adapter. libcoap owns routing, message
 * matching, retransmission, separate ACKs and Block2 transfer/assembly. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t large[1024];
static const uint8_t basic[] = "qualification";
static const uint8_t nested[] = "nested";

struct fixture {
    const char *path;
    const uint8_t *bytes;
    size_t length;
};

static struct fixture fixtures[] = {
    {"test", basic, sizeof(basic) - 1},
    {"nested/test", nested, sizeof(nested) - 1},
    {"large", large, sizeof(large)}
};

static void get_resource(coap_resource_t *resource, coap_session_t *session,
                         const coap_pdu_t *request, const coap_string_t *query,
                         coap_pdu_t *response) {
    const struct fixture *item = coap_resource_get_userdata(resource);
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
    if (!coap_add_data_large_response(resource, session, request, response, query,
            COAP_MEDIATYPE_APPLICATION_OCTET_STREAM, -1, 0,
            item->length, item->bytes, NULL, NULL))
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_INTERNAL_ERROR);
}

static int serve(coap_context_t *context, const coap_address_t *address) {
    for (size_t i = 0; i < sizeof(large); ++i)
        large[i] = (uint8_t)(i + 53 * (i / 256));
    for (size_t i = 0; i < sizeof(fixtures) / sizeof(fixtures[0]); ++i) {
        coap_resource_t *resource = coap_resource_init(coap_make_str_const(fixtures[i].path), 0);
        if (!resource) return 2;
        coap_resource_set_userdata(resource, &fixtures[i]);
        coap_register_handler(resource, COAP_REQUEST_GET, get_resource);
        coap_add_resource(context, resource);
    }
    coap_endpoint_t *endpoint = coap_new_endpoint(context, address, COAP_PROTO_UDP);
    if (!endpoint) return 2;
    const char *bound = coap_endpoint_str(endpoint);
    const char *colon = strchr(bound, ':');
    if (!colon) return 2;
    char *end;
    unsigned long port = strtoul(colon + 1, &end, 10);
    if (!port || port > 65535 || strcmp(end, " UDP") != 0) return 2;
    printf("READY %lu\n", port);
    fflush(stdout);
    while (coap_io_process(context, COAP_IO_WAIT) >= 0) {}
    return 1;
}

/* One request per client process. A separate response need not have a
 * corresponding sent PDU, so compare its application token directly. */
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

static int get(coap_context_t *context, coap_address_t *address,
               const char *peer, const char *path) {
    static const char prefix[] = "127.0.0.1:";
    if (strncmp(peer, prefix, sizeof(prefix) - 1)) return 2;
    char *end;
    unsigned long port = strtoul(peer + sizeof(prefix) - 1, &end, 10);
    if (*end || !port || port > 65535) return 2;
    address->addr.sin.sin_port = htons((uint16_t)port);
    coap_register_response_handler(context, received);
    coap_session_t *session = coap_new_client_session(context, NULL, address, COAP_PROTO_UDP);
    if (!session) return 2;
    int result = 2;
    coap_pdu_t *request = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    if (!request) goto done;
    coap_session_new_token(session, &token_length, token);
    if (!coap_add_token(request, token_length, token)) goto invalid;
    const char *segment = path;
    for (;;) {
        size_t length = strcspn(segment, "/");
        if (!length || !coap_add_option(request, COAP_OPTION_URI_PATH, length,
                                        (const uint8_t *)segment))
            goto invalid;
        if (!segment[length]) break;
        segment += length + 1;
    }
    if (strcmp(path, "large") == 0) {
        const uint8_t szx = 2; /* Request block zero at 64 bytes. */
        if (!coap_add_option(request, COAP_OPTION_BLOCK2, 1, &szx)) goto invalid;
    }
    if (coap_send(session, request) == COAP_INVALID_MID) goto done;
    coap_tick_t start, now;
    coap_ticks(&start);
    do {
        if (coap_io_process(context, 100) < 0) break;
        coap_ticks(&now);
    } while (!complete && now - start < 10 * COAP_TICKS_PER_SECOND);
    result = complete ? 0 : 1;
    goto done;
invalid:
    coap_delete_pdu(request);
done:
    coap_session_release(session);
    return result;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "version") == 0) {
        puts(coap_package_version());
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "benchmark-oscore-kat") == 0) {
        fprintf(stderr, "common-libcoap has no OSCORE derivation adapter\n");
        return 77;
    }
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
    if (argc == 2 && strcmp(argv[1], "benchmark-serve") == 0)
        result = serve(context, &address);
    else if (argc == 4 && strcmp(argv[1], "benchmark-get") == 0)
        result = get(context, &address, argv[2], argv[3]);
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
