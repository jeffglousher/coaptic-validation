/* Unprotected IPv4 loopback. Stock libcoap owns Q-Block and single-body delivery. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint8_t calls;

static void handle(coap_resource_t *resource, coap_session_t *session,
                   const coap_pdu_t *request, const coap_string_t *query,
                   coap_pdu_t *response) {
    (void)resource;
    (void)session;
    (void)query;
    if (coap_pdu_get_code(request) == COAP_REQUEST_CODE_GET) {
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
        if (!coap_add_data(response, 1, &calls)) exit(3);
        return;
    }
    const uint8_t *data = NULL;
    size_t n = 0, offset = 0, total = 0;
    if (!coap_get_data_large(request, &n, &data, &offset, &total)) n = 0;
    if (calls >= 32 || n > 16384) exit(3);
    uint8_t size[4] = {0, 0, (uint8_t)(n >> 8), (uint8_t)n};
    FILE *log = fopen("calls.bin", "ab");
    if (!log || fwrite(size, 1, 4, log) != 4 ||
        (n && fwrite(data, 1, n, log) != n) || fclose(log)) exit(3);
    ++calls;
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CHANGED);
}

int main(int argc, char **argv) {
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    if (!coap_q_block_is_supported()) return 2;
    if (argc == 2 && !strcmp(argv[1], "version")) {
        printf("%s Q-Block\n", coap_package_version());
        coap_cleanup();
        return 0;
    }
    if (argc != 1) return 2;
    coap_context_t *ctx = coap_new_context(NULL);
    if (!ctx) return 2;
    coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP |
                              COAP_BLOCK_SINGLE_BODY | COAP_BLOCK_TRY_Q_BLOCK);
    coap_resource_t *path = coap_resource_init(coap_make_str_const("path"), 0);
    if (!path) return 2;
    coap_register_handler(path, COAP_REQUEST_GET, handle);
    coap_register_handler(path, COAP_REQUEST_PUT, handle);
    coap_add_resource(ctx, path);
    coap_address_t addr;
    coap_address_init(&addr);
    addr.addr.sin.sin_family = AF_INET;
    addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.addr.sin.sin_port = 0;
    coap_endpoint_t *ep = coap_new_endpoint(ctx, &addr, COAP_PROTO_UDP);
    if (!ep) return 2;
    const char *colon = strchr(coap_endpoint_str(ep), ':');
    if (!colon) return 2;
    char *end;
    unsigned long port = strtoul(colon + 1, &end, 10);
    if (!port || port > 65535 || strcmp(end, " UDP")) return 2;
    printf("READY %lu\n", port);
    fflush(stdout);
    const time_t start = time(NULL);
    while (difftime(time(NULL), start) < 165) {
        if (coap_io_process(ctx, 20) < 0) return 3;
    }
    coap_free_context(ctx);
    coap_cleanup();
    return 0;
}
