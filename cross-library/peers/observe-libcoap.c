/* Unprotected IPv4 loopback counter. libcoap owns Observe registration,
 * serials, confirmable notifications, ACK/RST and explicit deregistration. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long value;

static void counter(coap_resource_t *resource, coap_session_t *session,
                    const coap_pdu_t *request, const coap_string_t *query,
                    coap_pdu_t *response) {
    (void)session;
    (void)query;
    if (request && coap_pdu_get_code(request) == COAP_REQUEST_CODE_POST) {
        ++value;
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_CHANGED);
        coap_resource_notify_observers(resource, NULL);
        return;
    }
    char text[32];
    int length = snprintf(text, sizeof(text), "%lu", value);
    coap_pdu_set_code(response, COAP_RESPONSE_CODE_CONTENT);
    if (length < 0 || (size_t)length >= sizeof(text) ||
        !coap_add_data(response, (size_t)length, (const uint8_t *)text))
        coap_pdu_set_code(response, COAP_RESPONSE_CODE_INTERNAL_ERROR);
}

static int serve(coap_context_t *context) {
    coap_resource_t *resource = coap_resource_init(coap_make_str_const("counter"),
                                                   COAP_RESOURCE_FLAGS_NOTIFY_CON);
    if (!resource) return 2;
    coap_resource_set_get_observable(resource, 1);
    coap_register_handler(resource, COAP_REQUEST_GET, counter);
    coap_register_handler(resource, COAP_REQUEST_POST, counter);
    coap_add_resource(context, resource);
    coap_address_t address;
    coap_address_init(&address);
    address.addr.sin.sin_family = AF_INET;
    address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.addr.sin.sin_port = 0;
    coap_endpoint_t *endpoint = coap_new_endpoint(context, &address, COAP_PROTO_UDP);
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

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "version") == 0) {
        puts(coap_package_version());
        return 0;
    }
    if (argc != 2 || strcmp(argv[1], "serve")) return 2;
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    coap_context_t *context = coap_new_context(NULL);
    int result = context ? serve(context) : 1;
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
