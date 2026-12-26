/* Native libcoap test fixture for the public RFC 8613 C.1 inputs only.
 * Like upstream tests/test_oscore.c, both ID assignments use the same native
 * context initializer. Internal headers expose the derived bytes to the
 * independent oracle. This test does not exercise a protected exchange. */
#include <coap3/coap_internal.h>
#include <stdio.h>
#include <string.h>

#if !COAP_OSCORE_SUPPORT || !COAP_SERVER_SUPPORT
#error "The native C.1 test requires an OSCORE-enabled libcoap server build"
#endif

static void print_bytes(const coap_bin_const_t *field) {
    putchar(' ');
    for (size_t i = 0; i < field->length; ++i)
        printf("%02x", (unsigned)field->s[i]);
}

static int derive(coap_context_t *context, int client) {
    char text[192];
    int size = snprintf(text, sizeof(text),
                        "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\n"
                        "master_salt,hex,\"9e7ca92223786340\"\n"
                        "sender_id,hex,\"%s\"\n"
                        "recipient_id,hex,\"%s\"\n",
                        client ? "" : "01", client ? "01" : "");
    if (size < 0 || (size_t)size >= sizeof(text)) return 2;

    const coap_str_const_t input = {(size_t)size, (const uint8_t *)text};
    coap_oscore_conf_t *conf = coap_new_oscore_conf(input, NULL, NULL, 0);
    if (!conf || !coap_context_oscore_server(context, conf)) return 1;
    const oscore_ctx_t *osc = context->p_osc_ctx;
    if (!osc || !osc->sender_context || !osc->recipient_chain ||
        !osc->sender_context->sender_key || !osc->recipient_chain->recipient_key ||
        !osc->common_iv)
        return 1;

    fputs("OSCORE-C1", stdout);
    print_bytes(osc->sender_context->sender_key);
    print_bytes(osc->recipient_chain->recipient_key);
    print_bytes(osc->common_iv);
    putchar('\n');
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "version") == 0) {
        puts(coap_package_version());
        return 0;
    }
    if (argc != 3 || strcmp(argv[1], "benchmark-oscore-kat") ||
        (strcmp(argv[2], "client") && strcmp(argv[2], "server")))
        return 2;
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    coap_context_t *context = coap_new_context(NULL);
    int result = context ? derive(context, strcmp(argv[2], "client") == 0) : 1;
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
