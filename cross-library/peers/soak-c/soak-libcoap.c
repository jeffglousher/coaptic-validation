/* Sequential GETs on one UDP session. libcoap owns token generation,
 * retransmission, response parsing and block assembly. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

enum { MAX_REQUESTS = 4096, TIMEOUT_MS = 8000 };

struct exchange {
    uint8_t token[8];
    size_t token_length;
    uint64_t start;
    unsigned number;
    int complete;
    int failed;
};

static uint64_t now_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(1);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

static void diagnostic(coap_log_t level, const char *message) {
    (void)level;
    fputs(message, stderr);
}

static coap_response_t received(coap_session_t *session, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t mid) {
    (void)sent;
    (void)mid;
    struct exchange *get = coap_session_get_app_data(session);
    coap_bin_const_t actual = coap_pdu_get_token(reply);
    const uint8_t *data = NULL;
    size_t length = 0, offset = 0, total = 0;
    if (get->complete || get->failed || now_ms() - get->start >= TIMEOUT_MS ||
        actual.length != get->token_length || memcmp(actual.s, get->token, actual.length) ||
        (coap_get_data_large(reply, &length, &data, &offset, &total) &&
         (offset || length != total))) {
        get->failed = 1;
        return COAP_RESPONSE_FAIL;
    }

    /* Preserve native error codes and payloads for the independent oracle. */
    printf("RESULT %u %u ", get->number, (unsigned)coap_pdu_get_code(reply));
    for (size_t i = 0; i < length; ++i)
        printf("%02x", (unsigned)data[i]);
    putchar('\n');
    if (fflush(stdout) || ferror(stdout)) get->failed = 1;
    get->complete = 1;
    return COAP_RESPONSE_OK;
}

static int request(coap_context_t *context, coap_session_t *session, struct exchange *get) {
    get->start = now_ms();
    get->complete = 0;
    coap_session_new_token(session, &get->token_length, get->token);
    if (!get->token_length) return 0;
    coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    if (!pdu) return 0;
    if (!coap_add_token(pdu, get->token_length, get->token) ||
        !coap_add_option(pdu, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"test")) {
        coap_delete_pdu(pdu);
        return 0;
    }
    if (coap_send(session, pdu) == COAP_INVALID_MID) return 0;
    while (!get->complete) {
        uint64_t elapsed = now_ms() - get->start;
        if (elapsed >= TIMEOUT_MS ||
            coap_io_process(context, TIMEOUT_MS - (uint32_t)elapsed) < 0 || get->failed)
            return 0;
    }
    return 1;
}

static int run(coap_context_t *context, coap_session_t *session, struct exchange *get) {
    coap_session_set_app_data(session, get);
    if (puts("READY") == EOF || fflush(stdout)) return 1;
    /* Block on the command pipe only while no request is outstanding. */
    for (get->number = 1; ; ++get->number) {
        char line[16], expected[16];
        if (!fgets(line, sizeof(line), stdin)) return ferror(stdin) ? 1 : 0;
        size_t length = strcspn(line, "\n");
        if (line[length] != '\n') return 2;
        if (length && line[length - 1] == '\r') --length;
        line[length] = '\0';
        if (!strcmp(line, "STOP")) return 0;
        snprintf(expected, sizeof(expected), "GET %u", get->number);
        if (get->number > MAX_REQUESTS || strcmp(line, expected)) return 2;
        if (!request(context, session, get)) {
            fprintf(stderr, "GET %u failed or timed out\n", get->number);
            return 1;
        }
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "version")) {
        return puts(coap_package_version()) == EOF || fflush(stdout);
    }
    if (argc != 3 || strcmp(argv[1], "read") ||
        strspn(argv[2], "0123456789") != strlen(argv[2]))
        return 2;
    unsigned long port = strtoul(argv[2], NULL, 10);
    if (!port || port > 65535) return 2;
    coap_set_log_handler(diagnostic);
    coap_set_log_level(COAP_LOG_ERR);
    coap_startup();
    int result = 2;
    struct exchange get = {0};
    coap_context_t *context = coap_new_context(NULL);
    if (!context) goto done;
    /* Keep native assembly without adding a Request-Tag to every plain GET. */
    coap_context_set_block_mode(context, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY |
                                        COAP_BLOCK_NO_PREEMPTIVE_RTAG);
    if (!coap_context_set_max_block_size(context, 64)) goto done;
    coap_register_response_handler(context, received);
    coap_address_t address;
    coap_address_init(&address);
    address.addr.sin.sin_family = AF_INET;
    address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.addr.sin.sin_port = htons((uint16_t)port);
    coap_session_t *session = coap_new_client_session(context, NULL, &address, COAP_PROTO_UDP);
    if (!session) goto done;
    result = run(context, session, &get);
    coap_session_release(session);
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
