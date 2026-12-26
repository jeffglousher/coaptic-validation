/* A Windows application receipt for the stock libcoap observation client.
 * Report every callback in arrival order. The independent UDP peer checks
 * freshness, token matching, cancellation and the final read separately. */
#include <coap3/coap.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned deliveries;
static int cancelling, cancelled, reading, finished;
static uint8_t first_bytes[8], last_bytes[8];
static coap_binary_t first = {0, first_bytes}, last = {0, last_bytes};

static int same(coap_bin_const_t received, coap_binary_t sent) {
    return received.length == sent.length &&
           !memcmp(received.s, sent.s, sent.length);
}

static coap_response_t receive_value(coap_session_t *session, const coap_pdu_t *sent,
                                     const coap_pdu_t *reply, coap_mid_t mid) {
    (void)session; (void)sent; (void)mid;
    const uint8_t *bytes = NULL;
    size_t length = 0;
    coap_bin_const_t token = coap_pdu_get_token(reply);
    coap_opt_iterator_t it;
    coap_opt_t *obs = coap_check_option(reply, COAP_OPTION_OBSERVE, &it);
    const char *label;
    if (reading && same(token, last)) {
        label = "FINAL";
        finished = 1;
    } else if (cancelling && !cancelled && !obs && same(token, first)) {
        label = "DEREG";
        cancelled = 1;
    } else {
        label = deliveries ? "UPDATE" : "INITIAL";
        ++deliveries;
    }
    printf("%s %u ", label, (unsigned)coap_pdu_get_code(reply));
    for (size_t i = 0; i < token.length; ++i) printf("%02x", token.s[i]);
    if (obs) printf(" %u ", coap_decode_var_bytes(coap_opt_value(obs), coap_opt_length(obs)));
    else printf(" None ");
    if (coap_get_data(reply, &length, &bytes))
        for (size_t i = 0; i < length; ++i) printf("%02x", bytes[i]);
    putchar('\n');
    if (!strcmp(label, "DEREG")) printf("CANCEL %u\n", deliveries - 1);
    return COAP_RESPONSE_OK;
}

static int send_get(coap_session_t *session, coap_binary_t *token, int observe) {
    coap_pdu_t *req = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    if (!req) return 0;
    coap_session_new_token(session, &token->length, token->s);
    if (!token->length || !coap_add_token(req, token->length, token->s) ||
        (observe && !coap_add_option(req, COAP_OPTION_OBSERVE, 0, NULL)) ||
        !coap_add_option(req, COAP_OPTION_URI_PATH, 7, (const uint8_t *)"counter")) {
        coap_delete_pdu(req);
        return 0;
    }
    return coap_send(session, req) != COAP_INVALID_MID;
}

static int watch(coap_context_t *ctx, coap_session_t *session) {
    coap_tick_t start, now;
    coap_ticks(&start);
    if (!send_get(session, &first, 1)) return 2;
    do {
        if (coap_io_process(ctx, 10) < 0) return 2;
        if (deliveries >= 3 && !cancelling) {
            cancelling = 1;
            if (!coap_cancel_observe(session, &first, COAP_MESSAGE_CON)) return 3;
        }
        if (cancelled && !reading) {
            /* Keep servicing the UDP connection while waiting for READ. */
            DWORD available;
            if (!PeekNamedPipe(GetStdHandle(STD_INPUT_HANDLE), NULL, 0, NULL, &available, NULL)) return 2;
            if (available >= 5) {
                char command[8];
                if (!fgets(command, sizeof command, stdin) || strcmp(command, "READ\n")) return 2;
                reading = 1;
                if (!send_get(session, &last, 0)) return 2;
            }
        }
        if (finished) {
            printf("COUNT %u\n", deliveries - 1);
            return deliveries == 3 ? 0 : 1;
        }
        coap_ticks(&now);
    } while (now - start < 25 * COAP_TICKS_PER_SECOND);
    return 4;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "version")) {
        puts(coap_package_version());
        return 0;
    }
    if (argc != 3 || strcmp(argv[1], "watch")) return 2;
    char *end;
    unsigned long port = strtoul(argv[2], &end, 10);
    if (*end || !port || port > 65535) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    coap_context_t *ctx = coap_new_context(NULL);
    int rc = 2;
    if (ctx) {
        coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP);
        coap_register_response_handler(ctx, receive_value);
        coap_address_t addr;
        coap_address_init(&addr);
        addr.addr.sin.sin_family = AF_INET;
        addr.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.addr.sin.sin_port = htons((uint16_t)port);
        coap_session_t *session = coap_new_client_session(ctx, NULL, &addr, COAP_PROTO_UDP);
        if (session) {
            rc = watch(ctx, session);
            coap_session_release(session);
        }
        coap_free_context(ctx);
    }
    coap_cleanup();
    return rc;
}
