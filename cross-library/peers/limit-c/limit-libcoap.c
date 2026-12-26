/* Observe admission separately from UDP transmission. There is no application
 * send queue. Every GET calls coap_send before reporting its returned MID. */
#include <coap3/coap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#include <unistd.h>
#endif

enum { REQUESTS = 4, POLL_MS = 10, WATCHDOG_SECONDS = 10 };
struct call {
    uint8_t token[8];
    size_t length;
    coap_mid_t mid;
    int pending;
};

struct client {
    struct call calls[REQUESTS];
    unsigned issued;
    unsigned polls;
    coap_tick_t submitted;
    int failed;
};

static void hex(const uint8_t *data, size_t length) {
    for (size_t i = 0; i < length; ++i)
        printf("%02x", (unsigned)data[i]);
}

static void diagnostic(coap_log_t level, const char *message) {
    (void)level;
    fputs(message, stderr);
}

static coap_response_t received(coap_session_t *session, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t mid) {
    (void)sent;
    (void)mid;
    struct client *state = coap_session_get_app_data(session);
    coap_bin_const_t token = coap_pdu_get_token(reply);
    for (unsigned i = 0; i < state->issued; ++i) {
        struct call *call = &state->calls[i];
        if (!call->pending || token.length != call->length ||
            memcmp(token.s, call->token, token.length))
            continue;
        const uint8_t *body = NULL;
        size_t length = 0;
        if (coap_pdu_get_type(reply) != COAP_MESSAGE_ACK ||
            coap_pdu_get_mid(reply) != call->mid ||
            !coap_get_data(reply, &length, &body) || length > 64)
            break;
        printf("RESULT %u %u %04x ", i + 1, (unsigned)coap_pdu_get_code(reply),
               (unsigned)coap_pdu_get_mid(reply));
        hex(token.s, token.length);
        putchar(' ');
        hex(body, length);
        putchar('\n');
        if (fflush(stdout) || ferror(stdout)) state->failed = 1;
        call->pending = 0;
        return COAP_RESPONSE_OK;
    }
    state->failed = 1;
    return COAP_RESPONSE_FAIL;
}

static int submit(coap_session_t *session, struct client *state) {
    if (state->issued >= REQUESTS) return 0;
    struct call *call = &state->calls[state->issued];
    coap_session_new_token(session, &call->length, call->token);
    if (!call->length) return 0;
    coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_GET, session);
    if (!pdu) return 0;
    if (!coap_add_token(pdu, call->length, call->token) ||
        !coap_add_option(pdu, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"test")) {
        coap_delete_pdu(pdu);
        return 0;
    }
    call->mid = coap_send(session, pdu);
    const coap_address_t *local = coap_session_get_addr_local(session);
    if (call->mid == COAP_INVALID_MID || !local) return 0;
    call->pending = 1;
    ++state->issued;
    state->polls = 0;
    coap_ticks(&state->submitted);
    printf("SUBMIT %u %u %u %04x ", state->issued,
           (unsigned)coap_session_get_nstart(session), (unsigned)coap_address_get_port(local),
           (unsigned)call->mid);
    hex(call->token, call->length);
    putchar('\n');
    return !fflush(stdout) && !ferror(stdout);
}

/* Do not block socket processing or timers while the origin withholds an ACK.
 * Use the tag-c command pipe pattern, keeping all libcoap calls on one thread. */
static int next_byte(char *out) {
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD available = 0, length = 0;
    if (!PeekNamedPipe(input, NULL, 0, NULL, &available, NULL)) return -1;
    if (!available) return 0;
    return ReadFile(input, out, 1, &length, NULL) && length == 1 ? 1 : -1;
#else
    struct pollfd input = { STDIN_FILENO, POLLIN, 0 };
    int ready = poll(&input, 1, 0);
    if (ready <= 0) return ready;
    return read(STDIN_FILENO, out, 1) == 1 ? 1 : -1;
#endif
}

static int run(coap_context_t *context, coap_session_t *session, struct client *state) {
    static const char *const commands[] =
        {"GET 1", "GET 2", "CHECK", "GET 3", "GET 4", "CHECK", "STOP"};
    unsigned index = 0;
    char line[10];
    size_t used = 0;
    coap_tick_t start, now;
    coap_ticks(&start);
    coap_session_set_app_data(session, state);
    if (puts("READY") == EOF || fflush(stdout)) return 1;
    do {
        for (;;) {
            char ch;
            int ready = next_byte(&ch);
            if (!ready) break;
            if (ready < 0) return 2;
            if (ch != '\n') {
                if (used == sizeof(line)) return 2;
                line[used++] = ch;
                continue;
            }
            if (used && line[used - 1] == '\r') --used;
            const char *command = commands[index++];
            if (used != strlen(command) || memcmp(line, command, used)) return 2;
            used = 0;
            if (!strcmp(command, "STOP")) {
                for (unsigned i = 0; i < REQUESTS; ++i)
                    if (state->calls[i].pending) return 1;
                return 0;
            }
            if (!strcmp(command, "CHECK")) {
                /* Observe native event-loop progress. No release or resend here. */
                coap_ticks(&now);
                printf("POLL %u %u %llu\n", state->issued, state->polls,
                       (unsigned long long)((now - state->submitted) * 1000 / COAP_TICKS_PER_SECOND));
                if (fflush(stdout) || ferror(stdout)) return 1;
            } else if (!submit(session, state)) {
                return 1;
            }
        }
        if (coap_io_process(context, POLL_MS) < 0 || state->failed) return 1;
        ++state->polls;
        coap_ticks(&now);
    } while (now - start < WATCHDOG_SECONDS * COAP_TICKS_PER_SECOND);
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "version"))
        return puts(coap_package_version()) == EOF || fflush(stdout);
    if (argc != 3 || strcmp(argv[1], "read") ||
        strspn(argv[2], "0123456789") != strlen(argv[2])) return 2;
    unsigned long port = strtoul(argv[2], NULL, 10);
    if (!port || port > 65535) return 2;
    coap_set_log_handler(diagnostic);
    coap_set_log_level(COAP_LOG_ERR);
    coap_startup();
    int result = 2;
    struct client state = {0};
    coap_context_t *context = coap_new_context(NULL);
    if (!context) goto done;
    coap_register_response_handler(context, received);
    coap_address_t address;
    coap_address_init(&address);
    address.addr.sin.sin_family = AF_INET;
    address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.addr.sin.sin_port = htons((uint16_t)port);
    coap_session_t *session = coap_new_client_session(context, NULL, &address, COAP_PROTO_UDP);
    if (!session) goto done;
    result = run(context, session, &state);
    coap_session_release(session);
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
