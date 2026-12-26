/* Two pairs of PUTs on a single transport. libcoap owns all Block1 state,
 * including continuation tokens, Empty ACKs and separate responses. */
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

enum { OPERATIONS = 4 };
struct upload {
    uint8_t body[1024];
    uint8_t token[8];
    size_t token_length;
    int pending;
};

/* Retain each immutable body through session teardown, even after a timeout. */
static struct upload slots[OPERATIONS];
static unsigned completed;
static int failed;

static coap_response_t received(coap_session_t *session, const coap_pdu_t *sent,
                                const coap_pdu_t *reply, coap_mid_t mid) {
    (void)session;
    (void)sent;
    (void)mid;
    coap_bin_const_t actual = coap_pdu_get_token(reply);
    for (unsigned i = 0; i < OPERATIONS; ++i) {
        struct upload *slot = &slots[i];
        if (!slot->pending || actual.length != slot->token_length ||
            memcmp(actual.s, slot->token, actual.length))
            continue;
        const uint8_t *data = NULL;
        size_t length = 0, offset = 0, total = 0;
        if (coap_get_data_large(reply, &length, &data, &offset, &total) &&
            (offset || length != total))
            break;
        printf("RESULT %u %c %u ", i / 2, i % 2 ? 'B' : 'A',
               (unsigned)coap_pdu_get_code(reply));
        for (size_t j = 0; j < length; ++j)
            printf("%02x", (unsigned)data[j]);
        putchar('\n');
        if (fflush(stdout)) failed = 1;
        slot->pending = 0;
        ++completed;
        return COAP_RESPONSE_OK;
    }
    fputs("Unexpected or partial application response\n", stderr);
    failed = 1;
    return COAP_RESPONSE_FAIL;
}

static int launch(coap_session_t *session, unsigned index) {
    struct upload *slot = &slots[index];
    const uint8_t tag = index % 2 ? 'B' : 'A';
    const uint8_t mask = (index >= 2 ? 0xaa : 0) ^ (index % 2 ? 0x55 : 0);
    for (size_t j = 0; j < sizeof(slot->body); ++j)
        slot->body[j] = (uint8_t)(j + 53 * (j / 256)) ^ mask;
    coap_session_new_token(session, &slot->token_length, slot->token);
    if (!slot->token_length) return 0;
    for (unsigned i = 0; i < index; ++i)
        if (slots[i].token_length == slot->token_length &&
            !memcmp(slots[i].token, slot->token, slot->token_length))
            return 0;

    coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_CON, COAP_REQUEST_CODE_PUT, session);
    if (!pdu) return 0;
    const uint8_t format = COAP_MEDIATYPE_APPLICATION_OCTET_STREAM;
    /* Select 64-byte blocks even though the complete body fits one datagram. */
    const uint8_t first_block = (1u << 3) | 2u;
    if (!coap_add_token(pdu, slot->token_length, slot->token) ||
        !coap_add_option(pdu, COAP_OPTION_URI_PATH, 4, (const uint8_t *)"sink") ||
        !coap_add_option(pdu, COAP_OPTION_CONTENT_FORMAT, 1, &format) ||
        !coap_add_option(pdu, COAP_OPTION_BLOCK1, 1, &first_block) ||
        !coap_add_option(pdu, COAP_OPTION_RTAG, 1, &tag) ||
        !coap_add_data_large_request(session, pdu, sizeof(slot->body), slot->body, NULL, NULL)) {
        coap_delete_pdu(pdu);
        return 0;
    }
    slot->pending = 1;
    return coap_send(session, pdu) != COAP_INVALID_MID;
}

/* Read the harness pipe without blocking coap_io_process or using libcoap
 * from another thread. Return 1 for a byte, 0 for idle and -1 on EOF/error. */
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

static int run(coap_context_t *context, coap_session_t *session) {
    static const char *const commands[] = {"START 0 A", "START 0 B", "START 1 A", "START 1 B"};
    unsigned issued = 0;
    char line[10];
    size_t used = 0;
    coap_tick_t start, now;
    coap_ticks(&start);
    do {
        while (issued < OPERATIONS) {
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
            if (used != strlen(commands[issued]) || memcmp(line, commands[issued], used) ||
                (issued == 2 && completed != 2))
                return 2;
            if (!launch(session, issued)) return 1;
            ++issued;
            used = 0;
        }
        if (coap_io_process(context, 10) < 0 || failed) return 1;
        if (completed == OPERATIONS) return 0;
        coap_ticks(&now);
    } while (now - start < 30 * COAP_TICKS_PER_SECOND);
    fprintf(stderr, "Deadline after %u launches and %u receipts\n", issued, completed);
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "version")) {
        puts(coap_package_version());
        return 0;
    }
    if (argc != 3 || strcmp(argv[1], "watch") ||
        strspn(argv[2], "0123456789") != strlen(argv[2]))
        return 2;
    unsigned long port = strtoul(argv[2], NULL, 10);
    if (!port || port > 65535) return 2;
    coap_startup();
    coap_set_log_level(COAP_LOG_ERR);
    int result = 2;
    coap_context_t *context = coap_new_context(NULL);
    if (!context) goto done;
    coap_context_set_block_mode(context, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
    if (!coap_context_set_max_block_size(context, 64)) goto done;
    coap_register_response_handler(context, received);
    coap_address_t address;
    coap_address_init(&address);
    address.addr.sin.sin_family = AF_INET;
    address.addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.addr.sin.sin_port = htons((uint16_t)port);
    coap_session_t *session = coap_new_client_session(context, NULL, &address, COAP_PROTO_UDP);
    if (!session) goto done;
    result = run(context, session);
    coap_session_release(session);
done:
    if (context) coap_free_context(context);
    coap_cleanup();
    return result;
}
