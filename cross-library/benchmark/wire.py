"""Small RFC 7252 wire oracle. Imports no endpoint library."""

from dataclasses import dataclass


class Mismatch(Exception):
    """A running endpoint returned an observation outside the case criteria."""


def check(condition, message):
    if not condition:
        raise Mismatch(message)


@dataclass(frozen=True)
class Message:
    type: int
    code: int
    mid: bytes
    token: bytes
    options: list
    body: bytes
    block2_fields: tuple[int, bool, int] | None


CON, NON, ACK, RST = range(4)
REQUEST_MID = bytes.fromhex("1242")
REQUEST_TOKEN = bytes.fromhex("3a80")
# Distinct 16-byte ranges expose aliases even when an offset wraps at 256.
LARGE_BODY = bytes((offset + 53 * (offset // 256)) % 256 for offset in range(1024))


def header(kind, code, mid, token=b""):
    return bytes([0x40 | (kind << 4) | len(token), code]) + mid + token


def request(path, kind=CON, mid=REQUEST_MID, token=REQUEST_TOKEN, extra_options=b""):
    # Fixed bytes for the catalog paths, independent of all endpoint encoders.
    options = {
        ".well-known/core": b"\xbb.well-known\x04core",
        "test": b"\xb4test",
        "missing": b"\xb7missing",
        "nested/test": b"\xb6nested\x04test",
        "large": b"\xb5large",
    }
    return header(kind, 1, mid, token) + options[path] + extra_options


def response(kind, code, mid, token, body=b"", options=b""):
    payload = b"\xff" + body if body else b""
    return header(kind, code, mid, token) + options + payload


def block2_option(number, more, exponent, previous=0):
    value = (number << 4) | (int(more) << 3) | exponent
    encoded = value.to_bytes((value.bit_length() + 7) // 8, "big")
    delta = 23 - previous
    if delta >= 13:
        return bytes([0xd0 | len(encoded), delta - 13]) + encoded
    return bytes([(delta << 4) | len(encoded)]) + encoded


def block2(message, required=True):
    if required:
        check(message.block2_fields is not None, "expected one Block2 option")
    return message.block2_fields


def decode_block2(encoded):
    value = int.from_bytes(encoded, "big")
    exponent = value & 7
    check(exponent <= 6, "unexpected Block2 size exponent for UDP")
    return value >> 4, bool(value & 8), exponent


def extended(data, cursor, nibble):
    check(nibble != 15, "reserved option nibble")
    width = {13: 1, 14: 2}.get(nibble, 0)
    check(cursor + width <= len(data), "truncated option extension")
    if width:
        basis = 13 if width == 1 else 269
        return basis + int.from_bytes(data[cursor:cursor + width], "big"), cursor + width
    return nibble, cursor


# Direct, unprotected UDP GET profile. RFC 7252 Table 4 and Section 5.10.6,
# RFC 7959 Sections 2 and 4, RFC 9175 Section 3.2. Unknown elective options
# remain ignorable. Other critical extensions require their own profile.
_OPTION_LENGTHS = {
    3: (1, 255),   # Uri-Host
    4: (1, 8),     # ETag
    7: (0, 2),     # Uri-Port
    11: (0, 255),  # Uri-Path
    12: (0, 2),    # Content-Format
    14: (0, 4),    # Max-Age
    15: (0, 255),  # Uri-Query
    17: (0, 2),    # Accept
    23: (0, 3),    # Block2
    28: (0, 4),    # Size2
    60: (0, 4),    # Size1
    292: (0, 8),   # Request-Tag
}


def check_option(number, size, repeated, is_request):
    check(number <= 65535, "option number beyond the CoAP registry")
    if number not in _OPTION_LENGTHS:
        check(number % 2 == 0, f"critical option {number} outside the GET profile")
        return
    if number in (3, 7, 11, 15, 17, 292):
        check(is_request, f"request option {number} in response")
    minimum, maximum = _OPTION_LENGTHS[number]
    check(minimum <= size <= maximum, f"invalid option {number} length")
    if repeated:
        check(is_request and number in (4, 11, 15, 292), f"repeated option {number}")


def decode(data, *, block1_response=False):
    """Check the sender's datagram under the common unprotected UDP GET profile."""
    return _decode(data, block1_response, False)


def received_get(data):
    """Use the receiver's Block2 control fields. Keep the raw options for auditing."""
    message = _decode(data, False, True)
    check(message.code == 1, "expected GET")
    return message


def _decode(data, block1_response, receiving_get):
    check(len(data) >= 4 and data[0] >> 6 == 1, "invalid base CoAP header")
    length = data[0] & 15
    check(length <= 8 and 4 + length <= len(data), "invalid base token length")
    kind = (data[0] >> 4) & 3
    code = data[1]
    # RFC 7252 Sections 4.1-4.3 and 5.2.
    if code == 0:
        check(kind != NON and len(data) == 4, "invalid Empty message")
    else:
        check(kind != RST, "Reset must be Empty")
        check(code == 1 or code >> 5 in (2, 4, 5), "expected GET or response")
        check(kind != ACK or code != 1, "ACK cannot carry a request")
    cursor = 4 + length
    options = []
    block = None
    number = 0
    body = b""
    while cursor < len(data):
        option = data[cursor]
        cursor += 1
        if option == 255:
            check(cursor < len(data), "payload marker without payload")
            body = data[cursor:]
            break
        delta, cursor = extended(data, cursor, option >> 4)
        size, cursor = extended(data, cursor, option & 15)
        number += delta
        if number == 27 and block1_response and code >> 5 in (2, 4, 5):
            check(delta != 0 and size <= 3, "invalid or repeated Block1")
        else:
            check_option(number, size, bool(options) and delta == 0, code == 1)
        check(cursor + size <= len(data), "truncated option")
        value = data[cursor:cursor + size]
        if number == 23:
            block = decode_block2(value)
        elif number == 27:
            # RFC 7959 section 2.2 reserves SZX 7 even on error replies.
            check(not value or (value[-1] & 7) != 7, "unexpected Block1 size exponent for UDP")
        options.append((number, value))
        cursor += size
    # Even short exchanges can carry Block2. Check the sender's obligations
    # regardless of whether the caller will perform multi-block assembly.
    if block is not None and block[1]:
        if code == 1:
            # RFC 7959 section 2.2 assigns different obligations to the two ends.
            check(receiving_get, "Block2 request must clear M")
            block = (block[0], False, block[2])
        else:
            check(len(body) == 16 << block[2], "non-final Block2 payload length disagrees with SZX")
    return Message(kind, code, data[2:4], data[4:4 + length], options, body, block)


def check_response(case, code, body):
    check(code == case["code"], f"expected code {case['code']}, observed {code}")
    if "body" in case:
        check(body == case["body"].encode("ascii"), f"unexpected payload {body.hex()}")
    if case.get("representation") == "offset-pattern-1024":
        check(body == LARGE_BODY, "assembled response does not match the 1024-byte fixture")
