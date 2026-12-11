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
    values = [value for number, value in message.options if number == 23]
    if not values and not required:
        return None
    check(len(values) == 1 and len(values[0]) <= 3, "expected one Block2 option")
    value = int.from_bytes(values[0], "big")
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


def decode(data):
    check(len(data) >= 4 and data[0] >> 6 == 1, "invalid base CoAP header")
    length = data[0] & 15
    check(length <= 8 and 4 + length <= len(data), "invalid base token length")
    cursor = 4 + length
    options = []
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
        check(cursor + size <= len(data), "truncated option")
        options.append((number, data[cursor:cursor + size]))
        cursor += size
    return Message((data[0] >> 4) & 3, data[1], data[2:4], data[4:4 + length], options, body)


def check_response(case, code, body):
    check(code == case["code"], f"expected code {case['code']}, observed {code}")
    if "body" in case:
        check(body == case["body"].encode("ascii"), f"unexpected payload {body.hex()}")
    if case.get("representation") == "offset-pattern-1024":
        check(body == LARGE_BODY, "assembled response does not match the 1024-byte fixture")
