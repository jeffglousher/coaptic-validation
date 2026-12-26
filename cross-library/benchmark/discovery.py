"""Independent RFC 6690 sections 2 and 4 oracle for the compact discovery fixture."""
import wire


_REQUIRED = frozenset((b"</test>", b"</nested/test>", b"</large>"))
_SELF = (b"</.well-known/core>;ct=40", b'</.well-known/core>;ct="40"')


def check_discovery(reply: wire.Message) -> None:
    """Check a complete decoded response after the caller has correlated the exchange.

    The fixture advertises bare local paths in any order. Only the optional
    discovery link carries an attribute. Other valid link-format profiles
    require a different oracle.
    """
    wire.check(reply.code == 69, "discovery requires 2.05 Content")
    formats = [int.from_bytes(value, "big") for number, value in reply.options if number == 12]
    wire.check(formats == [40], "discovery requires application/link-format (40)")
    block = wire.block2(reply, required=False)
    wire.check(block is None or block[:2] == (0, False), "incomplete discovery response")

    if block is not None:
        wire.check(len(reply.body) <= 16 << block[2], "oversized discovery fragment")

    # No allowed field contains a comma. Match complete entries so a quoted
    # title, changed anchor or other relation cannot stand in for a target.
    entries = reply.body.split(b",", 4)
    wire.check(len(entries) in (3, 4), "unexpected discovery link count")
    links = set(entries)
    wire.check(len(links) == len(entries), "duplicate discovery link")
    wire.check(_REQUIRED <= links, "missing or altered discovery target")
    wire.check(all(link in _SELF for link in links - _REQUIRED), "unexpected discovery link")
