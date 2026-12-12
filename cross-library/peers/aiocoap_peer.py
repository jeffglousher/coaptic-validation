"""Independent CoAP peer. The only CoAP stack in this process is aiocoap."""

import asyncio
import sys
from importlib.metadata import version

from aiocoap import Context, Message, Reliable, resource
from aiocoap.numbers.codes import Code
from aiocoap.numbers.contentformat import ContentFormat


LARGE_BODY = bytes((offset + 53 * (offset // 256)) % 256 for offset in range(1024))


class Fixture(resource.Resource):
    def __init__(self, payload: bytes, *, content_format=None, etag=None):
        super().__init__()
        self.payload = payload
        self.content_format = content_format
        self.etag = etag

    async def render_get(self, request):
        return Message(
            code=Code.CONTENT,
            payload=self.payload,
            content_format=self.content_format,
            etag=self.etag,
        )


async def serve(benchmark: bool):
    root = resource.Site()
    root.add_resource(["test"], Fixture(b"qualification" if benchmark else b"aiocoap"))
    if benchmark:
        root.add_resource(["nested", "test"], Fixture(b"nested"))
        root.add_resource(
            ["large"],
            Fixture(LARGE_BODY, content_format=ContentFormat.OCTETSTREAM, etag=b"large-v1"),
        )
        root.add_resource(
            [".well-known", "core"],
            resource.WKCResource(root.get_resources_as_linkheader, impl_info=None),
        )
    context = await Context.create_server_context(
        root, bind=("127.0.0.1", 0), transports=["simplesocketserver"]
    )
    try:
        # aiocoap 0.4.16 has no public bound-port accessor. Query its explicitly
        # selected UDP transport after binding, without a close/rebind race.
        manager = context.request_interfaces[0].token_interface
        transport = manager.message_interface._pool._transport
        _, port = transport.get_extra_info("sockname")
        print(f"READY {port}", flush=True)
        await asyncio.get_running_loop().create_future()
    finally:
        await context.shutdown()


async def get(host_port: str, path: str, benchmark: bool):
    host, port = host_port.rsplit(":", 1)
    context = await Context.create_client_context(transports=["simple6"])
    try:
        message = Message(
            code=Code.GET,
            uri=f"coap://{host}:{port}/{path.lstrip('/')}",
            transport_tuning=Reliable(),
        )
        if benchmark and path.lstrip("/") == "large":
            message.opt.block2 = (0, False, 2)
        response = await asyncio.wait_for(
            context.request(message).response, timeout=7 if benchmark else 3
        )
        payload = (
            response.payload.hex() if benchmark else response.payload.decode("utf-8", "replace")
        )
        print(f"RESULT {int(response.code)} {payload}", flush=True)
    finally:
        await context.shutdown()


def oscore_kat(role: str):
    try:
        from aiocoap import oscore
    except ImportError as error:
        print(f"aiocoap OSCORE dependencies unavailable: {error}", file=sys.stderr)
        raise SystemExit(77) from None

    # RFC 8613 Appendix C.1 public inputs. The benchmark owns the expected keys.
    master_secret = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    master_salt = bytes.fromhex("9e7ca92223786340")
    context = oscore.SecurityContextUtils()
    context.sender_id, context.recipient_id = (
        (b"", b"\x01") if role == "client" else (b"\x01", b"")
    )
    context.id_context = None
    context.alg_aead = oscore.algorithms["AES-CCM-16-64-128"]
    context.hashfun = oscore.hashfunctions["sha256"]
    context.derive_keys(master_salt, master_secret)
    print(
        "OSCORE-C1",
        context.sender_key.hex(),
        context.recipient_key.hex(),
        context.common_iv.hex(),
    )


def main():
    if len(sys.argv) == 2 and sys.argv[1] in ("serve", "benchmark-serve"):
        asyncio.run(serve(benchmark=sys.argv[1] == "benchmark-serve"))
    elif len(sys.argv) == 4 and sys.argv[1] in ("get", "benchmark-get"):
        asyncio.run(get(sys.argv[2], sys.argv[3], benchmark=sys.argv[1] == "benchmark-get"))
    elif (
        len(sys.argv) == 3
        and sys.argv[1] == "benchmark-oscore-kat"
        and sys.argv[2] in ("client", "server")
    ):
        oscore_kat(sys.argv[2])
    elif sys.argv[1:] == ["version"]:
        print(version("aiocoap"))
    else:
        print(
            "usage: aiocoap_peer.py serve | benchmark-serve | get HOST:PORT PATH | "
            "benchmark-get HOST:PORT PATH | benchmark-oscore-kat client|server | version",
            file=sys.stderr,
        )
        raise SystemExit(2)


if __name__ == "__main__":
    main()
