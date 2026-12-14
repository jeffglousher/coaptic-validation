"""Unprotected application fixture for the two-client GET profile on loopback."""
import asyncio
from pathlib import Path
import sys


async def serve(port, size):
    import aiocoap
    import aiocoap.resource

    class Representation(aiocoap.resource.Resource):
        def __init__(self):
            super().__init__()
            self.body = bytes(i % 251 for i in range(size))

        async def render_get(self, request):
            return aiocoap.Message(code=aiocoap.CONTENT, payload=self.body,
                                   content_format=42, etag=b"fixture")

    site = aiocoap.resource.Site()
    site.add_resource(("bench",), Representation())
    context = await aiocoap.Context.create_server_context(
        site, bind=("127.0.0.1", port), transports=["simplesocketserver"])
    try:
        await asyncio.get_running_loop().create_future()
    finally:
        await context.shutdown()


if __name__ == "__main__":
    # On Windows the venv launcher starts a second process. Run the interpreter
    # directly with the measured environment so its process owns the UDP socket.
    if not sys.flags.isolated or not sys.flags.no_site:
        raise SystemExit("use -I -S and the isolated dependency directory")
    packages, port, size = sys.argv[1:]
    if int(size) not in (64, 4096) or not 0 < int(port) < 65536:
        raise SystemExit("unknown profile")
    sys.path.append(str(Path(packages).resolve(strict=True)))
    asyncio.run(serve(int(port), int(size)))
