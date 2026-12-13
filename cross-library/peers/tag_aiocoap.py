"""Two application-tagged native Block1 operations in one simple6 context."""
import asyncio
from importlib.metadata import version
import sys

from aiocoap import Context, Message
from aiocoap.numbers.codes import Code

BODY = bytes((i + 53 * (i // 256)) % 256 for i in range(1024))


async def put(context, uri, index, tag):
    mask = (0xaa if index else 0) ^ (0x55 if tag == "B" else 0)
    request = Message(code=Code.PUT, uri=uri, payload=bytes(v ^ mask for v in BODY),
                      content_format=42, request_tag=(tag.encode("ascii"),))
    await context.find_remote_and_interface(request)
    request.remote.maximum_block_size_exp = 2
    response = await asyncio.wait_for(context.request(request).response, 9)
    print(f"RESULT {index} {tag} {int(response.code)} {response.payload.hex()}", flush=True)


async def run(port):
    if not 0 < port <= 65535:
        raise ValueError("port")
    context = await Context.create_client_context(transports=["simple6"])
    try:
        for index in range(2):
            tasks = []
            for tag in "AB":
                line = await asyncio.to_thread(sys.stdin.readline)
                if line.strip() != f"START {index} {tag}":
                    raise ValueError("unexpected command")
                tasks.append(asyncio.create_task(put(context, f"coap://127.0.0.1:{port}/sink", index, tag)))
            await asyncio.gather(*tasks)
    finally:
        await context.shutdown()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["version"]:
            print(version("aiocoap"))
        case ["watch", port]:
            asyncio.run(run(int(port)))
        case _:
            raise SystemExit(2)
