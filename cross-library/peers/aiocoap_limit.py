"""Observe stock aiocoap 0.4.16's CON backlog without changing its operation."""
import asyncio
import logging
import sys
from time import perf_counter_ns as clock

from aiocoap import Context, Message, Reliable
from aiocoap.numbers.codes import Code


def report(*fields):
    print(clock(), *fields, flush=True)


def token(message):
    return message.token.hex() or "-"


def local_port(message):
    # simple6 reads this endpoint from the connected UDP transport's sockname.
    host, port = message.remote.hostinfo_local.rsplit(":", 1)
    if host != "127.0.0.1" or not 0 < int(port) < 65536:
        raise ValueError("unexpected local endpoint")
    return int(port)


class Observer(logging.Handler):
    def __init__(self, context):
        super().__init__()
        self.manager = context.request_interfaces[0].token_interface
        self.requests = []

    def index(self, message):
        return next(i for i, request in enumerate(self.requests, 1) if message is request)

    def emit(self, record):
        # The pinned MessageManager logs just before sending and just before
        # queuing. Inspect the queue only after the native append has run.
        if record.msg == "Sending message %r":
            message, = record.args
            report("SEND", self.index(message), message.mid, token(message), local_port(message))
        elif record.msg == "Message to %s put into backlog":
            self.manager.loop.call_soon(self.queued, record.args[0])
        elif record.levelno >= logging.WARNING:
            report("DIAGNOSTIC", record.levelno)

    def queued(self, remote):
        (active, mid), = self.manager._active_exchanges
        (message, _), = self.manager._backlogs[remote]
        if active is not remote or message.remote is not remote:
            raise ValueError("unexpected remote")
        report("QUEUED", self.index(message), message.mid, token(message), mid, local_port(message))


async def receipt(n, response):
    reply = await asyncio.wait_for(response, 5)
    report("RESULT", n, int(reply.code), reply.mid, token(reply), reply.payload.hex())


async def run(port):
    context = await Context.create_client_context(transports=["simple6"])
    observer = Observer(context)
    context.log.addHandler(observer)
    context.log.setLevel(logging.DEBUG)
    try:
        print("READY", flush=True)
        async with asyncio.TaskGroup() as tasks:
            for n in range(1, 5):
                if await asyncio.to_thread(sys.stdin.buffer.readline, 10) != f"GET {n}\n".encode():
                    raise ValueError("expected sequential GET")
                message = Message(code=Code.GET, uri=f"coap://127.0.0.1:{port}/test",
                                  transport_tuning=Reliable())
                observer.requests.append(message)
                # Submit independently. Only the library decides when to transmit.
                request = context.request(message)
                tasks.create_task(receipt(n, request.response))
            if await asyncio.to_thread(sys.stdin.buffer.readline, 10) != b"STOP\n":
                raise ValueError("expected STOP")
        if observer.manager._active_exchanges or observer.manager._backlogs:
            raise ValueError("exchange state retained")
    finally:
        context.log.removeHandler(observer)
        await context.shutdown()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["read", port] if port.isdecimal() and 0 < int(port) <= 65535:
            asyncio.run(run(int(port)))
        case _:
            raise SystemExit(2)
