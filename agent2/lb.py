import argparse
import asyncio
import json
import sys
import time

DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
CONNECT_TIMEOUT_S = 3.0
DOWN_S = 5.0
CHUNK = 65536
STATS_S = 10.0
LISTEN_PORT = 8444
LOCALHOST = "127.0.0.1"
DEFAULT_BIND = "0.0.0.0"


class Pool:
    def __init__(self, backends, down_s=DOWN_S, clock=time.monotonic):
        self.backends = list(backends)
        self.down_s = down_s
        self.clock = clock
        self.down_until = {b: 0.0 for b in self.backends}
        self.next = 0
        self.served = {b: 0 for b in self.backends}

    def up(self, backend):
        return self.clock() >= self.down_until[backend]

    def order(self):
        n = len(self.backends)
        start = self.next % n
        self.next += 1
        ring = [self.backends[(start + i) % n] for i in range(n)]
        live = [b for b in ring if self.up(b)]
        return live + [b for b in ring if b not in live]

    def mark_down(self, backend):
        self.down_until[backend] = self.clock() + self.down_s

    def mark_served(self, backend):
        self.served[backend] += 1


async def pump(reader, writer):
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def connect(pool, log):
    for backend in pool.order():
        try:
            pair = await asyncio.wait_for(asyncio.open_connection(*backend), CONNECT_TIMEOUT_S)
        except (OSError, asyncio.TimeoutError):
            if pool.up(backend):
                log({"event": "backend_down", "backend": "%s:%d" % backend})
            pool.mark_down(backend)
            continue
        pool.mark_served(backend)
        return pair
    return None


def make_handler(pool, log):
    async def handle(client_r, client_w):
        pair = await connect(pool, log)
        if pair is None:
            log({"event": "no_backend"})
            client_w.close()
            return
        back_r, back_w = pair
        await asyncio.gather(pump(client_r, back_w), pump(back_r, client_w))
    return handle


async def stats_loop(pool, log, every_s):
    while True:
        await asyncio.sleep(every_s)
        log({"event": "stats", "served": {"%s:%d" % b: n for b, n in pool.served.items()},
             "down": ["%s:%d" % b for b in pool.backends if not pool.up(b)]})


def log_line(rec):
    print(json.dumps({"ts": time.strftime(DATE_ISO, time.gmtime()), **rec}, separators=(",", ":")), flush=True)


async def serve(bind, port, backends, log=log_line, down_s=DOWN_S, stats_s=STATS_S):
    pool = Pool(backends, down_s)
    server = await asyncio.start_server(make_handler(pool, log), bind, port)
    log({"event": "listening", "port": port, "backends": ["%s:%d" % b for b in backends]})
    asyncio.get_running_loop().create_task(stats_loop(pool, log, stats_s))
    async with server:
        await server.serve_forever()


def parse_backend(text):
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise argparse.ArgumentTypeError("backend must look like host:port")
    return host, int(port)


def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("--bind", default=DEFAULT_BIND)
    a.add_argument("--port", type=int, default=LISTEN_PORT)
    a.add_argument("--backend", action="append", type=parse_backend, required=True)
    o = a.parse_args(argv)
    asyncio.run(serve(o.bind, o.port, o.backend))


if __name__ == "__main__":
    sys.exit(main())
