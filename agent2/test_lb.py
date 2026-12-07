import argparse
import asyncio
import unittest

import lb

LOCALHOST = "127.0.0.1"
FREE_PORT = 0
DOWN_S = 5.0
BIG = 300000


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def backends(n):
    return [(LOCALHOST, 9000 + i) for i in range(n)]


class PoolTest(unittest.TestCase):
    def test_round_robin(self):
        p = lb.Pool(backends(3), DOWN_S, Clock())
        firsts = [p.order()[0] for _ in range(6)]
        self.assertEqual(firsts, backends(3) * 2)

    def test_every_backend_is_in_the_order(self):
        p = lb.Pool(backends(3), DOWN_S, Clock())
        self.assertEqual(sorted(p.order()), backends(3))

    def test_down_backend_goes_last(self):
        p = lb.Pool(backends(2), DOWN_S, Clock())
        p.mark_down(backends(2)[0])
        self.assertEqual([p.order()[0] for _ in range(4)], [backends(2)[1]] * 4)
        self.assertEqual(p.order()[-1], backends(2)[0])

    def test_down_backend_returns_after_the_down_time(self):
        clock = Clock()
        p = lb.Pool(backends(2), DOWN_S, clock)
        p.mark_down(backends(2)[0])
        clock.t += DOWN_S + 1
        self.assertTrue(p.up(backends(2)[0]))
        self.assertEqual({p.order()[0] for _ in range(4)}, set(backends(2)))

    def test_served_counts(self):
        p = lb.Pool(backends(2), DOWN_S, Clock())
        p.mark_served(backends(2)[1])
        p.mark_served(backends(2)[1])
        self.assertEqual(p.served[backends(2)[1]], 2)

    def test_single_backend(self):
        p = lb.Pool(backends(1), DOWN_S, Clock())
        self.assertEqual(p.order(), backends(1))


class ParseTest(unittest.TestCase):
    def test_host_and_port(self):
        self.assertEqual(lb.parse_backend("127.0.0.1:8446"), ("127.0.0.1", 8446))

    def test_bad_value(self):
        for bad in ("8446", "host:", ":80", "host:x"):
            with self.assertRaises(argparse.ArgumentTypeError):
                lb.parse_backend(bad)


async def tag_server(tag):
    async def handle(r, w):
        data = await r.read(lb.CHUNK)
        w.write(tag + b":" + data)
        await w.drain()
        w.close()
    srv = await asyncio.start_server(handle, LOCALHOST, FREE_PORT)
    return srv, (LOCALHOST, srv.sockets[0].getsockname()[1])


async def echo_server():
    async def handle(r, w):
        while True:
            data = await r.read(lb.CHUNK)
            if not data:
                break
            w.write(data)
            await w.drain()
        w.close()
    srv = await asyncio.start_server(handle, LOCALHOST, FREE_PORT)
    return srv, (LOCALHOST, srv.sockets[0].getsockname()[1])


async def start_lb(pool, logs):
    srv = await asyncio.start_server(lb.make_handler(pool, logs.append), LOCALHOST, FREE_PORT)
    return srv, srv.sockets[0].getsockname()[1]


async def ask(port, msg=b"hi"):
    r, w = await asyncio.open_connection(LOCALHOST, port)
    w.write(msg)
    await w.drain()
    out = await asyncio.wait_for(r.read(lb.CHUNK), 3)
    w.close()
    return out


class ProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers = []
        self.logs = []

    async def asyncTearDown(self):
        for s in self.servers:
            s.close()
            await s.wait_closed()

    async def pool(self, tags):
        bs = []
        for tag in tags:
            srv, addr = await tag_server(tag)
            self.servers.append(srv)
            bs.append((srv, addr))
        pool = lb.Pool([a for _, a in bs], DOWN_S)
        front, port = await start_lb(pool, self.logs)
        self.servers.append(front)
        return pool, bs, port

    async def test_traffic_is_shared(self):
        _, _, port = await self.pool([b"A", b"B"])
        got = {(await ask(port))[:1] for _ in range(6)}
        self.assertEqual(got, {b"A", b"B"})

    async def test_data_goes_through_unchanged(self):
        srv, addr = await echo_server()
        self.servers.append(srv)
        front, port = await start_lb(lb.Pool([addr], DOWN_S), self.logs)
        self.servers.append(front)
        r, w = await asyncio.open_connection(LOCALHOST, port)
        payload = bytes(range(256)) * (BIG // 256)
        w.write(payload)
        await w.drain()
        out = b""
        while len(out) < len(payload):
            out += await asyncio.wait_for(r.read(lb.CHUNK), 3)
        w.close()
        self.assertEqual(out, payload)

    async def test_a_dead_backend_is_skipped(self):
        _, bs, port = await self.pool([b"A", b"B"])
        bs[0][0].close()
        await bs[0][0].wait_closed()
        got = [(await ask(port))[:1] for _ in range(6)]
        self.assertEqual(set(got), {b"B"})

    async def test_every_request_succeeds_while_one_backend_is_dead(self):
        _, bs, port = await self.pool([b"A", b"B"])
        bs[1][0].close()
        await bs[1][0].wait_closed()
        for _ in range(10):
            self.assertEqual((await ask(port))[:2], b"A:")

    async def test_down_backend_is_logged_once(self):
        _, bs, port = await self.pool([b"A", b"B"])
        bs[0][0].close()
        await bs[0][0].wait_closed()
        for _ in range(6):
            await ask(port)
        self.assertEqual(len([x for x in self.logs if x["event"] == "backend_down"]), 1)

    async def test_backend_that_returns_is_used_again(self):
        pool, bs, port = await self.pool([b"A", b"B"])
        bs[0][0].close()
        await bs[0][0].wait_closed()
        await ask(port)
        host, p = bs[0][1]
        srv = await asyncio.start_server(lambda r, w: None, host, p)
        self.servers.append(srv)
        pool.down_until[bs[0][1]] = 0.0
        self.assertTrue(pool.up(bs[0][1]))

    async def test_no_backend_closes_the_client(self):
        pool, bs, port = await self.pool([b"A"])
        bs[0][0].close()
        await bs[0][0].wait_closed()
        r, w = await asyncio.open_connection(LOCALHOST, port)
        self.assertEqual(await asyncio.wait_for(r.read(10), 3), b"")
        w.close()
        self.assertIn("no_backend", [x["event"] for x in self.logs])

    async def test_served_counts_add_up(self):
        pool, _, port = await self.pool([b"A", b"B"])
        for _ in range(8):
            await ask(port)
        self.assertEqual(sum(pool.served.values()), 8)

    async def test_many_clients_at_once(self):
        _, _, port = await self.pool([b"A", b"B"])
        outs = await asyncio.gather(*[ask(port, b"x%d" % i) for i in range(40)])
        self.assertEqual(sorted(o[2:] for o in outs), sorted(b"x%d" % i for i in range(40)))


if __name__ == "__main__":
    unittest.main()
