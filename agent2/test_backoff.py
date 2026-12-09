import unittest

import backoff


class BackoffTest(unittest.TestCase):
    def test_first_failure_waits_about_the_base(self):
        self.assertEqual(backoff.wait_s(1, lambda: 1.0), backoff.BASE_S)

    def test_each_failure_doubles_the_ceiling(self):
        a, b = backoff.wait_s(2, lambda: 1.0), backoff.wait_s(3, lambda: 1.0)
        self.assertEqual((a, b), (backoff.BASE_S * 2, backoff.BASE_S * 4))

    def test_wait_never_passes_the_cap(self):
        self.assertEqual(backoff.wait_s(1000, lambda: 1.0), backoff.MAX_S)

    def test_jitter_keeps_a_floor(self):
        self.assertEqual(backoff.wait_s(1, lambda: 0.0), backoff.BASE_S * (1 - backoff.JITTER))

    def test_jitter_spreads_endpoints_apart(self):
        waits = {backoff.wait_s(5, lambda r=r / 100: r) for r in range(101)}
        self.assertEqual(len(waits), 101)

    def test_huge_failure_counts_do_not_overflow(self):
        self.assertEqual(backoff.wait_s(10 ** 9, lambda: 1.0), backoff.MAX_S)


if __name__ == "__main__":
    unittest.main()
