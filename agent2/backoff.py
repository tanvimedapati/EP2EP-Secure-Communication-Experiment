import random

BASE_S = 10
MAX_S = 600
FACTOR = 2
JITTER = 0.5
EXPONENT_CAP = 16


def wait_s(failures, rand=random.random):
    ceiling = min(MAX_S, BASE_S * FACTOR ** min(failures - 1, EXPONENT_CAP))
    return ceiling * (1 - JITTER + JITTER * rand())
