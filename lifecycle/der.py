import base64
import calendar
import time

TAG_SEQ = 0x30
TAG_SET = 0x31
TAG_OID = 0x06
TAG_UTC = 0x17
TAG_GEN = 0x18
TAG_VER = 0xA0
OID_CN = bytes([0x55, 0x04, 0x03])
LONG_FORM = 0x80
YEAR_PIVOT = 50
UTC_LEN = 13
GEN_LEN = 15
ISO = "%Y-%m-%dT%H:%M:%SZ"
DAY_SECS = 86400


def read(buf, pos):
    tag = buf[pos]
    n = buf[pos + 1]
    pos += 2
    if n & LONG_FORM:
        cnt = n & ~LONG_FORM
        n = int.from_bytes(buf[pos:pos + cnt], "big")
        pos += cnt
    return tag, pos, pos + n


def children(buf, start, end):
    out = []
    while start < end:
        tag, a, b = read(buf, start)
        out.append((tag, a, b))
        start = b
    return out


def parse_time(tag, raw):
    txt = raw.decode()
    if tag == TAG_UTC and len(txt) == UTC_LEN:
        yy = int(txt[:2])
        txt = ("19" if yy >= YEAR_PIVOT else "20") + txt
    if len(txt) != GEN_LEN:
        raise ValueError("bad time")
    t = time.strptime(txt, "%Y%m%d%H%M%SZ")
    return calendar.timegm(t)


def common_name(buf, a, b):
    for _, ra, rb in children(buf, a, b):
        for _, sa, sb in children(buf, ra, rb):
            kids = children(buf, sa, sb)
            if len(kids) == 2 and kids[0][0] == TAG_OID and buf[kids[0][1]:kids[0][2]] == OID_CN:
                return buf[kids[1][1]:kids[1][2]].decode()
    return None


def info(der):
    _, ca, cb = read(der, 0)
    kids = children(der, ca, cb)
    _, ta, tb = kids[0]
    tbs = children(der, ta, tb)
    i = 1 if tbs[0][0] == TAG_VER else 0
    validity = tbs[i + 3]
    subject = tbs[i + 4]
    t1, t2 = children(der, validity[1], validity[2])
    return {
        "cn": common_name(der, subject[1], subject[2]),
        "not_before": time.strftime(ISO, time.gmtime(parse_time(t1[0], der[t1[1]:t1[2]]))),
        "not_before_ts": parse_time(t1[0], der[t1[1]:t1[2]]),
        "not_after_ts": parse_time(t2[0], der[t2[1]:t2[2]]),
    }


def from_pem(text):
    body = "".join(l for l in text.splitlines() if l and not l.startswith("-----"))
    return base64.b64decode(body)


def days_left(not_after_ts, now):
    return int((not_after_ts - now) // DAY_SECS)
