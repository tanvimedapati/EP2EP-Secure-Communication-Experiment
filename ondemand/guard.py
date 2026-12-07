import ipaddress
import subprocess

NFT = "nft"
FAMILY = "inet"
TABLE = "onedome_od"
SET = "peers"
PROTECTED = "protected"
SETS = (SET, PROTECTED)
LOG_GROUP = 1
LOG_RATE = "20/second"
LOG_SNAPLEN = 64
IKE_PORTS = "{ 500, 4500 }"
HOOK_PRIORITY = "filter - 10"
CMD_TIMEOUT_S = 10
IPV4 = 4


class GuardError(Exception):
    pass


def match_for(proto):
    return "meta l4proto %s " % proto if proto else ""


def log_rule(name, match):
    return "        ip daddr @%s %srt ipsec missing limit rate %s log group %d snaplen %d\n" % (
        name, match, LOG_RATE, LOG_GROUP, LOG_SNAPLEN)


def output_rules(name, match):
    return """        ip daddr @%(n)s udp dport %(ike)s accept
        ip daddr @%(n)s udp sport %(ike)s accept
        ip daddr @%(n)s meta l4proto esp accept
%(log)s        ip daddr @%(n)s %(m)srt ipsec missing counter drop comment "fail-closed"
""" % {"n": name, "ike": IKE_PORTS, "m": match, "log": log_rule(name, match)}


def input_rules(name, match):
    return """        ip saddr @%(n)s udp sport %(ike)s accept
        ip saddr @%(n)s udp dport %(ike)s accept
        ip saddr @%(n)s meta l4proto esp accept
        ip saddr @%(n)s %(m)smeta ipsec missing counter drop comment "fail-closed"
""" % {"n": name, "ike": IKE_PORTS, "m": match}


def ruleset(proto):
    match = match_for(proto)
    return """table %(f)s %(t)s {
    set %(s)s {
        type ipv4_addr
    }
    set %(g)s {
        type ipv4_addr
        flags interval
    }
    chain output {
        type filter hook output priority %(p)s; policy accept;
%(out)s    }
    chain input {
        type filter hook input priority %(p)s; policy accept;
%(inn)s    }
}
""" % {"f": FAMILY, "t": TABLE, "s": SET, "g": PROTECTED, "p": HOOK_PRIORITY,
       "out": "".join(output_rules(name, match) for name in SETS),
       "inn": "".join(input_rules(name, match) for name in SETS)}


def run(cmd, data=None):
    return subprocess.run(cmd, input=data, capture_output=True, timeout=CMD_TIMEOUT_S)


def fail(result, what):
    tail = result.stderr.decode(errors="replace").strip().splitlines()
    raise GuardError("%s: %s" % (what, tail[-1] if tail else "nft failed"))


def ensure(proto, run=run):
    if run([NFT, "list", "table", FAMILY, TABLE]).returncode == 0:
        return False
    result = run([NFT, "-f", "-"], ruleset(proto).encode())
    if result.returncode:
        fail(result, "load firewall")
    return True


def protect(addr, run=run):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        raise GuardError("not an address: %s" % addr)
    if ip.version != IPV4:
        raise GuardError("IPv6 peers are not supported yet")
    result = run([NFT, "add", "element", FAMILY, TABLE, SET, "{ %s }" % ip])
    if result.returncode:
        fail(result, "protect %s" % ip)


def parse_nets(prefixes):
    nets = []
    for text in prefixes:
        if not isinstance(text, str):
            raise GuardError("not a network: %r" % (text,))
        try:
            net = ipaddress.ip_network(text, strict=True)
        except ValueError:
            raise GuardError("not a network: %s" % text)
        if net.version != IPV4:
            raise GuardError("IPv6 networks are not supported yet")
        nets.append(net)
    return list(ipaddress.collapse_addresses(nets))


def protected_script(nets):
    lines = ["flush set %s %s %s" % (FAMILY, TABLE, PROTECTED)]
    if nets:
        lines.append("add element %s %s %s { %s }" % (FAMILY, TABLE, PROTECTED, ", ".join(str(n) for n in nets)))
    return "\n".join(lines) + "\n"


def set_protected(prefixes, run=run):
    nets = parse_nets(prefixes)
    result = run([NFT, "-f", "-"], protected_script(nets).encode())
    if result.returncode:
        fail(result, "set protected networks")
    return nets
