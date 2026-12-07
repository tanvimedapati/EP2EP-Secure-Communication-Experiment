import socket
import struct

VICI_SOCKET = "/var/run/charon.vici"
TIMEOUT_S = 10
LEN_FMT = "!I"
LEN_SIZE = 4
NAME_MAX = 255
VALUE_MAX = 65535

CMD_REQUEST = 0
CMD_RESPONSE = 1
CMD_UNKNOWN = 2
EVENT_REGISTER = 3
EVENT_UNREGISTER = 4
EVENT_CONFIRM = 5
EVENT_UNKNOWN = 6
EVENT = 7

SECTION_START = 1
SECTION_END = 2
KEY_VALUE = 3
LIST_START = 4
LIST_ITEM = 5
LIST_END = 6

LIST_SAS = "list-sas"
LIST_SA_EVENT = "list-sa"
TERMINATE = "terminate"
YES = "yes"
ESTABLISHED = "ESTABLISHED"


class ViciError(Exception):
    pass


def name_bytes(name):
    raw = name.encode()
    if len(raw) > NAME_MAX:
        raise ViciError("name too long")
    return bytes([len(raw)]) + raw


def value_bytes(value):
    raw = str(value).encode()
    if len(raw) > VALUE_MAX:
        raise ViciError("value too long")
    return struct.pack("!H", len(raw)) + raw


def encode(msg):
    out = b""
    for key, val in msg.items():
        if isinstance(val, dict):
            out += bytes([SECTION_START]) + name_bytes(key) + encode(val) + bytes([SECTION_END])
        elif isinstance(val, list):
            out += bytes([LIST_START]) + name_bytes(key)
            for item in val:
                out += bytes([LIST_ITEM]) + value_bytes(item)
            out += bytes([LIST_END])
        else:
            out += bytes([KEY_VALUE]) + name_bytes(key) + value_bytes(val)
    return out


def take_name(buf, pos):
    n = buf[pos]
    end = pos + 1 + n
    if end > len(buf):
        raise IndexError("name past the end")
    return buf[pos + 1:end].decode(), end


def take_value(buf, pos):
    (n,) = struct.unpack_from("!H", buf, pos)
    end = pos + 2 + n
    if end > len(buf):
        raise IndexError("value past the end")
    return buf[pos + 2:end].decode(), end


def decode(buf):
    stack = [{}]
    keys = []
    lists = []
    pos = 0
    try:
        while pos < len(buf):
            kind = buf[pos]
            pos += 1
            if kind == SECTION_START:
                name, pos = take_name(buf, pos)
                keys.append(name)
                stack.append({})
            elif kind == SECTION_END:
                done = stack.pop()
                stack[-1][keys.pop()] = done
            elif kind == KEY_VALUE:
                name, pos = take_name(buf, pos)
                val, pos = take_value(buf, pos)
                stack[-1][name] = val
            elif kind == LIST_START:
                name, pos = take_name(buf, pos)
                lists.append((name, []))
            elif kind == LIST_ITEM:
                val, pos = take_value(buf, pos)
                lists[-1][1].append(val)
            elif kind == LIST_END:
                name, items = lists.pop()
                stack[-1][name] = items
            else:
                raise ViciError("unknown element %d" % kind)
    except (IndexError, struct.error):
        raise ViciError("truncated message")
    if len(stack) != 1 or lists:
        raise ViciError("unbalanced message")
    return stack[0]


def packet(kind, name, msg):
    body = bytes([kind])
    if name is not None:
        body += name_bytes(name)
    if msg is not None:
        body += encode(msg)
    return struct.pack(LEN_FMT, len(body)) + body


def read_exact(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ViciError("connection closed")
        out += chunk
    return out


def read_packet(sock):
    (n,) = struct.unpack(LEN_FMT, read_exact(sock, LEN_SIZE))
    body = read_exact(sock, n)
    return body[0], body[1:]
