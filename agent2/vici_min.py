import os
import socket
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))

import vici  # noqa: E402
from vici import exception as vici_exception  # noqa: E402

VICI_SOCKET = "/var/run/charon.vici"
TIMEOUT_S = 10
YES = "yes"
ESTABLISHED = "ESTABLISHED"
LIBRARY_ERRORS = (
    vici_exception.DeserializationException,
    vici_exception.SessionException,
    vici_exception.CommandException,
    vici_exception.EventUnknownException,
    struct.error,
    KeyError,
    ValueError,
)


class ViciError(Exception):
    pass


class Client:
    def __init__(self, path=VICI_SOCKET, timeout=TIMEOUT_S):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(path)
        except OSError:
            sock.close()
            raise
        self.sock = sock
        self.session = vici.Session(sock)

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def text(value):
    return value.decode() if isinstance(value, bytes) else value


def to_session(conn, sa):
    return {
        "unique_id": text(sa["uniqueid"]),
        "state": text(sa["state"]),
        "conn": text(conn),
        "local_id": text(sa["local-id"]),
        "remote_id": text(sa["remote-id"]),
        "initiator": text(sa.get("initiator", b"")) == YES,
        "established_s": int(text(sa.get("established", b"0"))),
        "peer_cert_not_after": None,
    }


def sessions(client):
    try:
        return [to_session(conn, sa) for msg in client.session.list_sas() for conn, sa in msg.items()]
    except LIBRARY_ERRORS as e:
        raise ViciError("list-sas: %s" % e)


def terminate(client, unique_id):
    try:
        for _ in client.session.terminate({"ike-id": unique_id, "force": YES}):
            pass
    except LIBRARY_ERRORS as e:
        raise ViciError("terminate %s failed: %s" % (unique_id, e))
