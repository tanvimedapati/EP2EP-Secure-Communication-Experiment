import json
import os
import threading


class TokenMap:
    def __init__(self, path):
        self.path = path
        self.stamp = None
        self.tokens = {}
        self.lock = threading.Lock()

    def get(self, token):
        st = os.stat(self.path)
        stamp = (st.st_mtime_ns, st.st_size)
        if stamp != self.stamp:
            with self.lock:
                if stamp != self.stamp:
                    with open(self.path) as f:
                        self.tokens = json.load(f)
                    self.stamp = stamp
        return self.tokens.get(token)
