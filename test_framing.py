"""Automated tests: split/combined messages, malformed input, 3 clients, abrupt close + rejoin.
Run: python test_framing.py   (starts its own server on port 5055)
"""
import json, os, socket, struct, subprocess, sys, tempfile, time

PORT = 5055
tmp = tempfile.TemporaryDirectory()
env = dict(os.environ, CHAT_PORT=str(PORT), DB_PATH=os.path.join(tmp.name, "test.sqlite3"))
srv = subprocess.Popen([sys.executable, "server.py"], env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)


class C:
    def __init__(self, name, register=True):
        self.s = socket.create_connection(("127.0.0.1", PORT)); self.s.settimeout(3)
        self.buf = b""
        if register:
            self.send({"type": "register", "username": name, "password": "correct-horse-battery"})
            result = self.wait(lambda m: m["type"] in ("registered", "error"))
        else:
            result = {"type": "registered"}
        if result["type"] == "registered":
            self.send({"type": "login", "username": name, "password": "correct-horse-battery"})
            result = self.wait(lambda m: m["type"] in ("login_ok", "error"))
        self.initial = result

    def send(self, obj):
        self.s.sendall(json.dumps(obj).encode() + b"\n")

    def wait(self, pred):
        """Read framed messages until one satisfies pred."""
        while True:
            while b"\n" in self.buf:
                line, _, self.buf = self.buf.partition(b"\n")
                m = json.loads(line)
                if pred(m): return m
            self.buf += self.s.recv(4096)

try:
    a, b, c = C("alice"), C("bob"), C("carol")
    for x in (a, b, c): assert x.initial["type"] == "login_ok"
    print("PASS 3 simultaneous clients joined")

    payload = json.dumps({"type": "msg", "text": "split-hello"}).encode() + b"\n"
    for i in range(0, len(payload), 5):
        a.s.sendall(payload[i:i+5]); time.sleep(0.05)
    assert b.wait(lambda m: m["type"] == "msg")["text"] == "split-hello"
    print("PASS split message reassembled")

    a.s.sendall(b"".join(json.dumps({"type": "msg", "text": t}).encode() + b"\n" for t in ("one", "two")))
    assert c.wait(lambda m: m.get("text") == "one") and c.wait(lambda m: m.get("text") == "two")
    print("PASS combined messages separated")

    a.s.sendall(b"this is not json\n")
    a.wait(lambda m: m["type"] == "error")
    a.s.sendall(json.dumps({"type": "msg", "text": "still alive"}).encode() + b"\n")
    assert b.wait(lambda m: m.get("text") == "still alive")
    print("PASS malformed input handled, server still running")

    d = C("alice"); assert d.initial["type"] == "error"; d.s.close()
    print("PASS duplicate username rejected")

    b.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    b.s.close()   # abrupt close -> RST
    c.wait(lambda m: m.get("text") == "bob left")
    b2 = C("bob", register=False); assert b2.initial["type"] == "login_ok"
    print("PASS abrupt disconnect cleaned up, bob reconnected")
    print("ALL TESTS PASSED")
finally:
    srv.kill()
    srv.wait()
    tmp.cleanup()
