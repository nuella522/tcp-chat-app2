"""Tests the browser (WebSocket) side and its bridge to raw TCP clients.
Run: python test_websocket.py   (starts its own server on TCP 5091 / web 8091)
"""
import base64, io, json, os, socket, struct, subprocess, sys, tempfile, time, urllib.request, wave

TCP_PORT, WEB_PORT = 5091, 8091
tmp = tempfile.TemporaryDirectory()
env = dict(os.environ, CHAT_PORT=str(TCP_PORT), WEB_PORT=str(WEB_PORT),
           DB_PATH=os.path.join(tmp.name, "test.sqlite3"))
srv = subprocess.Popen([sys.executable, "server.py"], env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)


class TcpClient:
    def __init__(self, name):
        self.s = socket.create_connection(("127.0.0.1", TCP_PORT)); self.s.settimeout(3); self.buf = b""
        self.send({"type": "register", "username": name, "password": "correct-horse-battery"})
        assert self.wait(lambda m: m["type"] == "registered")["type"] == "registered"
        self.send({"type": "login", "username": name, "password": "correct-horse-battery"})
        assert self.wait(lambda m: m["type"] == "login_ok")["type"] == "login_ok"
    def send(self, obj): self.s.sendall(json.dumps(obj).encode() + b"\n")
    def wait(self, pred):
        while True:
            while b"\n" in self.buf:
                line, _, self.buf = self.buf.partition(b"\n")
                m = json.loads(line)
                if pred(m): return m
            self.buf += self.s.recv(4096)


class WsClient:
    """Tiny WebSocket client (what a browser does for us)."""
    def __init__(self, origin=None):
        self.s = socket.create_connection(("127.0.0.1", WEB_PORT)); self.s.settimeout(3)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{WEB_PORT}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n")
        if origin: req += f"Origin: {origin}\r\n"
        self.s.sendall((req + "\r\n").encode())
        self.head = b""
        while b"\r\n\r\n" not in self.head:
            self.head += self.s.recv(1024)
        self.key = key
    def send(self, obj, masked=True):
        payload = json.dumps(obj).encode()
        n = len(payload)
        head = bytes([0x81, (0x80 if masked else 0) | (n if n < 126 else 126)]) + (struct.pack("!H", n) if n >= 126 else b"")
        if masked:
            mask = os.urandom(4)
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            self.s.sendall(head + mask + payload)
        else:
            self.s.sendall(head + payload)
    def recv_msg(self):
        b1, b2 = self.exact(2); n = b2 & 0x7F
        if n == 126: n = struct.unpack("!H", self.exact(2))[0]
        return json.loads(self.exact(n))
    def exact(self, n):
        out = b""
        while len(out) < n:
            c = self.s.recv(n - len(out))
            if not c: raise ConnectionError
            out += c
        return out
    def wait(self, pred):
        while True:
            m = self.recv_msg()
            if pred(m): return m


def make_test_wav():
    output = io.BytesIO()
    with wave.open(output, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(16000)
        wav.writeframes(b"\0\0" * 1600)
    return output.getvalue()


try:
    page = urllib.request.urlopen(f"http://127.0.0.1:{WEB_PORT}/").read().decode()
    assert "<title>Chat - private conversations</title>" in page
    assert "new WebSocket(" in page and "dm_call_start" in page
    assert 'id="login"' in page and 'id="create-group"' in page
    assert 'id="voice-button"' in page and 'id="conversation-search"' in page
    assert 'id="back-to-chats"' in page and 'id="call-button"' in page
    style = page.split("<style>", 1)[1].split("</style>", 1)[0]
    script = page.split("<script>", 1)[1].split("</script>", 1)[0]
    assert "async function startVoiceRecording" in script
    assert "function base64ToBlob" in script and "function base64ToBlob" not in style
    print("PASS web page served over HTTP")
    assert urllib.request.urlopen(f"http://127.0.0.1:{WEB_PORT}/health").read() == b"ok"
    print("PASS health check")

    w = WsClient()
    assert b"101 Switching Protocols" in w.head
    expected = base64.b64encode(__import__("hashlib").sha1((w.key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
    assert expected in w.head
    print("PASS WebSocket handshake (101, correct Sec-WebSocket-Accept)")

    w.send({"type": "register", "username": "webuser", "password": "correct-horse-battery"})
    assert w.wait(lambda m: m["type"] == "registered")["username"] == "webuser"
    w.send({"type": "login", "username": "webuser", "password": "correct-horse-battery"})
    assert w.wait(lambda m: m["type"] == "login_ok")["username"] == "webuser"
    t = TcpClient("tcpuser")
    print("PASS browser and TCP clients share one room")

    w.send({"type": "msg", "text": "hello from the browser"})
    assert t.wait(lambda m: m["type"] == "msg")["text"] == "hello from the browser"
    t.send({"type": "msg", "text": "hello from raw TCP"})
    assert w.wait(lambda m: m["type"] == "msg" and m["from"] == "tcpuser")["text"] == "hello from raw TCP"
    print("PASS messages flow both ways between WebSocket and TCP")

    w.send({"type": "group_create", "name": "Cross-client"})
    group = w.wait(lambda m: m["type"] == "group_created")
    w.send({"type": "group_add", "group_id": group["group_id"], "user": "tcpuser"})
    assert w.wait(lambda m: m["type"] == "group_updated")["action"] == "added"
    w.send({
        "type": "group_msg",
        "group_id": group["group_id"],
        "text": "group message from browser",
    })
    sent = w.wait(lambda m: m["type"] == "group_msg_sent")
    incoming = t.wait(lambda m: m["type"] == "group_msg")
    assert incoming["text"] == "group message from browser"
    t.send({"type": "ack", "message_id": incoming["message_id"]})
    assert w.wait(lambda m: m.get("type") == "delivery_update"
                  and m.get("message_id") == sent["message_id"])["status"] == "delivered"
    print("PASS group message delivery and receipt across WebSocket and TCP")

    audio = make_test_wav()
    w.send({
        "type": "voice_note",
        "to": "tcpuser",
        "audio_b64": base64.b64encode(audio).decode("ascii"),
    })
    voice_sent = w.wait(lambda m: m["type"] == "voice_note_sent")
    voice_received = t.wait(lambda m: m["type"] == "voice_note")
    assert base64.b64decode(voice_received["audio_b64"]) == audio
    t.send({"type": "ack", "message_id": voice_received["message_id"]})
    assert w.wait(lambda m: m.get("type") == "delivery_update"
                  and m.get("message_id") == voice_sent["message_id"])["status"] == "delivered"
    print("PASS WAV voice note delivery from WebSocket to TCP client")

    w.send({"type": "msg", "text": "x" * 300})          # frame longer than 125 bytes (extended length)
    assert len(t.wait(lambda m: m["type"] == "msg" and m["from"] == "webuser")["text"]) == 300
    print("PASS long WebSocket frame (extended length field)")

    bad = WsClient(origin="http://evil.example")
    assert b"403" in bad.head
    print("PASS foreign Origin rejected")

    u = WsClient(); u.send({"type": "msg", "text": "no join"}, masked=False)
    reply = u.recv_msg()
    assert reply["type"] == "error" and "masked" in reply["reason"], reply
    print("PASS unmasked client frame refused with an error")

    w.s.close()
    t.wait(lambda m: m.get("text") == "webuser left")
    print("PASS browser disconnect cleaned up")
    print("ALL TESTS PASSED")
finally:
    srv.kill()
    srv.wait()
    tmp.cleanup()
