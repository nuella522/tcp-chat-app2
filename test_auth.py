"""Authentication and TCP framing tests. Run with: python test_auth.py"""
import base64
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import wave


class WireClient:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.sock.settimeout(5)
        self.buffer = b""

    def send_bytes(self, data):
        self.sock.sendall(data)

    def send(self, message):
        self.send_bytes(json.dumps(message).encode("utf-8") + b"\n")

    def wait(self, predicate):
        while True:
            while b"\n" in self.buffer:
                line, _, self.buffer = self.buffer.partition(b"\n")
                message = json.loads(line.decode("utf-8"))
                if predicate(message):
                    return message
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("server closed the connection")
            self.buffer += chunk

    def close(self):
        self.sock.close()


def make_test_wav():
    output = io.BytesIO()
    with wave.open(output, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(16000)
        wav.writeframes(b"\0\0" * 1600)
    return output.getvalue()


class AuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        cls.port = probe.getsockname()[1]
        probe.close()
        cls.temp_dir = tempfile.TemporaryDirectory()
        env = dict(
            os.environ,
            CHAT_HOST="127.0.0.1",
            CHAT_PORT=str(cls.port),
            WEB_PORT="0",
            DB_PATH=os.path.join(cls.temp_dir.name, "test.sqlite3"),
        )
        cls.server = subprocess.Popen(
            [sys.executable, "server.py"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if cls.server.poll() is not None:
                raise RuntimeError("chat server exited during test startup")
            try:
                probe = socket.create_connection(("127.0.0.1", cls.port), timeout=0.2)
                probe.close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("chat server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.wait(timeout=5)
        cls.temp_dir.cleanup()

    def setUp(self):
        self.clients = []

    def tearDown(self):
        for client in self.clients:
            client.close()

    def connect(self):
        client = WireClient(self.port)
        self.clients.append(client)
        return client

    def create_account(self, client, username, password="correct-horse-battery"):
        client.send({"type": "register", "username": username, "password": password})
        return client.wait(lambda message: message.get("type") == "registered"
                           or message.get("type") == "error")

    def login(self, client, username, password="correct-horse-battery"):
        client.send({"type": "login", "username": username, "password": password})
        return client.wait(lambda message: message.get("type") in ("login_ok", "error"))

    def test_duplicate_registration_is_rejected_case_insensitively(self):
        client = self.connect()
        self.assertEqual(self.create_account(client, "DupeUser")["type"], "registered")
        result = self.create_account(client, "dupeuser")
        self.assertEqual(result.get("code"), "username_taken")

    def test_wrong_password_is_rejected(self):
        client = self.connect()
        self.assertEqual(self.create_account(client, "WrongUser")["type"], "registered")
        result = self.login(client, "WrongUser", "wrong-password-value")
        self.assertEqual(result.get("code"), "invalid_credentials")

    def test_session_can_resume_and_logout_revokes_token(self):
        first = self.connect()
        self.assertEqual(self.create_account(first, "SessionUser")["type"], "registered")
        login = self.login(first, "SessionUser")
        self.assertEqual(login["type"], "login_ok")
        self.assertTrue(login["token"])
        first.close()

        resumed = self.connect()
        resumed.send({"type": "resume", "token": login["token"]})
        self.assertEqual(
            resumed.wait(lambda message: message.get("type") == "session_ok")["username"],
            "SessionUser",
        )
        resumed.send({"type": "logout"})
        self.assertEqual(
            resumed.wait(lambda message: message.get("type") == "logged_out")["type"],
            "logged_out",
        )

        after_logout = self.connect()
        after_logout.send({"type": "resume", "token": login["token"]})
        result = after_logout.wait(lambda message: message.get("type") == "error")
        self.assertEqual(result.get("code"), "invalid_session")

    def test_login_rate_limit_blocks_correct_password_after_failures(self):
        client = self.connect()
        self.assertEqual(self.create_account(client, "LimitUser")["type"], "registered")
        for _ in range(5):
            result = self.login(client, "LimitUser", "wrong-password-value")
        self.assertEqual(result.get("code"), "login_limited")
        result = self.login(client, "LimitUser")
        self.assertEqual(result.get("code"), "login_limited")

    def test_messages_require_authentication(self):
        client = self.connect()
        client.send({"type": "msg", "text": "should not be delivered"})
        result = client.wait(lambda message: message.get("type") == "error")
        self.assertEqual(result.get("code"), "authentication_required")

    def test_offline_dm_is_delivered_acknowledged_and_in_history(self):
        sender, recipient = self.connect(), self.connect()
        for client, username in ((sender, "MessageAlice"), (recipient, "MessageBob")):
            self.assertEqual(self.create_account(client, username)["type"], "registered")
            self.assertEqual(self.login(client, username)["type"], "login_ok")

        recipient.send({"type": "logout"})
        recipient.wait(lambda message: message.get("type") == "logged_out")

        sender.send({
            "type": "dm",
            "to": "MessageBob",
            "text": "stored while recipient was offline",
        })
        sent = sender.wait(lambda message: message.get("type") == "dm_sent")
        self.assertEqual(sent["status"], "sent")

        recipient.send({
            "type": "login",
            "username": "MessageBob",
            "password": "correct-horse-battery",
        })
        self.assertEqual(
            recipient.wait(lambda message: message.get("type") == "login_ok")["username"],
            "MessageBob",
        )
        incoming = recipient.wait(lambda message: message.get("type") == "dm")
        self.assertEqual(incoming["text"], "stored while recipient was offline")
        self.assertEqual(incoming["message_id"], sent["message_id"])

        recipient.send({"type": "ack", "message_id": incoming["message_id"]})
        update = sender.wait(
            lambda message: message.get("type") == "delivery_update"
            and message.get("message_id") == incoming["message_id"]
        )
        self.assertEqual(update["status"], "delivered")

        sender.send({"type": "history", "user": "MessageBob"})
        history = sender.wait(lambda message: message.get("type") == "history")
        self.assertEqual(history["messages"][0]["text"], "stored while recipient was offline")
        self.assertEqual(history["messages"][0]["status"], "delivered")

        sender.send({"type": "conversations"})
        conversations = sender.wait(lambda message: message.get("type") == "conversations")
        self.assertEqual(conversations["conversations"][0]["username"], "MessageBob")

    def test_group_admin_membership_send_and_history_authorization(self):
        admin, member, outsider = self.connect(), self.connect(), self.connect()
        for client, username in (
            (admin, "GroupAdmin"),
            (member, "GroupMember"),
            (outsider, "GroupOutsider"),
        ):
            self.assertEqual(self.create_account(client, username)["type"], "registered")
            self.assertEqual(self.login(client, username)["type"], "login_ok")

        admin.send({"type": "group_create", "name": "Assessment Group"})
        group = admin.wait(lambda message: message.get("type") == "group_created")
        group_id = group["group_id"]

        outsider.send({"type": "history", "group_id": group_id})
        denied = outsider.wait(lambda message: message.get("type") == "error")
        self.assertEqual(denied.get("code"), "forbidden")
        outsider.send({
            "type": "group_msg",
            "group_id": group_id,
            "text": "not allowed",
        })
        denied = outsider.wait(lambda message: message.get("type") == "error")
        self.assertEqual(denied.get("code"), "forbidden")

        member.send({
            "type": "group_add",
            "group_id": group_id,
            "user": "GroupOutsider",
        })
        denied = member.wait(lambda message: message.get("type") == "error")
        self.assertEqual(denied.get("code"), "forbidden")

        admin.send({"type": "group_add", "group_id": group_id, "user": "GroupMember"})
        self.assertEqual(
            admin.wait(lambda message: message.get("type") == "group_updated")["action"],
            "added",
        )
        admin.send({
            "type": "group_msg",
            "group_id": group_id,
            "text": "members only",
        })
        sent = admin.wait(lambda message: message.get("type") == "group_msg_sent")
        incoming = member.wait(lambda message: message.get("type") == "group_msg")
        self.assertEqual(incoming["text"], "members only")
        member.send({"type": "ack", "message_id": incoming["message_id"]})
        update = admin.wait(
            lambda message: message.get("type") == "delivery_update"
            and message.get("message_id") == sent["message_id"]
        )
        self.assertEqual(update["status"], "delivered")

        audio = make_test_wav()
        admin.send({
            "type": "voice_note",
            "group_id": group_id,
            "audio_b64": base64.b64encode(audio).decode("ascii"),
        })
        voice_sent = admin.wait(lambda message: message.get("type") == "voice_note_sent")
        voice_received = member.wait(lambda message: message.get("type") == "voice_note")
        self.assertEqual(base64.b64decode(voice_received["audio_b64"]), audio)
        member.send({"type": "ack", "message_id": voice_received["message_id"]})
        admin.wait(
            lambda message: message.get("type") == "delivery_update"
            and message.get("message_id") == voice_sent["message_id"]
        )

        member.send({"type": "history", "group_id": group_id})
        history = member.wait(lambda message: message.get("type") == "history")
        self.assertEqual(history["messages"][0]["text"], "members only")
        self.assertEqual(history["messages"][1]["kind"], "voice")

        admin.send({
            "type": "group_remove",
            "group_id": group_id,
            "user": "GroupMember",
        })
        self.assertEqual(
            admin.wait(lambda message: message.get("type") == "group_updated")["action"],
            "removed",
        )
        member.send({"type": "history", "group_id": group_id})
        denied = member.wait(lambda message: message.get("type") == "error")
        self.assertEqual(denied.get("code"), "forbidden")

    def test_voice_note_offline_delivery_history_and_access_control(self):
        sender, recipient, outsider = self.connect(), self.connect(), self.connect()
        for client, username in (
            (sender, "VoiceAlice"),
            (recipient, "VoiceBob"),
            (outsider, "VoiceOther"),
        ):
            self.assertEqual(self.create_account(client, username)["type"], "registered")
            self.assertEqual(self.login(client, username)["type"], "login_ok")
        audio = make_test_wav()

        recipient.send({"type": "logout"})
        recipient.wait(lambda message: message.get("type") == "logged_out")
        sender.send({
            "type": "voice_note",
            "to": "VoiceBob",
            "audio_b64": base64.b64encode(audio).decode("ascii"),
        })
        sent = sender.wait(lambda message: message.get("type") == "voice_note_sent")
        recipient.send({
            "type": "login",
            "username": "VoiceBob",
            "password": "correct-horse-battery",
        })
        recipient.wait(lambda message: message.get("type") == "login_ok")
        received = recipient.wait(lambda message: message.get("type") == "voice_note")
        self.assertEqual(received["kind"], "voice")
        self.assertEqual(base64.b64decode(received["audio_b64"]), audio)

        recipient.send({"type": "ack", "message_id": sent["message_id"]})
        sender.wait(lambda message: message.get("type") == "delivery_update")
        sender.send({"type": "history", "user": "VoiceBob"})
        history = sender.wait(lambda message: message.get("type") == "history")
        voice = history["messages"][0]
        self.assertEqual(voice["kind"], "voice")

        outsider.send({"type": "voice_get", "message_id": sent["message_id"]})
        denied = outsider.wait(lambda message: message.get("type") == "error")
        self.assertEqual(denied.get("code"), "forbidden")
        recipient.send({"type": "voice_get", "message_id": sent["message_id"]})
        data = recipient.wait(lambda message: message.get("type") == "voice_data")
        self.assertEqual(base64.b64decode(data["audio_b64"]), audio)

    def test_split_and_combined_tcp_messages(self):
        sender, receiver = self.connect(), self.connect()
        for client, username in ((sender, "FrameSend"), (receiver, "FrameRecv")):
            self.assertEqual(self.create_account(client, username)["type"], "registered")
            self.assertEqual(self.login(client, username)["type"], "login_ok")

        payload = json.dumps({
            "type": "msg",
            "from": "Imposter",
            "text": "split-message",
        }).encode() + b"\n"
        sender.send_bytes(payload[:7])
        sender.send_bytes(payload[7:])
        received = receiver.wait(lambda message: message.get("type") == "msg")
        self.assertEqual(received["text"], "split-message")
        self.assertEqual(received["from"], "FrameSend")

        combined = b"".join(
            json.dumps({"type": "msg", "text": text}).encode() + b"\n"
            for text in ("combined-one", "combined-two")
        )
        sender.send_bytes(combined)
        first = receiver.wait(lambda message: message.get("text") == "combined-one")
        second = receiver.wait(lambda message: message.get("text") == "combined-two")
        self.assertEqual((first["text"], second["text"]), ("combined-one", "combined-two"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
