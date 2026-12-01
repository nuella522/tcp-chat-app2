"""Tests LiveKit room authorization and short-lived call tokens."""
import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeLiveKitHandler(BaseHTTPRequestHandler):
    requests = []
    requests_lock = threading.Lock()

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with self.requests_lock:
            self.requests.append({
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "body": body,
            })
        response_body = {"name": body["name"]} if "name" in body else {}
        response = json.dumps(response_body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format_string, *args):
        pass


class WireClient:
    def __init__(self, port, username):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.sock.settimeout(5)
        self.buf = b""
        password = "correct-horse-battery"
        self.send({"type": "register", "username": username, "password": password})
        assert self.wait("registered")["username"] == username
        self.send({"type": "login", "username": username, "password": password})
        assert self.wait("login_ok")["username"] == username

    def send(self, message):
        self.sock.sendall(json.dumps(message).encode("utf-8") + b"\n")

    def wait(self, message_type):
        while True:
            while b"\n" in self.buf:
                line, _, self.buf = self.buf.partition(b"\n")
                message = json.loads(line.decode("utf-8"))
                if message.get("type") == message_type:
                    return message
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("server closed the connection")
            self.buf += chunk

    def close(self):
        self.sock.close()


class CallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        FakeLiveKitHandler.requests = []
        cls.livekit = ThreadingHTTPServer(("127.0.0.1", 0), FakeLiveKitHandler)
        cls.livekit_thread = threading.Thread(target=cls.livekit.serve_forever, daemon=True)
        cls.livekit_thread.start()
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        cls.chat_port = probe.getsockname()[1]
        probe.close()
        cls.temp_dir = tempfile.TemporaryDirectory()
        env = dict(
            os.environ,
            CHAT_HOST="127.0.0.1",
            CHAT_PORT=str(cls.chat_port),
            WEB_PORT="0",
            DB_PATH=os.path.join(cls.temp_dir.name, "calls.sqlite3"),
            LIVEKIT_URL=f"ws://127.0.0.1:{cls.livekit.server_port}",
            LIVEKIT_API_KEY="assessment-api-key",
            LIVEKIT_API_SECRET="assessment-secret-not-used-outside-tests",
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
                raise RuntimeError("chat server exited during call test startup")
            try:
                probe = socket.create_connection(("127.0.0.1", cls.chat_port), timeout=0.2)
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
        cls.livekit.shutdown()
        cls.livekit.server_close()
        cls.livekit_thread.join(timeout=5)
        cls.temp_dir.cleanup()

    def setUp(self):
        self.clients = []
        FakeLiveKitHandler.requests = []

    def tearDown(self):
        for client in self.clients:
            client.close()

    def connect(self, username):
        client = WireClient(self.chat_port, username)
        self.clients.append(client)
        return client

    def test_browser_style_direct_calls_are_two_participant_only(self):
        caller = self.connect("DirectCaller")
        callee = self.connect("DirectCallee")
        outsider = self.connect("DirectOutsider")
        offline = self.connect("DirectOffline")
        offline.close()

        caller.send({"type": "dm_call_start", "peer": "MissingPerson"})
        self.assertEqual(caller.wait("error")["code"], "user_not_found")
        caller.send({"type": "dm_call_start", "peer": "DirectOffline"})
        self.assertEqual(caller.wait("error")["code"], "recipient_offline")
        caller.send({"type": "dm_call_start", "peer": "DirectCaller"})
        self.assertEqual(caller.wait("error")["code"], "invalid_peer")

        caller.send({"type": "dm_call_start", "peer": "DirectCallee"})
        caller_call = caller.wait("call_token")
        invite = callee.wait("call_invite")
        self.assertEqual(invite["kind"], "dm")
        self.assertEqual(invite["peer"], "DirectCaller")
        self.assertEqual(caller_call["participant_limit"], 2)

        outsider.send({
            "type": "dm_call_accept",
            "peer": "DirectCaller",
            "call_id": invite["call_id"],
        })
        self.assertEqual(outsider.wait("error")["code"], "no_active_call")

        callee.send({
            "type": "dm_call_accept",
            "peer": "DirectCaller",
            "call_id": invite["call_id"],
        })
        callee_call = callee.wait("call_token")
        self.assertEqual(callee_call["room"], caller_call["room"])

        callee.send({
            "type": "dm_call_leave",
            "peer": "DirectCaller",
            "call_id": callee_call["call_id"],
        })
        callee.wait("call_left")
        caller.wait("call_ended")

        caller.send({"type": "dm_call_start", "peer": "DirectCallee"})
        declined_call = caller.wait("call_token")
        invite = callee.wait("call_invite")
        callee.send({
            "type": "dm_call_decline",
            "peer": "DirectCaller",
            "call_id": invite["call_id"],
        })
        callee.wait("call_declined")
        caller.wait("call_declined")
        caller.send({"type": "dm_call_start", "peer": "DirectCallee"})
        retry_call = caller.wait("call_token")
        invite = callee.wait("call_invite")
        self.assertNotEqual(retry_call["call_id"], declined_call["call_id"])
        caller.send({
            "type": "dm_call_leave",
            "peer": "DirectCallee",
            "call_id": retry_call["call_id"],
        })
        caller.wait("call_left")
        callee.wait("call_ended")

    def test_only_group_members_get_limited_call_tokens(self):
        admin = self.connect("CallAdmin")
        member = self.connect("CallMember")
        outsider = self.connect("CallOutsider")

        admin.send({"type": "group_create", "name": "Call Test Group"})
        group = admin.wait("group_created")
        outsider.send({
            "type": "group_remove",
            "group_id": group["group_id"],
            "user": "CallMember",
        })
        self.assertEqual(outsider.wait("error")["code"], "forbidden")
        admin.send({
            "type": "group_add",
            "group_id": group["group_id"],
            "user": "CallMember",
        })
        admin.wait("group_updated")

        admin.send({"type": "call_start", "group_id": group["group_id"]})
        admin_call = admin.wait("call_token")
        invite = member.wait("call_invite")
        self.assertEqual(invite["from"], "CallAdmin")
        member.send({
            "type": "call_accept",
            "group_id": group["group_id"],
            "call_id": invite["call_id"],
        })
        member_call = member.wait("call_token")
        self.assertEqual(admin_call["room"], member_call["room"])
        self.assertEqual(admin_call["participant_limit"], 8)
        self.assertEqual(
            admin_call["url"],
            f"ws://127.0.0.1:{self.livekit.server_port}",
        )

        encoded_header, encoded_payload, signature = admin_call["token"].split(".")
        signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
        expected_signature = base64.urlsafe_b64encode(
            hmac.new(
                b"assessment-secret-not-used-outside-tests",
                signing_input,
                hashlib.sha256,
            ).digest()
        ).rstrip(b"=").decode("ascii")
        self.assertEqual(signature, expected_signature)
        payload = json.loads(base64.urlsafe_b64decode(
            encoded_payload + "=" * (-len(encoded_payload) % 4)
        ))
        self.assertEqual(payload["sub"], "CallAdmin")
        self.assertEqual(payload["video"]["room"], admin_call["room"])
        self.assertTrue(payload["video"]["roomJoin"])
        self.assertTrue(payload["video"]["canPublish"])
        self.assertEqual(payload["video"]["canPublishSources"], ["microphone"])
        self.assertGreater(payload["exp"], time.time())

        outsider.send({
            "type": "call_accept",
            "group_id": group["group_id"],
            "call_id": invite["call_id"],
        })
        error = outsider.wait("error")
        self.assertEqual(error["code"], "forbidden")

        member.send({
            "type": "call_leave",
            "group_id": group["group_id"],
            "call_id": member_call["call_id"],
        })
        member.wait("call_left")
        left = admin.wait("call_participant_left")
        self.assertEqual(left["username"], "CallMember")
        admin.send({
            "type": "call_leave",
            "group_id": group["group_id"],
            "call_id": admin_call["call_id"],
        })
        admin.wait("call_ended")

        admin.send({"type": "call_start", "group_id": group["group_id"]})
        second_call = admin.wait("call_token")
        invite = member.wait("call_invite")
        member.send({
            "type": "call_accept",
            "group_id": group["group_id"],
            "call_id": admin_call["call_id"],
        })
        self.assertEqual(member.wait("error")["code"], "call_expired")
        member.send({
            "type": "call_decline",
            "group_id": group["group_id"],
            "call_id": invite["call_id"],
        })
        member.wait("call_declined")
        declined = admin.wait("call_declined")
        self.assertEqual(declined["username"], "CallMember")
        admin.send({
            "type": "call_leave",
            "group_id": group["group_id"],
            "call_id": second_call["call_id"],
        })
        admin.wait("call_ended")

        admin.send({"type": "call_start", "group_id": group["group_id"]})
        admin.wait("call_token")
        invite = member.wait("call_invite")
        member.send({
            "type": "call_accept",
            "group_id": group["group_id"],
            "call_id": invite["call_id"],
        })
        member.wait("call_token")
        admin.send({
            "type": "group_remove",
            "group_id": group["group_id"],
            "user": "CallMember",
        })
        member.wait("call_ended")
        admin.wait("call_ended")
        admin.wait("group_updated")

        self.assertEqual(len(FakeLiveKitHandler.requests), 6)
        room_request = FakeLiveKitHandler.requests[0]
        delete_request = FakeLiveKitHandler.requests[1]
        self.assertEqual(room_request["path"], "/twirp/livekit.RoomService/CreateRoom")
        self.assertEqual(room_request["body"]["maxParticipants"], 8)
        self.assertEqual(room_request["body"]["name"], admin_call["room"])
        admin_header, admin_payload, admin_signature = (
            room_request["authorization"].split()[1].split(".")
        )
        admin_signing_input = f"{admin_header}.{admin_payload}".encode("ascii")
        expected_admin_signature = base64.urlsafe_b64encode(
            hmac.new(
                b"assessment-secret-not-used-outside-tests",
                admin_signing_input,
                hashlib.sha256,
            ).digest()
        ).rstrip(b"=").decode("ascii")
        self.assertEqual(admin_signature, expected_admin_signature)
        admin_claims = json.loads(base64.urlsafe_b64decode(
            admin_payload + "=" * (-len(admin_payload) % 4)
        ))
        self.assertTrue(admin_claims["video"]["roomCreate"])
        self.assertEqual(
            delete_request["path"],
            "/twirp/livekit.RoomService/DeleteRoom",
        )
        self.assertEqual(delete_request["body"]["room"], admin_call["room"])
        self.assertTrue(all(
            request["path"].endswith("CreateRoom")
            for request in FakeLiveKitHandler.requests[::2]
        ))
        self.assertTrue(all(
            request["path"].endswith("DeleteRoom")
            for request in FakeLiveKitHandler.requests[1::2]
        ))


if __name__ == "__main__":
    unittest.main()
