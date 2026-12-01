#!/usr/bin/env python3
"""Multi-user TCP chat server with accounts and durable conversations.

Two front doors, one shared protocol and handler:
  - raw TCP clients (client.py) on CHAT_PORT
  - browser clients over WebSocket (HTTP upgrade, still TCP underneath) on WEB_PORT

Framing: newline-delimited JSON (one JSON object per line, UTF-8).
Concurrency: one thread per client; shared state guarded by a lock.
Config via environment variables: CHAT_HOST (default 0.0.0.0), CHAT_PORT (default 5000).
"""
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import socket
import struct
import threading
import time
import secrets
from pathlib import Path

from authdb import AuthDatabase, AuthError, MAX_VOICE_NOTE_BYTES
from livekit_calls import LiveKitError, delete_room, join_credentials

HOST = os.environ.get("CHAT_HOST", "0.0.0.0")
PORT = int(os.environ.get("CHAT_PORT", "5000"))
WEB_PORT = int(os.environ.get("WEB_PORT", os.environ.get("PORT", "8080")))
DB_PATH = os.environ.get("DB_PATH", "messenger.sqlite3")
MAX_LINE = 1_000_000     # bounded frame size; includes base64 WAV voice notes
HEARTBEAT = 25           # seconds between keep-alive pings sent to every client
MAX_TEXT = 1000          # max chat text length
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.StreamHandler(), logging.FileHandler("server.log")],
)
log = logging.getLogger("chat")

database = AuthDatabase(DB_PATH)
clients = {}                 # username -> socket
clients_lock = threading.Lock()
active_calls = {}            # group_id -> in-memory call state
direct_calls = {}            # normalized username pair -> in-memory DM call state
calls_lock = threading.Lock()


def send(sock, obj):
    """Frame and send one message. Returns False if the socket is broken."""
    try:
        sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))
        return True
    except OSError:
        return False


class LockedSocket:
    """Serialize writes to a raw TCP connection shared with broadcast threads."""

    def __init__(self, sock):
        self.sock = sock
        self.send_lock = threading.Lock()

    def recv(self, size):
        return self.sock.recv(size)

    def sendall(self, data):
        with self.send_lock:
            self.sock.sendall(data)

    def settimeout(self, timeout):
        self.sock.settimeout(timeout)

    def close(self):
        self.sock.close()


def _notify_call_ended(call, reason, exclude=None):
    with clients_lock:
        targets = [
            (member, clients.get(member))
            for member in call["participants"] | call["invitees"]
            if member != exclude
        ]
    for member, target in targets:
        if target is not None:
            message = {
                "type": "call_ended",
                "call_id": call["call_id"],
                "reason": reason,
            }
            if call["kind"] == "dm":
                message["kind"] = "dm"
                message["peer"] = (
                    call["peer"] if member == call["initiator"] else call["initiator"]
                )
            else:
                message["kind"] = "group"
                message["group_id"] = call["group_id"]
            send(target, message)


def _close_call_room(call):
    try:
        delete_room(call["call_id"])
    except LiveKitError as exc:
        log.error("LiveKit room cleanup failed room=%s: %s", call["call_id"], exc)


def disconnect_user_from_calls(username):
    ended_calls = []
    left_calls = []
    with calls_lock:
        for group_id, call in list(active_calls.items()):
            if call["initiator"] == username:
                active_calls.pop(group_id)
                ended_calls.append(call)
            elif username in call["participants"]:
                call["participants"].remove(username)
                if call["participants"]:
                    left_calls.append(call)
                else:
                    active_calls.pop(group_id)
                    ended_calls.append(call)
            else:
                call["invitees"].discard(username)
        for pair, call in list(direct_calls.items()):
            if call["initiator"] == username \
                    or username in call["participants"] \
                    or username in call["invitees"]:
                direct_calls.pop(pair)
                ended_calls.append(call)
    for call in ended_calls:
        _close_call_room(call)
        _notify_call_ended(call, "call participant disconnected", exclude=username)
    for call in left_calls:
        _notify_call_member_left(call, username)


def _notify_call_member_left(call, username):
    with clients_lock:
        targets = [
            (member, clients.get(member))
            for member in call["participants"]
            if member != username
        ]
    for member, target in targets:
        if target is not None:
            message = {
                "type": "call_participant_left",
                "call_id": call["call_id"],
                "username": username,
            }
            if call["kind"] == "dm":
                message["kind"] = "dm"
                message["peer"] = (
                    call["peer"] if member == call["initiator"] else call["initiator"]
                )
            else:
                message["kind"] = "group"
                message["group_id"] = call["group_id"]
            send(target, message)


def broadcast(obj, exclude=None):
    with clients_lock:
        targets = [(u, s) for u, s in clients.items() if u != exclude]
    for _, s in targets:
        send(s, obj)


def deliver_pending(sock, user_id):
    for message in database.pending_messages(user_id):
        if message["message_kind"] == "voice":
            message_type = "voice_note"
        else:
            message_type = "group_msg" if message["kind"] == "group" else "dm"
        outgoing = {"type": message_type, **message}
        if message["kind"] == "group":
            outgoing["group_id"] = message["conversation_id"]
        if message["message_kind"] == "voice":
            outgoing["kind"] = "voice"
            outgoing["conversation_kind"] = message["kind"]
            outgoing["audio_b64"] = base64.b64encode(message["audio_data"]).decode("ascii")
            outgoing.pop("audio_data", None)
        if not send(sock, outgoing):
            return


def read_messages(sock, buf):
    """Generator: yields complete lines, buffering partial data across recv() calls.

    Handles both split messages (one message over many reads) and
    combined messages (many messages in one read).
    """
    while True:
        while b"\n" in buf:
            line, _, buf = buf.partition(b"\n")
            if len(line) > MAX_LINE:
                raise ValueError("message too long")
            yield line
        if len(buf) > MAX_LINE:
            raise ValueError("message too long")
        chunk = sock.recv(1024)
        if not chunk:            # b"" => peer closed (FIN received)
            return
        buf += chunk


def handle_client(sock, addr):
    sock = LockedSocket(sock)
    username = None
    session = None
    log.info("CONNECT %s:%s", *addr)
    sock.settimeout(300)   # drop idle/dead clients after 5 minutes
    try:
        for raw in read_messages(sock, b""):
            try:
                msg = json.loads(raw.decode("utf-8"))
                if not isinstance(msg, dict):
                    raise ValueError("not an object")
                mtype = msg.get("type")
            except (ValueError, UnicodeDecodeError):
                log.warning("MALFORMED message from %s:%s", *addr)
                send(sock, {"type": "error", "reason": "malformed message"})
                continue

            if mtype == "quit":
                break

            if session and not database.session_active(session["token_hash"]):
                disconnect_user_from_calls(username)
                with clients_lock:
                    if clients.get(username) is sock:
                        clients.pop(username, None)
                username = None
                session = None
                send(sock, {"type": "error", "code": "session_expired",
                            "reason": "session expired; log in again"})

            if session is None:
                if mtype == "register":
                    try:
                        database.register(msg.get("username"), msg.get("password"))
                    except AuthError as exc:
                        send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    else:
                        send(sock, {"type": "registered", "username": msg["username"]})
                    continue
                if mtype == "login":
                    try:
                        session = database.login(msg.get("username"), msg.get("password"))
                    except AuthError as exc:
                        log.warning("LOGIN_FAILURE code=%s from %s:%s", exc.code, *addr)
                        send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                        continue
                    username = session["username"]
                    with clients_lock:
                        clients[username] = sock
                    send(sock, {
                        "type": "login_ok",
                        "username": username,
                        "token": session["token"],
                        "expires_at": session["expires_at"],
                    })
                    deliver_pending(sock, session["user_id"])
                    log.info("LOGIN_SUCCESS username=%s from %s:%s", username, *addr)
                    continue
                if mtype == "resume":
                    try:
                        session = database.resume(msg.get("token"))
                    except AuthError as exc:
                        send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                        continue
                    username = session["username"]
                    with clients_lock:
                        clients[username] = sock
                    send(sock, {
                        "type": "session_ok",
                        "username": username,
                        "expires_at": session["expires_at"],
                    })
                    deliver_pending(sock, session["user_id"])
                    log.info("LOGIN_SUCCESS username=%s from %s:%s", username, *addr)
                    continue
                send(sock, {
                    "type": "error",
                    "code": "authentication_required",
                    "reason": "register or log in before sending requests",
                })
                continue

            if mtype == "logout":
                disconnect_user_from_calls(username)
                database.logout(session["token_hash"])
                with clients_lock:
                    if clients.get(username) is sock:
                        clients.pop(username, None)
                session = None
                username = None
                send(sock, {"type": "logged_out"})
                continue

            if mtype == "join":
                send(sock, {"type": "error", "code": "unsupported",
                            "reason": "anonymous join is disabled; use register or login"})
                continue

            # ---- chat ----
            text = msg.get("text")
            if mtype in ("msg", "dm", "group_msg"):
                if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
                    send(sock, {"type": "error", "reason": "invalid text"})
                    continue
            if mtype in ("msg", "dm", "group_msg"):
                log.info("%s from %s (%d chars)", mtype.upper(), username, len(text))
            if mtype == "msg":
                broadcast({"type": "msg", "from": username, "text": text, "ts": time.time()})
            elif mtype == "dm":
                to = msg.get("to")
                try:
                    message = database.create_direct_message(
                        session["user_id"], to, text
                    )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {
                    "type": "dm_sent",
                    "message_id": message["message_id"],
                    "conversation_id": message["conversation_id"],
                    "to": message["to"],
                    "text": message["text"],
                    "ts": message["ts"],
                    "status": message["status"],
                })
                with clients_lock:
                    target = clients.get(message["to"])
                if target is not None:
                    send(target, {"type": "dm", **message})
            elif mtype == "group_create":
                try:
                    group = database.create_group(session["user_id"], msg.get("name"))
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {"type": "group_created", **group})
            elif mtype == "group_add":
                try:
                    result = database.add_group_member(
                        session["user_id"], msg.get("group_id"), msg.get("user")
                    )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {"type": "group_updated", "action": "added", **result})
            elif mtype == "group_remove":
                with calls_lock:
                    try:
                        result = database.remove_group_member(
                            session["user_id"], msg.get("group_id"), msg.get("user")
                        )
                    except AuthError as exc:
                        remove_error = exc
                        removed_call = None
                    else:
                        remove_error = None
                        removed_call = active_calls.pop(result["group_id"], None)
                if remove_error is not None:
                    send(sock, {
                        "type": "error",
                        "code": remove_error.code,
                        "reason": str(remove_error),
                    })
                    continue
                if removed_call is not None:
                    _close_call_room(removed_call)
                    _notify_call_ended(removed_call, "group membership changed")
                send(sock, {"type": "group_updated", "action": "removed", **result})
            elif mtype == "group_admin":
                try:
                    result = database.set_group_admin(
                        session["user_id"], msg.get("group_id"), msg.get("user")
                    )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {"type": "group_updated", "action": "admin", **result})
            elif mtype == "group_members":
                try:
                    result = database.group_members(
                        session["user_id"], msg.get("group_id")
                    )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {"type": "group_members", **result})
            elif mtype == "call_start":
                group_id = msg.get("group_id")
                with calls_lock:
                    try:
                        group = database.group_members(session["user_id"], group_id)
                    except AuthError as exc:
                        call_error = (exc.code, str(exc))
                    else:
                        if group_id in active_calls:
                            call_error = (
                                "call_already_active",
                                "a call is already active; accept its invitation",
                            )
                        else:
                            with clients_lock:
                                invitees = [
                                    member["username"]
                                    for member in group["members"]
                                    if member["username"] != username
                                    and clients.get(member["username"]) is not None
                                ]
                            call_id = f"chat-group-{group_id}-{secrets.token_urlsafe(8)}"
                            try:
                                credentials = join_credentials(call_id, username)
                            except LiveKitError as exc:
                                call_error = ("calling_unavailable", str(exc))
                            else:
                                call = {
                                    "kind": "group",
                                    "group_id": group_id,
                                    "group_name": group["name"],
                                    "call_id": call_id,
                                    "initiator": username,
                                    "participants": {username},
                                    "invitees": set(invitees),
                                }
                                active_calls[group_id] = call
                                call_error = None
                if call_error:
                    send(sock, {
                        "type": "error",
                        "code": call_error[0],
                        "reason": call_error[1],
                    })
                    continue
                send(sock, {
                    "type": "call_token",
                    "group_id": group_id,
                    "group_name": group["name"],
                    "call_id": call["call_id"],
                    "initiator": username,
                    **credentials,
                })
                with clients_lock:
                    invite_targets = [clients.get(invitee) for invitee in invitees]
                for target in invite_targets:
                    if target is not None:
                        send(target, {
                            "type": "call_invite",
                            "group_id": group_id,
                            "group_name": group["name"],
                            "call_id": call["call_id"],
                            "from": username,
                        })
            elif mtype == "call_accept":
                group_id = msg.get("group_id")
                with calls_lock:
                    try:
                        database.group_members(session["user_id"], group_id)
                    except AuthError as exc:
                        call_error = (exc.code, str(exc))
                    else:
                        call = active_calls.get(group_id)
                        if call is None:
                            call_error = (
                                "no_active_call",
                                "there is no active call in this group",
                            )
                        elif call["call_id"] != msg.get("call_id"):
                            call_error = (
                                "call_expired",
                                "that call invitation is no longer active",
                            )
                        elif username not in call["participants"] \
                                and username not in call["invitees"]:
                            call_error = (
                                "invite_required",
                                "you must have a current invitation to join this call",
                            )
                        elif username not in call["participants"] \
                                and len(call["participants"]) >= 8:
                            call_error = (
                                "call_full",
                                "the call already has eight participants",
                            )
                        else:
                            try:
                                credentials = join_credentials(call["call_id"], username)
                            except LiveKitError as exc:
                                call_error = ("calling_unavailable", str(exc))
                            else:
                                call["invitees"].discard(username)
                                call["participants"].add(username)
                                call_error = None
                if call_error:
                    send(sock, {
                        "type": "error",
                        "code": call_error[0],
                        "reason": call_error[1],
                    })
                    continue
                send(sock, {
                    "type": "call_token",
                    "group_id": group_id,
                    "group_name": call["group_name"],
                    "call_id": call["call_id"],
                    "initiator": call["initiator"],
                    **credentials,
                })
            elif mtype == "call_decline":
                group_id = msg.get("group_id")
                with calls_lock:
                    try:
                        database.group_members(session["user_id"], group_id)
                    except AuthError as exc:
                        call_error = (exc.code, str(exc))
                        call = None
                    else:
                        call = active_calls.get(group_id)
                        if call is None:
                            call_error = (
                                "no_active_call",
                                "there is no active call in this group",
                            )
                        elif call["call_id"] != msg.get("call_id") \
                                or username not in call["invitees"]:
                            call_error = (
                                "call_expired",
                                "that call invitation is no longer active",
                            )
                        else:
                            call["invitees"].discard(username)
                            call_error = None
                if call_error:
                    send(sock, {
                        "type": "error",
                        "code": call_error[0],
                        "reason": call_error[1],
                    })
                    continue
                with clients_lock:
                    initiator = clients.get(call["initiator"])
                if initiator is not None:
                    send(initiator, {
                        "type": "call_declined",
                        "group_id": group_id,
                        "call_id": call["call_id"],
                        "group_name": call["group_name"],
                        "username": username,
                    })
                send(sock, {
                    "type": "call_declined",
                    "group_id": group_id,
                    "call_id": call["call_id"],
                })
            elif mtype == "call_leave":
                group_id = msg.get("group_id")
                with calls_lock:
                    try:
                        database.group_members(session["user_id"], group_id)
                    except AuthError as exc:
                        call_error = (exc.code, str(exc))
                        ended_call = None
                        left_call = None
                    else:
                        call = active_calls.get(group_id)
                        if call is None:
                            ended_call = None
                            left_call = None
                            call_error = None
                        elif call["call_id"] != msg.get("call_id"):
                            call_error = (
                                "call_expired",
                                "that call is no longer active",
                            )
                            ended_call = None
                            left_call = None
                        elif username not in call["participants"]:
                            call_error = (
                                "not_in_call",
                                "you are not a participant in this call",
                            )
                            ended_call = None
                            left_call = None
                        elif call["initiator"] == username:
                            call_error = None
                            active_calls.pop(group_id)
                            ended_call = call
                            left_call = None
                        else:
                            call_error = None
                            call["participants"].discard(username)
                            left_call = call if call["participants"] else None
                            ended_call = None
                            if not call["participants"]:
                                active_calls.pop(group_id)
                                ended_call = call
                if call_error:
                    send(sock, {
                        "type": "error",
                        "code": call_error[0],
                        "reason": call_error[1],
                    })
                    continue
                if ended_call is not None:
                    _close_call_room(ended_call)
                    _notify_call_ended(ended_call, "call ended by a participant")
                elif left_call is not None:
                    _notify_call_member_left(left_call, username)
                send(sock, {
                    "type": "call_left",
                    "group_id": group_id,
                    "call_id": msg.get("call_id"),
                })
            elif mtype == "dm_call_start":
                peer_name = msg.get("peer")
                try:
                    peer = database.resolve_username(peer_name)
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                if peer["username"].lower() == username.lower():
                    send(sock, {"type": "error", "code": "invalid_peer",
                                "reason": "you cannot start a call with yourself"})
                    continue
                pair = tuple(sorted((username.lower(), peer["username"].lower())))
                with calls_lock:
                    if pair in direct_calls:
                        call_error = ("call_already_active",
                                      "a call is already active with this user")
                        call = None
                    else:
                        with clients_lock:
                            target_sock = clients.get(peer["username"])
                        if target_sock is None:
                            call_error = ("recipient_offline",
                                          "that user is offline")
                            call = None
                        else:
                            call_id = f"chat-dm-{secrets.token_urlsafe(12)}"
                            try:
                                credentials = join_credentials(
                                    call_id, username, participant_limit=2
                                )
                            except LiveKitError as exc:
                                call_error = ("calling_unavailable", str(exc))
                                call = None
                            else:
                                call_error = None
                                call = {
                                    "kind": "dm",
                                    "call_id": call_id,
                                    "peer": peer["username"],
                                    "initiator": username,
                                    "participants": {username},
                                    "invitees": {peer["username"]},
                                }
                                direct_calls[pair] = call
                if call_error:
                    send(sock, {"type": "error", "code": call_error[0],
                                "reason": call_error[1]})
                    continue
                send(sock, {
                    "type": "call_token",
                    "kind": "dm",
                    "peer": peer["username"],
                    "call_id": call["call_id"],
                    "initiator": username,
                    **credentials,
                })
                send(target_sock, {
                    "type": "call_invite",
                    "kind": "dm",
                    "peer": username,
                    "call_id": call["call_id"],
                    "from": username,
                    "group_name": username,
                })
            elif mtype == "dm_call_accept":
                peer_name = msg.get("peer")
                try:
                    peer = database.resolve_username(peer_name)
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                pair = tuple(sorted((username.lower(), peer["username"].lower())))
                with calls_lock:
                    call = direct_calls.get(pair)
                    if call is None:
                        call_error = ("no_active_call", "there is no active call with this user")
                    elif call["call_id"] != msg.get("call_id"):
                        call_error = ("call_expired", "that call invitation is no longer active")
                    elif username not in call["invitees"]:
                        call_error = ("invite_required", "you must have a current invitation")
                    else:
                        try:
                            credentials = join_credentials(
                                call["call_id"], username, participant_limit=2
                            )
                        except LiveKitError as exc:
                            call_error = ("calling_unavailable", str(exc))
                        else:
                            call["invitees"].discard(username)
                            call["participants"].add(username)
                            call_error = None
                if call_error:
                    send(sock, {"type": "error", "code": call_error[0],
                                "reason": call_error[1]})
                    continue
                send(sock, {
                    "type": "call_token",
                    "kind": "dm",
                    "peer": call["initiator"],
                    "call_id": call["call_id"],
                    "initiator": call["initiator"],
                    **credentials,
                })
            elif mtype == "dm_call_decline":
                peer_name = msg.get("peer")
                try:
                    peer = database.resolve_username(peer_name)
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                pair = tuple(sorted((username.lower(), peer["username"].lower())))
                with calls_lock:
                    call = direct_calls.get(pair)
                    if call is None or call["call_id"] != msg.get("call_id") \
                            or username not in call["invitees"]:
                        call_error = ("call_expired", "that call invitation is no longer active")
                    else:
                        direct_calls.pop(pair)
                        call_error = None
                if call_error:
                    send(sock, {"type": "error", "code": call_error[0],
                                "reason": call_error[1]})
                    continue
                _close_call_room(call)
                with clients_lock:
                    initiator = clients.get(call["initiator"])
                if initiator is not None:
                    send(initiator, {
                        "type": "call_declined",
                        "kind": "dm",
                        "peer": username,
                        "call_id": call["call_id"],
                        "username": username,
                    })
                send(sock, {
                    "type": "call_declined",
                    "kind": "dm",
                    "peer": call["initiator"],
                    "call_id": call["call_id"],
                })
            elif mtype == "dm_call_leave":
                peer_name = msg.get("peer")
                try:
                    peer = database.resolve_username(peer_name)
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                pair = tuple(sorted((username.lower(), peer["username"].lower())))
                with calls_lock:
                    call = direct_calls.pop(pair, None)
                    if call is None:
                        call_error = None
                        ended_call = None
                    elif call["call_id"] != msg.get("call_id"):
                        direct_calls[pair] = call
                        call_error = ("call_expired", "that call is no longer active")
                        ended_call = None
                    elif username not in call["participants"]:
                        direct_calls[pair] = call
                        call_error = ("not_in_call", "you are not a participant in this call")
                        ended_call = None
                    else:
                        call_error = None
                        ended_call = call
                if call_error:
                    send(sock, {"type": "error", "code": call_error[0],
                                "reason": call_error[1]})
                    continue
                if ended_call is not None:
                    _close_call_room(ended_call)
                    _notify_call_ended(ended_call, "call ended", exclude=username)
                send(sock, {
                    "type": "call_left",
                    "kind": "dm",
                    "peer": peer["username"],
                    "call_id": msg.get("call_id"),
                })
            elif mtype == "group_msg":
                try:
                    group_message = database.create_group_message(
                        session["user_id"], msg.get("group_id"), text
                    )
                    members = database.group_members(
                        session["user_id"], msg.get("group_id")
                    )["members"]
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {
                    "type": "group_msg_sent",
                    "message_id": group_message["message_id"],
                    "group_id": group_message["group_id"],
                    "group_name": group_message["group_name"],
                    "text": group_message["text"],
                    "status": group_message["status"],
                })
                outgoing = {"type": "group_msg", **group_message}
                with clients_lock:
                    targets = [
                        clients.get(member["username"])
                        for member in members
                        if member["username"] != username
                    ]
                for target in targets:
                    if target is not None:
                        send(target, outgoing)
            elif mtype == "voice_note":
                encoded = msg.get("audio_b64")
                max_encoded_size = ((MAX_VOICE_NOTE_BYTES + 2) // 3) * 4
                if not isinstance(encoded, str) or len(encoded) > max_encoded_size:
                    send(sock, {"type": "error", "code": "invalid_audio_size",
                                "reason": "voice note is too large"})
                    continue
                try:
                    audio_data = base64.b64decode(encoded, validate=True)
                except (binascii.Error, ValueError):
                    send(sock, {"type": "error", "code": "invalid_audio",
                                "reason": "voice note is not valid base64"})
                    continue
                try:
                    if "to" in msg and "group_id" not in msg:
                        voice = database.create_direct_voice_note(
                            session["user_id"], msg.get("to"), audio_data
                        )
                        conversation_kind = "dm"
                    elif "group_id" in msg and "to" not in msg:
                        voice = database.create_group_voice_note(
                            session["user_id"], msg.get("group_id"), audio_data
                        )
                        conversation_kind = "group"
                    else:
                        raise AuthError(
                            "invalid_recipient",
                            "specify exactly one of to or group_id",
                        )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {
                    "type": "voice_note_sent",
                    "message_id": voice["message_id"],
                    "conversation_id": voice["conversation_id"],
                    "to": voice.get("to"),
                    "group_id": voice.get("group_id"),
                    "status": voice["status"],
                })
                outgoing = {
                    key: value for key, value in voice.items() if key != "audio_data"
                }
                outgoing["type"] = "voice_note"
                outgoing["audio_b64"] = base64.b64encode(audio_data).decode("ascii")
                if conversation_kind == "dm":
                    target_names = [voice["to"]]
                else:
                    target_names = [
                        member["username"]
                        for member in database.group_members(
                            session["user_id"], voice["group_id"]
                        )["members"]
                        if member["username"] != username
                    ]
                with clients_lock:
                    targets = [clients.get(target_name) for target_name in target_names]
                for target in targets:
                    if target is not None:
                        send(target, outgoing)
                log.info("VOICE_NOTE from %s message_id=%s bytes=%s",
                         username, voice["message_id"], len(audio_data))
            elif mtype == "ack":
                try:
                    acknowledged = database.acknowledge_message(
                        session["user_id"], msg.get("message_id")
                    )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                with clients_lock:
                    target = clients.get(acknowledged["sender"])
                if target is not None:
                    send(target, {
                        "type": "delivery_update",
                        "message_id": acknowledged["message_id"],
                        "status": "delivered",
                    })
            elif mtype == "history":
                try:
                    if "group_id" in msg:
                        result = database.group_history(
                            session["user_id"], msg.get("group_id"), msg.get("limit", 50)
                        )
                    else:
                        result = database.direct_history(
                            session["user_id"], msg.get("user"), msg.get("limit", 50)
                        )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                send(sock, {"type": "history", **result})
            elif mtype == "voice_get":
                try:
                    voice = database.get_voice_note(
                        session["user_id"], msg.get("message_id")
                    )
                except AuthError as exc:
                    send(sock, {"type": "error", "code": exc.code, "reason": str(exc)})
                    continue
                voice["audio_b64"] = base64.b64encode(voice.pop("audio_data")).decode("ascii")
                send(sock, {"type": "voice_data", **voice})
            elif mtype == "conversations":
                send(sock, {
                    "type": "conversations",
                    "conversations": database.list_direct_conversations(session["user_id"]),
                })
            elif mtype == "users":
                with clients_lock:
                    send(sock, {"type": "users", "users": sorted(clients)})
            else:
                send(sock, {"type": "error", "reason": "unknown type"})
    except ValueError as e:
        log.warning("PROTOCOL ERROR %s:%s user=%s: %s", *addr, username, e)
        send(sock, {"type": "error", "reason": str(e)})
    except socket.timeout:
        log.info("TIMEOUT %s:%s", *addr)
    except (ConnectionResetError, BrokenPipeError):
        log.info("ABRUPT DISCONNECT (RST) %s:%s user=%s", *addr, username)
    except Exception:
        log.exception("UNEXPECTED error for %s:%s", *addr)
    finally:
        if username:
            disconnect_user_from_calls(username)
            with clients_lock:
                if clients.get(username) is sock:
                    clients.pop(username, None)
            broadcast({"type": "system", "text": f"{username} left"})
        try:
            sock.close()
        except OSError:
            pass
        log.info("DISCONNECT %s:%s user=%s", *addr, username)


# ---------------------------------------------------------------------------
# Browser support: a minimal HTTP + WebSocket (RFC 6455) layer, standard library only.
# A WebSocket is an ordinary TCP connection that starts with an HTTP "Upgrade"
# request and afterwards carries framed messages. WSConn makes such a connection
# look like a plain socket to handle_client(), so both kinds of client share the
# same room, validation, logging and cleanup code.
# ---------------------------------------------------------------------------
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

INDEX_HTML = Path(__file__).with_name("web").joinpath("index.html").read_text(encoding="utf-8")


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def ws_frame(payload, opcode=0x1):
    """Encode one unmasked server-to-client WebSocket frame."""
    n = len(payload)
    if n < 126:
        head = struct.pack("!BB", 0x80 | opcode, n)
    elif n < 65536:
        head = struct.pack("!BBH", 0x80 | opcode, 126, n)
    else:
        head = struct.pack("!BBQ", 0x80 | opcode, 127, n)
    return head + payload


class WSConn:
    """Wraps an upgraded socket so handle_client() can treat it like a TCP socket.

    recv() returns one decoded WebSocket text message plus a newline, so the
    existing newline framing code works unchanged. sendall() turns the server's
    newline-terminated JSON line back into a WebSocket text frame.
    """

    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()       # frames from different threads must not interleave

    def settimeout(self, t):
        self.sock.settimeout(t)

    def sendall(self, data):
        with self.lock:
            self.sock.sendall(ws_frame(data.rstrip(b"\n")))

    def _read_frame(self):
        b1, b2 = recv_exact(self.sock, 2)
        fin, opcode = b1 & 0x80, b1 & 0x0F
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", recv_exact(self.sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", recv_exact(self.sock, 8))[0]
        if length > MAX_LINE:
            raise ValueError("message too long")
        masked = bool(b2 & 0x80)
        mask = recv_exact(self.sock, 4) if masked else b""
        data = bytearray(recv_exact(self.sock, length)) if length else bytearray()
        if not masked:
            raise ValueError("client frames must be masked")
        for i in range(len(data)):
            data[i] ^= mask[i % 4]
        return fin, opcode, bytes(data)

    def recv(self, n):
        message = b""
        while True:
            try:
                fin, opcode, data = self._read_frame()
            except ConnectionError as e:
                log.info("WS ended without a close frame (%s)", e)
                return b""                         # treated as end of stream
            if opcode == 0x8:                      # close
                code = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else None
                log.info("WS close frame received from client (code=%s)", code)
                return b""
            if opcode == 0x9:                      # ping -> pong
                with self.lock:
                    self.sock.sendall(ws_frame(data, 0xA))
                continue
            if opcode == 0xA:                      # pong
                continue
            if opcode in (0x0, 0x1):               # continuation / text
                message += data
                if len(message) > MAX_LINE:
                    raise ValueError("message too long")
                if fin:
                    return message + b"\n"
                continue
            raise ValueError("unsupported frame type")

    def close(self):
        try:
            with self.lock:
                self.sock.sendall(ws_frame(b"", 0x8))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def http_reply(conn, code, body, ctype="text/plain; charset=utf-8"):
    reasons = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 431: "Header Too Large"}
    data = body.encode("utf-8") if isinstance(body, str) else body
    head = (f"HTTP/1.1 {code} {reasons.get(code, 'Error')}\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode()
    try:
        conn.sendall(head + data)
    except OSError:
        pass
    conn.close()


def handle_web(conn, addr):
    """Serve the chat page, a health check, or upgrade /ws to a WebSocket."""
    try:
        conn.settimeout(10)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = conn.recv(2048)
            if not chunk:
                conn.close()
                return
            head += chunk
            if len(head) > 8192:
                http_reply(conn, 431, "request too large")
                return
        lines = head.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        path = path.split("?", 1)[0]
        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            origin = headers.get("origin")
            if origin and origin.split("://", 1)[-1] != headers.get("host"):
                log.warning("WEBSOCKET rejected (origin %s) from %s:%s", origin, *addr)
                http_reply(conn, 403, "origin not allowed")
                return
            key = headers.get("sec-websocket-key")
            if not key or headers.get("sec-websocket-version") != "13":
                http_reply(conn, 400, "bad websocket handshake")
                return
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            log.info("WEBSOCKET upgrade from %s:%s", *addr)
            handle_client(WSConn(conn), addr)
            return
        if method == "GET" and path in ("/", "/index.html"):
            http_reply(conn, 200, INDEX_HTML, "text/html; charset=utf-8")
        elif path == "/health":
            http_reply(conn, 200, "ok")
        else:
            http_reply(conn, 404, "not found")
    except Exception:
        log.exception("WEB error for %s:%s", *addr)
        try:
            conn.close()
        except OSError:
            pass


def serve_web():
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, WEB_PORT))
        srv.listen(50)
    except OSError as e:
        log.error("Web interface disabled (port %s): %s", WEB_PORT, e)
        return
    log.info("Web interface (HTTP + WebSocket) listening on %s:%s", HOST, WEB_PORT)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_web, args=(conn, addr), daemon=True).start()


def heartbeat():
    """Send a small {"type": "ping"} to every client at a fixed interval.

    Cloud proxies close connections that carry no data for a while (idle timeout).
    A steady trickle of traffic keeps them open. Clients simply ignore the ping.
    """
    while True:
        time.sleep(HEARTBEAT)
        broadcast({"type": "ping"})


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(50)
    log.info("Listening on %s:%s", HOST, PORT)
    threading.Thread(target=heartbeat, daemon=True).start()
    if WEB_PORT:
        threading.Thread(target=serve_web, daemon=True).start()
    try:
        while True:
            sock, addr = srv.accept()
            threading.Thread(target=handle_client, args=(sock, addr), daemon=True).start()
    except KeyboardInterrupt:
        log.info("Shutting down")
    finally:
        srv.close()


if __name__ == "__main__":
    main()