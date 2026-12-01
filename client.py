#!/usr/bin/env python3
"""Terminal client for account, direct-message, and group-chat commands."""
import base64
import binascii
import getpass
import io
import json
import os
import socket
import sys
import threading
import wave

from terminal_call import start_call, stop_call


host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
default_username = sys.argv[3] if len(sys.argv) > 3 else ""
active_username = None
send_lock = threading.Lock()
call_invites = {}
call_invites_lock = threading.Lock()


def send(sock, obj):
    with send_lock:
        sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))


def record_voice_note():
    try:
        import sounddevice as sd
    except ImportError as exc:
        raise RuntimeError("install audio support with: pip install -r requirements-audio.txt") from exc
    try:
        duration = int(input("Recording duration (1-20 seconds): "))
    except ValueError as exc:
        raise ValueError("duration must be a whole number from 1 to 20") from exc
    if not 1 <= duration <= 20:
        raise ValueError("duration must be a whole number from 1 to 20")
    print("Recording...")
    samples = sd.rec(
        duration * 16000,
        samplerate=16000,
        channels=1,
        dtype="int16",
    )
    sd.wait()
    output = io.BytesIO()
    with wave.open(output, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(16000)
        wav.writeframes(samples.tobytes())
    return output.getvalue()


def play_voice_note(audio_data):
    try:
        import numpy as np
        import sounddevice as sd
    except ImportError as exc:
        raise RuntimeError("install audio support with: pip install -r requirements-audio.txt") from exc
    with wave.open(io.BytesIO(audio_data), "rb") as wav:
        if (
            wav.getnchannels() != 1
            or wav.getsampwidth() != 2
            or wav.getframerate() != 16000
            or wav.getcomptype() != "NONE"
        ):
            raise ValueError("unsupported voice note format")
        samples = np.frombuffer(wav.readframes(wav.getnframes()), dtype=np.int16)
        sd.play(samples, samplerate=16000)
        sd.wait()


def send_voice_note(sock, recipient=None, group_id=None):
    if (recipient is None) == (group_id is None):
        raise ValueError("voice note requires exactly one recipient or group")
    audio_data = record_voice_note()
    message = {"type": "voice_note", "audio_b64": base64.b64encode(audio_data).decode("ascii")}
    if group_id is not None:
        message["group_id"] = group_id
    else:
        message["to"] = recipient
    send(sock, message)


def receiver(sock):
    global active_username
    buf = b""
    try:
        while True:
            chunk = sock.recv(1024)
            if not chunk:
                print("\n[server closed the connection]")
                break
            buf += chunk
            while b"\n" in buf:
                line, _, buf = buf.partition(b"\n")
                try:
                    message = json.loads(line.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    print("\n[server sent an invalid response]")
                    continue
                kind = message.get("type")
                if kind in ("registered", "login_ok", "session_ok", "logged_out"):
                    if kind == "registered":
                        print(f"\n* Account created for {message['username']}; log in to continue")
                    elif kind == "logged_out":
                        stop_call(notify_server=False)
                        active_username = None
                        print("\n* Logged out")
                    else:
                        active_username = message["username"]
                        print(f"\n* Logged in as {message['username']}")
                elif kind == "msg":
                    print(f"\n[{message['from']}] {message['text']}")
                elif kind == "dm":
                    print(f"\n[DM {message['from']} -> {message['to']}] {message['text']}")
                    if message.get("to") == active_username:
                        send(sock, {"type": "ack", "message_id": message["message_id"]})
                elif kind == "group_msg":
                    print(f"\n[#{message['group_name']} {message['from']}] {message['text']}")
                    if message.get("from") != active_username:
                        send(sock, {"type": "ack", "message_id": message["message_id"]})
                elif kind == "dm_sent":
                    print(f"\n* Message queued for {message['to']} (id {message['message_id']})")
                elif kind == "voice_note_sent":
                    target = message.get("to") or f"group {message.get('group_id')}"
                    print(f"\n* Voice note queued for {target} (id {message['message_id']})")
                elif kind == "voice_note":
                    try:
                        audio_data = base64.b64decode(message["audio_b64"], validate=True)
                        os.makedirs("voice_notes", exist_ok=True)
                        path = os.path.join(
                            "voice_notes", f"received_{message['message_id']}.wav"
                        )
                        with open(path, "wb") as note_file:
                            note_file.write(audio_data)
                    except (KeyError, ValueError, binascii.Error, OSError) as exc:
                        print(f"\n! Could not save voice note: {exc}")
                    else:
                        print(f"\n* Voice note from {message['from']} saved to {path}")
                        send(sock, {"type": "ack", "message_id": message["message_id"]})
                elif kind == "voice_data":
                    try:
                        play_voice_note(base64.b64decode(message["audio_b64"], validate=True))
                    except (KeyError, ValueError, binascii.Error, OSError, RuntimeError, wave.Error) as exc:
                        print(f"\n! Could not play voice note: {exc}")
                elif kind == "call_invite":
                    with call_invites_lock:
                        call_invites[message["group_id"]] = message["call_id"]
                    print(
                        f"\n* {message['from']} invited you to an audio call in "
                        f"{message['group_name']} (group {message['group_id']}). "
                        f"Use /call accept {message['group_id']} or /call decline "
                        f"{message['group_id']}."
                    )
                elif kind == "call_token":
                    with call_invites_lock:
                        if call_invites.get(message["group_id"]) == message["call_id"]:
                            call_invites.pop(message["group_id"], None)
                    start_call(
                        message,
                        lambda control: send(sock, control),
                    )
                elif kind == "call_ended":
                    with call_invites_lock:
                        if call_invites.get(message["group_id"]) == message["call_id"]:
                            call_invites.pop(message["group_id"], None)
                    print(f"\n* Audio call ended: {message['reason']}")
                    stop_call(notify_server=False)
                elif kind == "call_declined":
                    if "username" in message:
                        print(f"\n* {message['username']} declined the audio call.")
                    else:
                        with call_invites_lock:
                            if call_invites.get(message["group_id"]) == message["call_id"]:
                                call_invites.pop(message["group_id"], None)
                elif kind == "call_left":
                    print("\n* You left the audio call.")
                elif kind == "group_msg_sent":
                    print(f"\n* Group message queued (id {message['message_id']})")
                elif kind == "delivery_update":
                    print(f"\n* Message {message['message_id']} delivered")
                elif kind == "history":
                    title = message.get("name") or message.get("peer", "group")
                    print(f"\n* Conversation with {title}:")
                    for item in message["messages"]:
                        recipient = f" -> {item['to']}" if item.get("to") else ""
                        body = (
                            f"Voice note #{item['message_id']}"
                            if item.get("kind") == "voice"
                            else item["text"]
                        )
                        print(f"  [{item['from']}{recipient}] {body} ({item['status']})")
                elif kind == "conversations":
                    print("\n* Conversations:")
                    for item in message["conversations"]:
                        title = item.get("name") or item.get("username")
                        print(f"  {title} [{item['kind']} #{item['conversation_id']}]: "
                              f"{item['last_message'] or '(no messages)'}")
                elif kind == "group_created":
                    print(f"\n* Created group {message['name']} (id {message['group_id']})")
                elif kind == "group_updated":
                    print(f"\n* Group {message['name']}: {message['username']} {message['action']}")
                elif kind == "group_members":
                    print(f"\n* Members of {message['name']}:")
                    for member in message["members"]:
                        print(f"  {member['username']} ({member['role']})")
                elif kind == "system":
                    print(f"\n* {message['text']}")
                elif kind == "users":
                    print(f"\n* Online: {', '.join(message['users'])}")
                elif kind == "ping":
                    continue
                elif kind == "error":
                    print(f"\n! {message.get('reason', 'request failed')}")
    except OSError:
        print("\n[connection lost]")
    finally:
        stop_call(notify_server=False)
        try:
            sock.close()
        except OSError:
            pass


def main():
    sock = socket.create_connection((host, port), timeout=10)
    sock.settimeout(None)
    print(f"Connected from {sock.getsockname()} to {sock.getpeername()}")
    print("Use /register <username> or /login <username>. Passwords are prompted privately.")
    rt = threading.Thread(target=receiver, args=(sock,), daemon=True)
    rt.start()
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            if line == "/quit":
                send(sock, {"type": "quit"})
                sock.shutdown(socket.SHUT_WR)
                rt.join(timeout=3)
                break
            if line.startswith(("/register", "/login")):
                command, _, username = line.partition(" ")
                username = username.strip() or default_username
                if not username:
                    print(f"usage: {command} <username>")
                    continue
                password = getpass.getpass("Password: ")
                send(sock, {
                    "type": command[1:],
                    "username": username,
                    "password": password,
                })
            elif line == "/logout":
                send(sock, {"type": "logout"})
            elif line == "/call leave":
                stop_call()
            elif line.startswith("/call"):
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    send(sock, {"type": "call_start", "group_id": int(parts[1])})
                elif len(parts) == 3 and parts[2].isdigit() \
                        and parts[1] in ("accept", "decline"):
                    group_id = int(parts[2])
                    with call_invites_lock:
                        call_id = call_invites.get(group_id)
                    if call_id is None:
                        print(f"! No current call invitation for group {group_id}.")
                    else:
                        send(sock, {
                            "type": "call_" + parts[1],
                            "group_id": group_id,
                            "call_id": call_id,
                        })
                else:
                    print(
                        "usage: /call <group_id> | /call accept <group_id> | "
                        "/call decline <group_id> | /call leave"
                    )
            elif line == "/users":
                send(sock, {"type": "users"})
            elif line == "/chats":
                send(sock, {"type": "conversations"})
            elif line.startswith("/history"):
                parts = line.split()
                if len(parts) == 2:
                    if parts[1].startswith("group:"):
                        try:
                            group_id = int(parts[1].split(":", 1)[1])
                        except ValueError:
                            print("usage: /history <username|group:id>")
                            continue
                        send(sock, {"type": "history", "group_id": group_id})
                    else:
                        send(sock, {"type": "history", "user": parts[1]})
                else:
                    print("usage: /history <username|group:id>")
            elif line.startswith("/group create "):
                name = line[len("/group create "):].strip()
                send(sock, {"type": "group_create", "name": name})
            elif line.startswith("/group add ") or line.startswith("/group remove ") \
                    or line.startswith("/group admin "):
                parts = line.split(" ", 3)
                if len(parts) == 4 and parts[2].isdigit():
                    action = {"add": "group_add", "remove": "group_remove",
                              "admin": "group_admin"}[parts[1]]
                    send(sock, {"type": action, "group_id": int(parts[2]), "user": parts[3]})
                else:
                    print("usage: /group <add|remove|admin> <group_id> <username>")
            elif line.startswith("/group members "):
                parts = line.split()
                if len(parts) == 3 and parts[2].isdigit():
                    send(sock, {"type": "group_members", "group_id": int(parts[2])})
                else:
                    print("usage: /group members <group_id>")
            elif line.startswith("/group msg "):
                parts = line.split(" ", 3)
                if len(parts) == 4 and parts[2].isdigit():
                    send(sock, {
                        "type": "group_msg",
                        "group_id": int(parts[2]),
                        "text": parts[3],
                    })
                else:
                    print("usage: /group msg <group_id> <text>")
            elif line.startswith("/group voice "):
                parts = line.split()
                if len(parts) == 3 and parts[2].isdigit():
                    try:
                        send_voice_note(sock, group_id=int(parts[2]))
                    except (OSError, RuntimeError, ValueError) as exc:
                        print(f"! {exc}")
                else:
                    print("usage: /group voice <group_id>")
            elif line.startswith("/voiceplay "):
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    send(sock, {"type": "voice_get", "message_id": int(parts[1])})
                else:
                    print("usage: /voiceplay <message_id>")
            elif line.startswith("/voice "):
                recipient = line.split(" ", 1)[1].strip()
                if recipient:
                    try:
                        send_voice_note(sock, recipient=recipient)
                    except (OSError, RuntimeError, ValueError) as exc:
                        print(f"! {exc}")
                else:
                    print("usage: /voice <username>")
            elif line.startswith(("/dm ", "/w ")):
                parts = line.split(" ", 2)
                if len(parts) == 3:
                    send(sock, {"type": "dm", "to": parts[1], "text": parts[2]})
                else:
                    print("usage: /dm <user> <text>")
            else:
                send(sock, {"type": "msg", "text": line})
    except (KeyboardInterrupt, OSError):
        pass
    finally:
        stop_call(notify_server=False)
        sock.close()


if __name__ == "__main__":
    main()
