"""Short-lived LiveKit tokens and idempotent voice-room creation."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


PARTICIPANT_LIMIT = 8
CALL_TOKEN_TTL_SECONDS = 600
_created_rooms = set()
_rooms_lock = threading.Lock()


class LiveKitError(Exception):
    pass


def _b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwt(api_key, api_secret, claims):
    header = _b64url(json.dumps(
        {"alg": "HS256", "typ": "JWT"}, separators=(",", ":")
    ).encode("utf-8"))
    payload = _b64url(json.dumps(
        claims, separators=(",", ":")
    ).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = hmac.new(
        api_secret.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    return f"{header}.{payload}.{_b64url(signature)}"


def _settings():
    url = os.environ.get("LIVEKIT_URL", "").strip()
    api_key = os.environ.get("LIVEKIT_API_KEY", "").strip()
    api_secret = os.environ.get("LIVEKIT_API_SECRET", "")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
        raise LiveKitError("calling is not configured; set LIVEKIT_URL")
    if parsed.username or parsed.password or parsed.path not in ("", "/") \
            or parsed.query or parsed.fragment:
        raise LiveKitError("LIVEKIT_URL must be a WebSocket origin without credentials or a path")
    if not api_key or not api_secret:
        raise LiveKitError("calling is not configured; set LiveKit API credentials")
    api_scheme = "https" if parsed.scheme == "wss" else "http"
    api_url = urllib.parse.urlunsplit((
        api_scheme, parsed.netloc, "", "", ""
    ))
    return url, api_url, api_key, api_secret


def _ensure_room(api_url, api_key, api_secret, room_name, participant_limit):
    cache_key = (api_url, room_name, participant_limit)
    with _rooms_lock:
        if cache_key in _created_rooms:
            return
        now = int(time.time())
        admin_token = _jwt(api_key, api_secret, {
            "iss": api_key,
            "sub": "chat-server",
            "iat": now,
            "nbf": now,
            "exp": now + 60,
            "jti": secrets.token_urlsafe(12),
            "video": {"roomCreate": True},
        })
        endpoint = api_url + "/twirp/livekit.RoomService/CreateRoom"
        request = urllib.request.Request(
            endpoint,
            data=json.dumps({
                "name": room_name,
                "maxParticipants": participant_limit,
            }).encode("utf-8"),
            headers={
                "Authorization": "Bearer " + admin_token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                if response.status != 200:
                    raise LiveKitError("LiveKit refused to create the call room")
        except urllib.error.HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", "replace").lower()
            if exc.code != 409 and "already exists" not in detail:
                raise LiveKitError(
                    f"LiveKit room creation failed (HTTP {exc.code})"
                ) from exc
        except urllib.error.URLError as exc:
            raise LiveKitError("could not connect to the LiveKit server") from exc
        _created_rooms.add(cache_key)


def join_credentials(room_name, identity, participant_limit=PARTICIPANT_LIMIT):
    url, api_url, api_key, api_secret = _settings()
    _ensure_room(api_url, api_key, api_secret, room_name, participant_limit)
    now = int(time.time())
    token = _jwt(api_key, api_secret, {
        "iss": api_key,
        "sub": identity,
        "iat": now,
        "nbf": now,
        "exp": now + CALL_TOKEN_TTL_SECONDS,
        "jti": secrets.token_urlsafe(12),
        "video": {
            "roomJoin": True,
            "room": room_name,
            "canPublish": True,
            "canPublishSources": ["microphone"],
            "canSubscribe": True,
        },
    })
    return {
        "url": url,
        "room": room_name,
        "token": token,
        "participant_limit": participant_limit,
    }


def delete_room(room_name):
    _, api_url, api_key, api_secret = _settings()
    now = int(time.time())
    admin_token = _jwt(api_key, api_secret, {
        "iss": api_key,
        "sub": "chat-server",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "jti": secrets.token_urlsafe(12),
        "video": {"roomCreate": True},
    })
    request = urllib.request.Request(
        api_url + "/twirp/livekit.RoomService/DeleteRoom",
        data=json.dumps({"room": room_name}).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + admin_token,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status != 200:
                raise LiveKitError("LiveKit refused to close the call room")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise LiveKitError(
                f"LiveKit room cleanup failed (HTTP {exc.code})"
            ) from exc
    except urllib.error.URLError as exc:
        raise LiveKitError("could not connect to LiveKit to close the call room") from exc
