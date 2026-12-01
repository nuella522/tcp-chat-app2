"""SQLite-backed accounts and expiring authentication sessions."""
import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
import threading
import time
import wave


USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
PBKDF2_ITERATIONS = 600_000
SESSION_TTL_SECONDS = int(os.environ.get("SESSION_TTL_SECONDS", "86400"))
MAX_LOGIN_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 300
MAX_MESSAGE_LENGTH = 1000
MAX_VOICE_NOTE_BYTES = 700_000
if SESSION_TTL_SECONDS < 1:
    raise ValueError("SESSION_TTL_SECONDS must be a positive integer")
_DUMMY_SALT = b"\0" * 16
_DUMMY_HASH = hashlib.pbkdf2_hmac(
    "sha256", b"not-a-real-password", _DUMMY_SALT, PBKDF2_ITERATIONS
)


class AuthError(Exception):
    def __init__(self, code, reason):
        super().__init__(reason)
        self.code = code


def validate_username(username):
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise AuthError(
            "invalid_username",
            "username must be 3-16 characters: letters, digits, or underscore",
        )


def validate_password(password):
    if (
        not isinstance(password, str)
        or not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH
        or any(ord(char) < 32 or ord(char) == 127 for char in password)
    ):
        raise AuthError(
            "invalid_password",
            "password must be 12-128 characters and contain no control characters",
        )


def _password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class AuthDatabase:
    """Use one SQLite connection guarded by a lock across client threads."""

    def __init__(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=5)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                expires_at REAL NOT NULL,
                revoked_at REAL
            );
            CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id);
            CREATE TABLE IF NOT EXISTS login_attempts (
                login_key TEXT PRIMARY KEY,
                failure_count INTEGER NOT NULL,
                locked_until REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY,
                kind TEXT NOT NULL CHECK (kind IN ('dm', 'group')),
                name TEXT COLLATE NOCASE,
                dm_key TEXT UNIQUE,
                created_by INTEGER NOT NULL REFERENCES users(id),
                created_at REAL NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS conversations_group_name
                ON conversations(name COLLATE NOCASE) WHERE kind = 'group';
            CREATE TABLE IF NOT EXISTS conversation_members (
                conversation_id INTEGER NOT NULL REFERENCES conversations(id),
                user_id INTEGER NOT NULL REFERENCES users(id),
                role TEXT NOT NULL DEFAULT 'member',
                joined_at REAL NOT NULL,
                PRIMARY KEY (conversation_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY,
                conversation_id INTEGER NOT NULL REFERENCES conversations(id),
                sender_id INTEGER NOT NULL REFERENCES users(id),
                body TEXT NOT NULL,
                created_at REAL NOT NULL,
                kind TEXT NOT NULL DEFAULT 'text',
                audio_mime TEXT,
                audio_data BLOB,
                status TEXT NOT NULL DEFAULT 'sent'
                    CHECK (status IN ('sent', 'delivered'))
            );
            CREATE TABLE IF NOT EXISTS message_deliveries (
                message_id INTEGER NOT NULL REFERENCES messages(id),
                recipient_id INTEGER NOT NULL REFERENCES users(id),
                status TEXT NOT NULL DEFAULT 'sent'
                    CHECK (status IN ('sent', 'delivered')),
                delivered_at REAL,
                PRIMARY KEY (message_id, recipient_id)
            );
            CREATE INDEX IF NOT EXISTS message_deliveries_recipient_status
                ON message_deliveries(recipient_id, status, message_id);
            CREATE INDEX IF NOT EXISTS messages_conversation_id
                ON messages(conversation_id, id);
            """
        )
        columns = {
            row["name"] for row in self._db.execute("PRAGMA table_info(messages)")
        }
        if "kind" not in columns:
            self._db.execute("ALTER TABLE messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'text'")
        if "audio_mime" not in columns:
            self._db.execute("ALTER TABLE messages ADD COLUMN audio_mime TEXT")
        if "audio_data" not in columns:
            self._db.execute("ALTER TABLE messages ADD COLUMN audio_data BLOB")
        self._db.commit()

    def register(self, username, password):
        validate_username(username)
        validate_password(password)
        salt = secrets.token_bytes(16)
        digest = _password_hash(password, salt)
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO users (username, password_salt, password_hash, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (username, salt, digest, time.time()),
                )
                self._db.commit()
            except sqlite3.IntegrityError as exc:
                self._db.rollback()
                raise AuthError("username_taken", "username is already registered") from exc

    def login(self, username, password):
        validate_username(username)
        validate_password(password)
        now = time.time()
        login_key = username.lower()
        with self._lock:
            self._db.execute(
                "DELETE FROM login_attempts WHERE updated_at < ?", (now - 86400,)
            )
            attempt = self._db.execute(
                "SELECT failure_count, locked_until, updated_at FROM login_attempts "
                "WHERE login_key = ?",
                (login_key,),
            ).fetchone()
            if attempt and attempt["locked_until"] > now:
                raise AuthError(
                    "login_limited", "too many failed login attempts; try again later"
                )

            user = self._db.execute(
                "SELECT id, username, password_salt, password_hash FROM users "
                "WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            salt = user["password_salt"] if user else _DUMMY_SALT
            expected = user["password_hash"] if user else _DUMMY_HASH
            candidate = _password_hash(password, salt)
            valid = hmac.compare_digest(candidate, expected) and user is not None
            if not valid:
                failures = attempt["failure_count"] if attempt else 0
                if attempt and now - attempt["updated_at"] >= LOGIN_LOCKOUT_SECONDS:
                    failures = 0
                failures += 1
                locked_until = (
                    now + LOGIN_LOCKOUT_SECONDS
                    if failures >= MAX_LOGIN_FAILURES
                    else 0
                )
                self._db.execute(
                    "INSERT INTO login_attempts (login_key, failure_count, locked_until, updated_at) "
                    "VALUES (?, ?, ?, ?) ON CONFLICT(login_key) DO UPDATE SET "
                    "failure_count=excluded.failure_count, locked_until=excluded.locked_until, "
                    "updated_at=excluded.updated_at",
                    (login_key, failures, locked_until, now),
                )
                self._db.commit()
                if locked_until:
                    raise AuthError(
                        "login_limited",
                        "too many failed login attempts; try again later",
                    )
                raise AuthError("invalid_credentials", "invalid username or password")

            self._db.execute("DELETE FROM login_attempts WHERE login_key = ?", (login_key,))
            self._db.execute(
                "DELETE FROM sessions WHERE expires_at <= ? OR revoked_at IS NOT NULL",
                (now,),
            )
            token = secrets.token_urlsafe(32)
            expires_at = now + SESSION_TTL_SECONDS
            self._db.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (_token_hash(token), user["id"], expires_at),
            )
            self._db.commit()
            return {
                "username": user["username"],
                "token": token,
                "expires_at": expires_at,
                "token_hash": _token_hash(token),
                "user_id": user["id"],
            }

    def resume(self, token):
        if not isinstance(token, str) or not 1 <= len(token) <= 128:
            raise AuthError("invalid_session", "invalid or expired session")
        token_hash = _token_hash(token)
        now = time.time()
        with self._lock:
            row = self._db.execute(
                "SELECT users.id AS user_id, users.username, sessions.expires_at "
                "FROM sessions JOIN users ON users.id = sessions.user_id "
                "WHERE sessions.token_hash = ? AND sessions.revoked_at IS NULL "
                "AND sessions.expires_at > ?",
                (token_hash, now),
            ).fetchone()
        if not row:
            raise AuthError("invalid_session", "invalid or expired session")
        return {
            "username": row["username"],
            "expires_at": row["expires_at"],
            "token_hash": token_hash,
            "user_id": row["user_id"],
        }

    def session_active(self, token_hash):
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM sessions WHERE token_hash = ? "
                "AND revoked_at IS NULL AND expires_at > ?",
                (token_hash, time.time()),
            ).fetchone()
        return row is not None

    def logout(self, token_hash):
        with self._lock:
            self._db.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (time.time(), token_hash),
            )
            self._db.commit()

    def create_direct_message(self, sender_id, recipient_name, body):
        validate_username(recipient_name)
        if (
            not isinstance(body, str)
            or not body.strip()
            or len(body) > MAX_MESSAGE_LENGTH
        ):
            raise AuthError("invalid_text", "message must contain 1-1000 characters")

        now = time.time()
        with self._lock:
            recipient = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (recipient_name,),
            ).fetchone()
            if not recipient:
                raise AuthError("recipient_not_found", "recipient account was not found")
            if recipient["id"] == sender_id:
                raise AuthError("invalid_recipient", "you cannot message yourself")

            first_id, second_id = sorted((sender_id, recipient["id"]))
            dm_key = f"{first_id}:{second_id}"
            try:
                self._db.execute("BEGIN IMMEDIATE")
                conversation = self._db.execute(
                    "SELECT id FROM conversations WHERE dm_key = ?", (dm_key,)
                ).fetchone()
                if conversation is None:
                    cursor = self._db.execute(
                        "INSERT INTO conversations (kind, dm_key, created_by, created_at) "
                        "VALUES ('dm', ?, ?, ?)",
                        (dm_key, sender_id, now),
                    )
                    conversation_id = cursor.lastrowid
                    self._db.executemany(
                        "INSERT INTO conversation_members "
                        "(conversation_id, user_id, joined_at) VALUES (?, ?, ?)",
                        (
                            (conversation_id, sender_id, now),
                            (conversation_id, recipient["id"], now),
                        ),
                    )
                else:
                    conversation_id = conversation["id"]
                cursor = self._db.execute(
                    "INSERT INTO messages "
                    "(conversation_id, sender_id, body, created_at, status) "
                    "VALUES (?, ?, ?, ?, 'sent')",
                    (conversation_id, sender_id, body, now),
                )
                message_id = cursor.lastrowid
                self._db.execute(
                    "INSERT INTO message_deliveries (message_id, recipient_id, status) "
                    "VALUES (?, ?, 'sent')",
                    (message_id, recipient["id"]),
                )
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

            sender = self._db.execute(
                "SELECT username FROM users WHERE id = ?", (sender_id,)
            ).fetchone()
            return {
                "message_id": message_id,
                "conversation_id": conversation_id,
                "from": sender["username"],
                "to": recipient["username"],
                "text": body,
                "ts": now,
                "status": "sent",
                "kind": "dm",
            }

    @staticmethod
    def _validate_audio(audio_mime, audio_data):
        if audio_mime != "audio/wav":
            raise AuthError("invalid_audio_type", "voice notes must use audio/wav")
        if (
            not isinstance(audio_data, bytes)
            or not 1 <= len(audio_data) <= MAX_VOICE_NOTE_BYTES
        ):
            raise AuthError("invalid_audio_size", "voice note must be at most 700000 bytes")
        try:
            with wave.open(io.BytesIO(audio_data), "rb") as wav:
                params = wav.getparams()
                pcm = wav.readframes(params.nframes)
                valid = (
                    params.nchannels == 1
                    and params.sampwidth == 2
                    and params.framerate == 16000
                    and params.comptype == "NONE"
                    and 1 <= params.nframes <= 320_000
                    and len(pcm) == params.nframes * 2
                )
        except (EOFError, wave.Error):
            valid = False
        if not valid:
            raise AuthError(
                "invalid_audio",
                "voice note must be a valid mono 16 kHz 16-bit PCM WAV of at most 20 seconds",
            )

    def create_direct_voice_note(self, sender_id, recipient_name, audio_data):
        validate_username(recipient_name)
        self._validate_audio("audio/wav", audio_data)
        now = time.time()
        with self._lock:
            recipient = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (recipient_name,),
            ).fetchone()
            if not recipient:
                raise AuthError("recipient_not_found", "recipient account was not found")
            if recipient["id"] == sender_id:
                raise AuthError("invalid_recipient", "you cannot send a voice note to yourself")
            first_id, second_id = sorted((sender_id, recipient["id"]))
            dm_key = f"{first_id}:{second_id}"
            try:
                self._db.execute("BEGIN IMMEDIATE")
                conversation = self._db.execute(
                    "SELECT id FROM conversations WHERE dm_key = ?", (dm_key,)
                ).fetchone()
                if conversation is None:
                    cursor = self._db.execute(
                        "INSERT INTO conversations (kind, dm_key, created_by, created_at) "
                        "VALUES ('dm', ?, ?, ?)",
                        (dm_key, sender_id, now),
                    )
                    conversation_id = cursor.lastrowid
                    self._db.executemany(
                        "INSERT INTO conversation_members "
                        "(conversation_id, user_id, joined_at) VALUES (?, ?, ?)",
                        (
                            (conversation_id, sender_id, now),
                            (conversation_id, recipient["id"], now),
                        ),
                    )
                else:
                    conversation_id = conversation["id"]
                cursor = self._db.execute(
                    "INSERT INTO messages "
                    "(conversation_id, sender_id, body, created_at, kind, audio_mime, "
                    "audio_data, status) VALUES (?, ?, '', ?, 'voice', 'audio/wav', ?, 'sent')",
                    (conversation_id, sender_id, now, audio_data),
                )
                message_id = cursor.lastrowid
                self._db.execute(
                    "INSERT INTO message_deliveries (message_id, recipient_id, status) "
                    "VALUES (?, ?, 'sent')",
                    (message_id, recipient["id"]),
                )
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
            sender = self._db.execute(
                "SELECT username FROM users WHERE id = ?", (sender_id,)
            ).fetchone()
        return {
            "message_id": message_id,
            "conversation_id": conversation_id,
            "from": sender["username"],
            "to": recipient["username"],
            "ts": now,
            "status": "sent",
            "kind": "voice",
            "audio_mime": "audio/wav",
            "audio_data": audio_data,
        }

    def pending_messages(self, recipient_id):
        with self._lock:
            rows = self._db.execute(
                "SELECT messages.id AS message_id, messages.conversation_id, "
                "sender.username AS sender_name, recipient.username AS recipient_name, "
                "conversations.kind, conversations.name AS group_name, "
                "messages.body, messages.created_at, messages.kind AS message_kind, "
                "messages.audio_mime, messages.audio_data, delivery.status "
                "FROM messages "
                "JOIN conversations ON conversations.id = messages.conversation_id "
                "JOIN users AS sender ON sender.id = messages.sender_id "
                "JOIN message_deliveries AS delivery ON delivery.message_id = messages.id "
                "JOIN users AS recipient ON recipient.id = delivery.recipient_id "
                "WHERE delivery.recipient_id = ? AND delivery.status = 'sent' "
                "ORDER BY messages.id",
                (recipient_id,),
            ).fetchall()
        return [
            {
                "message_id": row["message_id"],
                "conversation_id": row["conversation_id"],
                "kind": row["kind"],
                "group_name": row["group_name"],
                "from": row["sender_name"],
                "to": row["recipient_name"],
                "text": row["body"],
                "ts": row["created_at"],
                "status": row["status"],
                "message_kind": row["message_kind"],
                "audio_mime": row["audio_mime"],
                "audio_data": row["audio_data"],
            }
            for row in rows
        ]

    def acknowledge_message(self, recipient_id, message_id):
        if isinstance(message_id, bool) or not isinstance(message_id, int) or message_id < 1:
            raise AuthError("invalid_message_id", "message_id must be a positive integer")
        with self._lock:
            row = self._db.execute(
                "SELECT messages.sender_id FROM messages "
                "JOIN message_deliveries ON message_deliveries.message_id = messages.id "
                "WHERE messages.id = ? AND message_deliveries.recipient_id = ?",
                (message_id, recipient_id),
            ).fetchone()
            if not row:
                raise AuthError("message_not_found", "message was not found")
            self._db.execute(
                "UPDATE message_deliveries SET status = 'delivered', delivered_at = ? "
                "WHERE message_id = ? AND recipient_id = ? AND status = 'sent'",
                (time.time(), message_id, recipient_id),
            )
            pending = self._db.execute(
                "SELECT 1 FROM message_deliveries WHERE message_id = ? AND status = 'sent' LIMIT 1",
                (message_id,),
            ).fetchone()
            if not pending:
                self._db.execute(
                    "UPDATE messages SET status = 'delivered' WHERE id = ?",
                    (message_id,),
                )
            self._db.commit()
            sender = self._db.execute(
                "SELECT username FROM users WHERE id = ?", (row["sender_id"],)
            ).fetchone()
        return {"sender": sender["username"], "message_id": message_id}

    def resolve_username(self, username):
        validate_username(username)
        with self._lock:
            user = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
        if not user:
            raise AuthError("user_not_found", "user account was not found")
        return {"user_id": user["id"], "username": user["username"]}

    def direct_history(self, user_id, peer_name, limit=50):
        validate_username(peer_name)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AuthError("invalid_limit", "history limit must be between 1 and 100")
        with self._lock:
            peer = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (peer_name,),
            ).fetchone()
            if not peer:
                raise AuthError("recipient_not_found", "conversation was not found")
            first_id, second_id = sorted((user_id, peer["id"]))
            conversation = self._db.execute(
                "SELECT id FROM conversations WHERE kind = 'dm' AND dm_key = ?",
                (f"{first_id}:{second_id}",),
            ).fetchone()
            if conversation is None:
                return {
                    "conversation_id": None,
                    "peer": peer["username"],
                    "kind": "dm",
                    "messages": [],
                }
            membership = self._db.execute(
                "SELECT 1 FROM conversation_members "
                "WHERE conversation_id = ? AND user_id = ?",
                (conversation["id"], user_id),
            ).fetchone()
            if not membership:
                raise AuthError("forbidden", "you are not a member of this conversation")
            rows = self._db.execute(
                "SELECT messages.id AS message_id, sender.username AS sender_name, "
                "recipient.username AS recipient_name, messages.body, messages.created_at, "
                "messages.status, messages.kind AS message_kind, messages.audio_mime "
                "FROM messages "
                "JOIN users AS sender ON sender.id = messages.sender_id "
                "JOIN message_deliveries AS delivery ON delivery.message_id = messages.id "
                "JOIN users AS recipient ON recipient.id = delivery.recipient_id "
                "WHERE messages.conversation_id = ? ORDER BY messages.id DESC LIMIT ?",
                (conversation["id"], limit),
            ).fetchall()
        rows = list(reversed(rows))
        return {
            "conversation_id": conversation["id"],
            "peer": peer["username"],
            "kind": "dm",
            "messages": [
                {
                    "message_id": row["message_id"],
                    "from": row["sender_name"],
                    "to": row["recipient_name"],
                    "text": row["body"],
                    "ts": row["created_at"],
                    "status": row["status"],
                    "kind": row["message_kind"],
                    "audio_mime": row["audio_mime"],
                }
                for row in rows
            ],
        }

    def list_direct_conversations(self, user_id):
        with self._lock:
            direct_rows = self._db.execute(
                "SELECT conversations.id AS conversation_id, peer.username AS peer, "
                "CASE WHEN last_message.kind = 'voice' THEN 'Voice note' "
                    "ELSE last_message.body END AS last_message, "
                "last_message.created_at AS ts "
                "FROM conversation_members AS mine "
                "JOIN conversations ON conversations.id = mine.conversation_id "
                "JOIN conversation_members AS theirs "
                    "ON theirs.conversation_id = conversations.id AND theirs.user_id != mine.user_id "
                "JOIN users AS peer ON peer.id = theirs.user_id "
                "LEFT JOIN messages AS last_message ON last_message.id = ("
                    "SELECT id FROM messages WHERE conversation_id = conversations.id "
                    "ORDER BY id DESC LIMIT 1) "
                "WHERE mine.user_id = ? AND conversations.kind = 'dm' "
                "ORDER BY COALESCE(last_message.created_at, conversations.created_at) DESC",
                (user_id,),
            ).fetchall()
            group_rows = self._db.execute(
                "SELECT conversations.id AS conversation_id, conversations.name, "
                "CASE WHEN last_message.kind = 'voice' THEN 'Voice note' "
                    "ELSE last_message.body END AS last_message, "
                "last_message.created_at AS ts "
                "FROM conversation_members "
                "JOIN conversations ON conversations.id = conversation_members.conversation_id "
                "LEFT JOIN messages AS last_message ON last_message.id = ("
                    "SELECT id FROM messages WHERE conversation_id = conversations.id "
                    "ORDER BY id DESC LIMIT 1) "
                "WHERE conversation_members.user_id = ? AND conversations.kind = 'group' "
                "ORDER BY COALESCE(last_message.created_at, conversations.created_at) DESC",
                (user_id,),
            ).fetchall()
        conversations = [
            {
                "conversation_id": row["conversation_id"],
                "kind": "dm",
                "username": row["peer"],
                "last_message": row["last_message"],
                "ts": row["ts"],
            }
            for row in direct_rows
        ]
        conversations.extend(
            {
                "conversation_id": row["conversation_id"],
                "kind": "group",
                "name": row["name"],
                "last_message": row["last_message"],
                "ts": row["ts"],
            }
            for row in group_rows
        )
        return sorted(
            conversations,
            key=lambda item: item["ts"] or 0,
            reverse=True,
        )

    def create_group(self, creator_id, name):
        if (
            not isinstance(name, str)
            or not 1 <= len(name.strip()) <= 50
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
        ):
            raise AuthError("invalid_group_name", "group name must be 1-50 characters")
        name = name.strip()
        now = time.time()
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                cursor = self._db.execute(
                    "INSERT INTO conversations (kind, name, created_by, created_at) "
                    "VALUES ('group', ?, ?, ?)",
                    (name, creator_id, now),
                )
                group_id = cursor.lastrowid
                self._db.execute(
                    "INSERT INTO conversation_members "
                    "(conversation_id, user_id, role, joined_at) VALUES (?, ?, 'admin', ?)",
                    (group_id, creator_id, now),
                )
                self._db.commit()
            except sqlite3.IntegrityError as exc:
                self._db.rollback()
                raise AuthError("group_name_taken", "a group with that name already exists") from exc
            return {"group_id": group_id, "name": name}

    def _require_group_admin(self, group_id, user_id):
        group = self._db.execute(
            "SELECT id, name FROM conversations WHERE id = ? AND kind = 'group'",
            (group_id,),
        ).fetchone()
        if not group:
            raise AuthError("group_not_found", "group was not found")
        member = self._db.execute(
            "SELECT role FROM conversation_members WHERE conversation_id = ? AND user_id = ?",
            (group_id, user_id),
        ).fetchone()
        if not member or member["role"] != "admin":
            raise AuthError("forbidden", "only a group admin can manage members")
        return group

    @staticmethod
    def _validate_group_id(group_id):
        if isinstance(group_id, bool) or not isinstance(group_id, int) or group_id < 1:
            raise AuthError("invalid_group_id", "group_id must be a positive integer")

    def add_group_member(self, actor_id, group_id, username):
        self._validate_group_id(group_id)
        validate_username(username)
        with self._lock:
            group = self._require_group_admin(group_id, actor_id)
            user = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if not user:
                raise AuthError("user_not_found", "user account was not found")
            try:
                self._db.execute(
                    "INSERT INTO conversation_members "
                    "(conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)",
                    (group_id, user["id"], time.time()),
                )
            except sqlite3.IntegrityError as exc:
                self._db.rollback()
                raise AuthError("already_member", "user is already a group member") from exc
            self._db.commit()
            return {"group_id": group_id, "name": group["name"], "username": user["username"]}

    def remove_group_member(self, actor_id, group_id, username):
        self._validate_group_id(group_id)
        validate_username(username)
        with self._lock:
            group = self._require_group_admin(group_id, actor_id)
            user = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if not user:
                raise AuthError("user_not_found", "user account was not found")
            member = self._db.execute(
                "SELECT role FROM conversation_members "
                "WHERE conversation_id = ? AND user_id = ?",
                (group_id, user["id"]),
            ).fetchone()
            if not member:
                raise AuthError("not_member", "user is not a group member")
            admin_count = self._db.execute(
                "SELECT COUNT(*) FROM conversation_members "
                "WHERE conversation_id = ? AND role = 'admin'",
                (group_id,),
            ).fetchone()[0]
            if member["role"] == "admin" and admin_count == 1:
                raise AuthError("last_admin", "promote another admin before removing this admin")
            self._db.execute(
                "DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?",
                (group_id, user["id"]),
            )
            self._db.execute(
                "DELETE FROM message_deliveries WHERE recipient_id = ? AND message_id IN "
                "(SELECT id FROM messages WHERE conversation_id = ?)",
                (user["id"], group_id),
            )
            self._db.execute(
                "UPDATE messages SET status = 'delivered' WHERE conversation_id = ? "
                "AND status = 'sent' AND NOT EXISTS ("
                    "SELECT 1 FROM message_deliveries "
                    "WHERE message_deliveries.message_id = messages.id "
                    "AND message_deliveries.status = 'sent')",
                (group_id,),
            )
            self._db.commit()
            return {"group_id": group_id, "name": group["name"], "username": user["username"]}

    def set_group_admin(self, actor_id, group_id, username):
        self._validate_group_id(group_id)
        validate_username(username)
        with self._lock:
            group = self._require_group_admin(group_id, actor_id)
            user = self._db.execute(
                "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if not user:
                raise AuthError("user_not_found", "user account was not found")
            cursor = self._db.execute(
                "UPDATE conversation_members SET role = 'admin' "
                "WHERE conversation_id = ? AND user_id = ?",
                (group_id, user["id"]),
            )
            if cursor.rowcount == 0:
                raise AuthError("not_member", "user is not a group member")
            self._db.commit()
            return {"group_id": group_id, "name": group["name"], "username": user["username"]}

    def group_members(self, user_id, group_id):
        self._validate_group_id(group_id)
        with self._lock:
            group = self._db.execute(
                "SELECT id, name FROM conversations WHERE id = ? AND kind = 'group'",
                (group_id,),
            ).fetchone()
            if not group:
                raise AuthError("group_not_found", "group was not found")
            membership = self._db.execute(
                "SELECT 1 FROM conversation_members "
                "WHERE conversation_id = ? AND user_id = ?",
                (group_id, user_id),
            ).fetchone()
            if not membership:
                raise AuthError("forbidden", "you are not a member of this group")
            rows = self._db.execute(
                "SELECT users.username, conversation_members.role "
                "FROM conversation_members JOIN users ON users.id = conversation_members.user_id "
                "WHERE conversation_members.conversation_id = ? ORDER BY users.username",
                (group_id,),
            ).fetchall()
        return {
            "group_id": group_id,
            "name": group["name"],
            "members": [{"username": row["username"], "role": row["role"]} for row in rows],
        }

    def create_group_message(self, sender_id, group_id, body):
        self._validate_group_id(group_id)
        if (
            not isinstance(body, str)
            or not body.strip()
            or len(body) > MAX_MESSAGE_LENGTH
        ):
            raise AuthError("invalid_text", "message must contain 1-1000 characters")
        now = time.time()
        with self._lock:
            group = self._db.execute(
                "SELECT id, name FROM conversations WHERE id = ? AND kind = 'group'",
                (group_id,),
            ).fetchone()
            if not group:
                raise AuthError("group_not_found", "group was not found")
            members = self._db.execute(
                "SELECT user_id FROM conversation_members "
                "WHERE conversation_id = ?",
                (group_id,),
            ).fetchall()
            if sender_id not in {row["user_id"] for row in members}:
                raise AuthError("forbidden", "you are not a member of this group")
            recipients = [row["user_id"] for row in members if row["user_id"] != sender_id]
            try:
                self._db.execute("BEGIN IMMEDIATE")
                cursor = self._db.execute(
                    "INSERT INTO messages "
                    "(conversation_id, sender_id, body, created_at, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        group_id,
                        sender_id,
                        body,
                        now,
                        "sent" if recipients else "delivered",
                    ),
                )
                message_id = cursor.lastrowid
                self._db.executemany(
                    "INSERT INTO message_deliveries (message_id, recipient_id, status) "
                    "VALUES (?, ?, 'sent')",
                    [(message_id, recipient_id) for recipient_id in recipients],
                )
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
            sender = self._db.execute(
                "SELECT username FROM users WHERE id = ?", (sender_id,)
            ).fetchone()
        return {
            "message_id": message_id,
            "conversation_id": group_id,
            "group_id": group_id,
            "group_name": group["name"],
            "from": sender["username"],
            "text": body,
            "ts": now,
            "status": "sent" if recipients else "delivered",
            "kind": "group",
        }

    def create_group_voice_note(self, sender_id, group_id, audio_data):
        self._validate_group_id(group_id)
        self._validate_audio("audio/wav", audio_data)
        now = time.time()
        with self._lock:
            group = self._db.execute(
                "SELECT id, name FROM conversations WHERE id = ? AND kind = 'group'",
                (group_id,),
            ).fetchone()
            if not group:
                raise AuthError("group_not_found", "group was not found")
            members = self._db.execute(
                "SELECT user_id FROM conversation_members WHERE conversation_id = ?",
                (group_id,),
            ).fetchall()
            if sender_id not in {row["user_id"] for row in members}:
                raise AuthError("forbidden", "you are not a member of this group")
            recipients = [row["user_id"] for row in members if row["user_id"] != sender_id]
            try:
                self._db.execute("BEGIN IMMEDIATE")
                cursor = self._db.execute(
                    "INSERT INTO messages "
                    "(conversation_id, sender_id, body, created_at, kind, audio_mime, "
                    "audio_data, status) VALUES (?, ?, '', ?, 'voice', 'audio/wav', ?, ?)",
                    (
                        group_id,
                        sender_id,
                        now,
                        audio_data,
                        "sent" if recipients else "delivered",
                    ),
                )
                message_id = cursor.lastrowid
                self._db.executemany(
                    "INSERT INTO message_deliveries (message_id, recipient_id, status) "
                    "VALUES (?, ?, 'sent')",
                    [(message_id, recipient_id) for recipient_id in recipients],
                )
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
            sender = self._db.execute(
                "SELECT username FROM users WHERE id = ?", (sender_id,)
            ).fetchone()
        return {
            "message_id": message_id,
            "conversation_id": group_id,
            "group_id": group_id,
            "group_name": group["name"],
            "from": sender["username"],
            "ts": now,
            "status": "sent" if recipients else "delivered",
            "kind": "voice",
            "conversation_kind": "group",
            "audio_mime": "audio/wav",
            "audio_data": audio_data,
        }

    def get_voice_note(self, user_id, message_id):
        if isinstance(message_id, bool) or not isinstance(message_id, int) or message_id < 1:
            raise AuthError("invalid_message_id", "message_id must be a positive integer")
        with self._lock:
            row = self._db.execute(
                "SELECT messages.id, messages.conversation_id, messages.kind, "
                "messages.audio_mime, messages.audio_data, conversations.kind AS conversation_kind, "
                "conversations.name, sender.username AS sender_name "
                "FROM messages JOIN conversations ON conversations.id = messages.conversation_id "
                "JOIN users AS sender ON sender.id = messages.sender_id "
                "WHERE messages.id = ?",
                (message_id,),
            ).fetchone()
            if not row:
                raise AuthError("message_not_found", "message was not found")
            if row["kind"] != "voice":
                raise AuthError("not_voice_note", "message is not a voice note")
            membership = self._db.execute(
                "SELECT 1 FROM conversation_members "
                "WHERE conversation_id = ? AND user_id = ?",
                (row["conversation_id"], user_id),
            ).fetchone()
            if not membership:
                raise AuthError("forbidden", "you are not a member of this conversation")
        return {
            "message_id": row["id"],
            "conversation_id": row["conversation_id"],
            "conversation_kind": row["conversation_kind"],
            "group_name": row["name"],
            "from": row["sender_name"],
            "audio_mime": row["audio_mime"],
            "audio_data": row["audio_data"],
        }

    def group_history(self, user_id, group_id, limit=50):
        self._validate_group_id(group_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AuthError("invalid_limit", "history limit must be between 1 and 100")
        with self._lock:
            group = self._db.execute(
                "SELECT id, name FROM conversations WHERE id = ? AND kind = 'group'",
                (group_id,),
            ).fetchone()
            if not group:
                raise AuthError("group_not_found", "group was not found")
            membership = self._db.execute(
                "SELECT 1 FROM conversation_members "
                "WHERE conversation_id = ? AND user_id = ?",
                (group_id, user_id),
            ).fetchone()
            if not membership:
                raise AuthError("forbidden", "you are not a member of this group")
            rows = self._db.execute(
                "SELECT messages.id AS message_id, users.username AS sender_name, "
                "messages.body, messages.created_at, messages.status, "
                "messages.kind AS message_kind, messages.audio_mime "
                "FROM messages JOIN users ON users.id = messages.sender_id "
                "WHERE messages.conversation_id = ? ORDER BY messages.id DESC LIMIT ?",
                (group_id, limit),
            ).fetchall()
        return {
            "kind": "group",
            "group_id": group_id,
            "name": group["name"],
            "messages": [
                {
                    "message_id": row["message_id"],
                    "from": row["sender_name"],
                    "text": row["body"],
                    "ts": row["created_at"],
                    "status": row["status"],
                    "kind": row["message_kind"],
                    "audio_mime": row["audio_mime"],
                }
                for row in reversed(rows)
            ],
        }
