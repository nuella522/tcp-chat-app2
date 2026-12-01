# TCP Multi-User Chat

Python 3.12. The threaded TCP server and browser WebSocket bridge share one
newline-delimited JSON protocol and handler. The server uses the standard
library; terminal microphone/audio support is optional and uses `sounddevice`
and NumPy.

## Stage (a): accounts and authentication

Run the server:

    python server.py

Run a terminal client in another shell:

    python client.py 127.0.0.1 5000

The client supports `/register <username>`, `/login <username>`, `/logout`,
`/dm <user> <text>`, `/history <user>`, `/chats`, `/users`, and `/quit`. It
prompts for passwords without echoing them. For quick use, an optional third
client argument supplies the default username, for example
`python client.py 127.0.0.1 5000 alice`.
Group commands are `/group create <name>`, `/group add <id> <user>`,
`/group remove <id> <user>`, `/group admin <id> <user>`,
`/group members <id>`, `/group msg <id> <text>`, and
`/group voice <id>`. Voice commands are `/voice <user>` and
`/voiceplay <message_id>`. Group audio call commands are `/call <group_id>` to
start a call, `/call accept <group_id>`, `/call decline <group_id>`, and
`/call leave`. For terminal recording and playback, install the audio
dependencies with `pip install -r requirements-audio.txt`; for calls, install
`pip install -r requirements-call.txt`.

Usernames are 3-16 ASCII letters, digits, or underscores and are unique
without regard to case. Passwords must be 12-128 characters and cannot contain
control characters. Passwords are stored as PBKDF2-HMAC-SHA256 hashes with
independent random salts (600,000 iterations), never as plaintext. Five
consecutive failed logins temporarily lock that username for five minutes.

SQLite stores accounts and session metadata. `DB_PATH` selects the database
file (default `messenger.sqlite3`, separate from the existing `chat.sqlite3`).
`SESSION_TTL_SECONDS` sets session lifetime
(default 86400 seconds). A random session token is returned at login; only its
SHA-256 hash is stored. The connection is authenticated after login and the
server checks session validity on each request. A reconnecting client can send
the token in a `resume` request. `logout` revokes the token.

### Authentication protocol

Every request and response is one UTF-8 JSON object followed by `\n`.

| Type | Direction | Fields | Example | Errors |
|---|---|---|---|---|
| `register` | client → server | `username`, `password` | `{"type":"register","username":"alice","password":"..."}` | `invalid_username`, `invalid_password`, `username_taken` |
| `registered` | server → client | `username` | `{"type":"registered","username":"alice"}` | — |
| `login` | client → server | `username`, `password` | `{"type":"login","username":"alice","password":"..."}` | `invalid_credentials`, `login_limited`, validation errors |
| `login_ok` | server → client | `username`, `token`, `expires_at` | `{"type":"login_ok","username":"alice","token":"...","expires_at":...}` | — |
| `resume` | client → server | `token` | `{"type":"resume","token":"..."}` | `invalid_session` |
| `session_ok` | server → client | `username`, `expires_at` | `{"type":"session_ok","username":"alice","expires_at":...}` | — |
| `logout` | client → server | none | `{"type":"logout"}` | — |
| `logged_out` | server → client | none | `{"type":"logged_out"}` | — |
| `dm` | client → server | `to`, `text` | `{"type":"dm","to":"bob","text":"Hi"}` | invalid recipient/text |
| `dm` | server → recipient | `message_id`, `conversation_id`, `from`, `to`, `text`, `ts`, `status` | `{"type":"dm","message_id":12,"from":"alice","to":"bob","text":"Hi","status":"sent"}` | — |
| `dm_sent` | server → sender | `message_id`, `conversation_id`, `to`, `ts`, `status` | `{"type":"dm_sent","message_id":12,"to":"bob","status":"sent"}` | — |
| `ack` | client → server | `message_id` | `{"type":"ack","message_id":12}` | invalid or unauthorized message ID |
| `delivery_update` | server → sender | `message_id`, `status` | `{"type":"delivery_update","message_id":12,"status":"delivered"}` | — |
| `history` | client → server | `user`, optional `limit` | `{"type":"history","user":"bob","limit":50}` | invalid user/limit |
| `history` | server → client | `peer`, `conversation_id`, `messages` | `{"type":"history","peer":"bob","messages":[...]}` | — |
| `conversations` | client → server | none | `{"type":"conversations"}` | — |
| `conversations` | server → client | `conversations` | `{"type":"conversations","conversations":[...]}` | — |
| `group_create` | client → server | `name` | `{"type":"group_create","name":"project team"}` | invalid or duplicate name |
| `group_created` | server → client | `group_id`, `name` | `{"type":"group_created","group_id":4,"name":"project team"}` | — |
| `group_add`, `group_remove`, `group_admin` | client → server | `group_id`, `user` | `{"type":"group_add","group_id":4,"user":"carol"}` | non-admin, unknown user/group |
| `group_members` | client → server | `group_id` | `{"type":"group_members","group_id":4}` | non-member |
| `group_msg` | client → server | `group_id`, `text` | `{"type":"group_msg","group_id":4,"text":"Hello team"}` | non-member, invalid text |
| `group_msg` | server → members | `message_id`, `group_id`, `group_name`, `from`, `text`, `ts`, `status` | `{"type":"group_msg","group_id":4,"from":"alice","text":"Hello team"}` | — |
| `voice_note` | client → server | exactly one of `to` or `group_id`, `audio_b64` | `{"type":"voice_note","to":"bob","audio_b64":"..."}` | invalid WAV, unauthorized conversation, over size limit |
| `voice_note` | server → recipient/members | `message_id`, `from`, conversation fields, `audio_mime`, `audio_b64` | `{"type":"voice_note","message_id":12,"from":"alice","audio_mime":"audio/wav","audio_b64":"..."}` | — |
| `voice_note_sent` | server → sender | `message_id`, `conversation_id`, `status` | `{"type":"voice_note_sent","message_id":12,"status":"sent"}` | — |
| `voice_get` | client → server | `message_id` | `{"type":"voice_get","message_id":12}` | non-member, unknown/non-voice message |
| `voice_data` | server → client | `message_id`, `audio_mime`, `audio_b64` | `{"type":"voice_data","message_id":12,"audio_mime":"audio/wav","audio_b64":"..."}` | — |
| `call_start` | client → server | `group_id` | `{"type":"call_start","group_id":4}` | non-member, active call, LiveKit unavailable |
| `call_invite` | server → online group members | `group_id`, `call_id`, `group_name`, `from` | `{"type":"call_invite","group_id":4,"call_id":"...","from":"alice"}` | — |
| `call_accept`, `call_decline` | client → server | `group_id`, `call_id` | `{"type":"call_accept","group_id":4,"call_id":"..."}` | non-member, stale invitation, call full |
| `call_token` | server → accepted client | `group_id`, `call_id`, `url`, `room`, `token`, `participant_limit` | `{"type":"call_token","group_id":4,"call_id":"...","room":"chat-group-4-...","token":"...","participant_limit":8}` | — |
| `call_leave` | client → server | `group_id`, `call_id` | `{"type":"call_leave","group_id":4,"call_id":"..."}` | non-member, not in call |
| `call_ended`, `call_declined`, `call_participant_left` | server → call participants/invitees | group/call identifiers and event details | `{"type":"call_ended","group_id":4,"call_id":"...","reason":"call ended"}` | — |
| `dm_call_start` | browser → server | `peer` | `{"type":"dm_call_start","peer":"bob"}` | unknown peer, offline peer, active call |
| `dm_call_accept`, `dm_call_decline` | browser → server | `peer`, `call_id` | `{"type":"dm_call_accept","peer":"alice","call_id":"..."}` | stale invite, not invited |
| `dm_call_leave` | browser → server | `peer`, `call_id` | `{"type":"dm_call_leave","peer":"bob","call_id":"..."}` | stale call, not a participant |
| `call_invite`, `call_token` | server → browser | `kind:"dm"`, `peer`, `call_id`, room credentials | `{"type":"call_invite","kind":"dm","peer":"alice","call_id":"..."}` | online peer only |
| `error` | server → client | `code`, `reason` | `{"type":"error","code":"authentication_required","reason":"..."}` | malformed or unauthorized requests |

## Stage (b): private messages

Direct messages are stored in SQLite whether the recipient is online or not.
Offline messages are sent after the recipient logs in. The recipient client
acknowledges each message; the sender then receives a `delivery_update`.
Until acknowledged, messages remain queued and can be delivered again on a
later login (at-least-once delivery, so clients should tolerate duplicates).
History is limited to the conversation members, and `/chats` lists existing
direct conversations.

The old authenticated public room is retained temporarily for compatibility;
group conversations are now available. Group creators are admins; only admins
can add, remove, or promote members. Removed members lose access to group
history and queued group messages. Every group read/send operation checks
membership on the server.

Voice notes are recorded as mono 16 kHz, 16-bit PCM WAV, limited to 20 seconds
and 700 KB. They are stored in SQLite and use the same offline queue and
recipient acknowledgement as text messages. The browser records through the
Web Audio API; terminal recording/playback requires the optional audio
dependencies above and a working microphone/speaker. Voice-note blobs are not
encrypted at rest or in transit by this application.

The browser client has account forms, searchable conversations, private and
group chat views, history, group management, voice notes, and responsive
mobile navigation. Open
`http://localhost:8080/` after starting the server. It uses the same WebSocket
handler and JSON messages as the terminal client.

## Audio calls

Live audio uses a separate LiveKit SFU; the chat server never relays audio.
For a local Windows test, install the LiveKit Server executable from the
[official releases](https://github.com/livekit/livekit/releases/latest), then
start it in a separate PowerShell window:

    livekit-server --dev

Development mode uses the test credentials `devkey` / `secret`. In a second
PowerShell window, set them only for this local development session and run
the chat server:

    $env:LIVEKIT_URL = "ws://127.0.0.1:7880"
    $env:LIVEKIT_API_KEY = "devkey"
    $env:LIVEKIT_API_SECRET = "secret"
    python server.py

Open `http://localhost:8080/` in two browser profiles, create two accounts, and
start a call from a private chat or a group. The other account or online group
members receive an invitation. For a private call, only the selected peer can
accept, and the LiveKit room is limited to two participants. These development
credentials must never be used in production.

The LiveKit server must be reachable by both clients. For production, use a
`wss://` URL with valid TLS and configure LiveKit/TURN for the deployment's
network. Keep the API secret private and set it only as a server environment
variable (for Railway, add it to the service's Variables). The application limits group call rooms to eight participants and private call
rooms to two. Group access is granted only after checking current membership;
private call invitations are bound to the named peer. Joining a call starts
media immediately. Taking the initiator out of a group call ends it for the
group. Removing a member ends any active group call so stale membership cannot
continue through the app clients.

In the browser, open a private chat or group and choose **Start audio call**.
Invitees can accept or decline in the call banner; **Mute** and **Leave audio
call** control the current session. The page loads the pinned LiveKit browser SDK from
jsDelivr, so the browser needs access to that CDN unless the SDK is self-hosted.
Microphone access requires HTTPS or localhost. In the terminal, use
`/call <group_id>` to start, `/call accept <group_id>` or
`/call decline <group_id>` to respond, and `/call leave` to hang up. Terminal
calling also needs a working microphone and speaker plus the optional package
listed in `requirements-call.txt`.

Calls are live (not stored or delivered offline). Call invites are sent only
when the peer or group members are currently connected to the chat server.
Active-call signaling state is in memory, so a server restart ends app-side
calls. The browser and terminal SDKs
connect directly to LiveKit using short-lived, room-scoped tokens; those
tokens are not written to the database or logs. Tokens allow microphone audio
publishing only; they do not grant camera or screen-share publishing.

## Tests

    python run_tests.py

This runs registration and authentication, rate limiting, unauthenticated
requests, split/combined TCP framing, offline DM delivery and acknowledgements,
history, group roles and member authorization, WAV note delivery/history
authorization, LiveKit token signatures and group-call authorization,
reconnect handling, and the shared TCP/WebSocket handler. Each individual test
script can also be run directly.

## Docker and storage

Build and run locally:

    docker build -t tcp-chat .
    docker run --rm -p 5000:5000 -p 8080:8080 -v chat-data:/data tcp-chat

The container uses `CHAT_HOST`, `CHAT_PORT`, `WEB_PORT`, and `DB_PATH`.
Attach a persistent Railway volume at `/data` and set `DB_PATH=/data/messenger.sqlite3`
to keep accounts and future message history across redeploys. Without a
persistent volume, SQLite data on the container filesystem can disappear when
Railway replaces the container.

## Deploy to Railway

1. Push this project to a GitHub repository and create a Railway project from
   that repository. Railway will build the root `Dockerfile`.
2. In the service's **Variables**, set:

       CHAT_HOST=0.0.0.0
       CHAT_PORT=5000
       DB_PATH=/data/messenger.sqlite3
       LIVEKIT_URL=wss://your-livekit-host
       LIVEKIT_API_KEY=your-livekit-api-key
       LIVEKIT_API_SECRET=your-livekit-api-secret

   Do not set `WEB_PORT` unless you deliberately want to override Railway's
   assigned `PORT`. The server uses `PORT` for the browser HTTP/WebSocket
   listener and falls back to 8080 for local runs.
3. Add a Railway **Volume** to the service, mount it at `/data`, and keep the
   `DB_PATH` setting above. Without the volume, SQLite accounts and messages
   can disappear when Railway redeploys or replaces the container.
4. In **Networking**, generate a public domain for the web service. Open that
   HTTPS URL; the browser automatically uses secure WebSockets (`wss://`).
   Verify the service's `/health` endpoint responds with `ok`.
5. To expose the separate raw TCP client, configure Railway TCP Proxy for
   container port 5000 if your plan supports it. The browser app does not need
   that TCP proxy.
6. Configure LiveKit separately. For production calls, use a reachable LiveKit
   deployment with TLS (`wss://`) and TURN support, or LiveKit Cloud. The
   LiveKit API secret belongs only in Railway's server-side Variables. A
   Railway web service alone is not enough for WebRTC media if the SFU's
   signaling and media ports are not publicly reachable.

After deployment, create accounts in the browser and test chats, voice notes,
then calls between two members. Do not use LiveKit's `--dev` key/secret in
production. Browser call audio also requires the LiveKit JavaScript CDN to be
reachable by users (or self-host the pinned SDK asset).

## Security limitations

This application does not currently provide TLS itself. Without TLS, passwords,
session tokens, and chat messages cross the network in plaintext and can be
observed or modified by someone able to intercept traffic. Production traffic
should use TLS at a trusted reverse proxy/platform endpoint (HTTPS/WSS); raw
TCP clients need a TLS-enabled endpoint or a TLS tunnel. A Railway volume
addresses persistence, not transport security.

LiveKit encrypts WebRTC media in transit between a client and the SFU, but the
SFU can access the media. Use TLS for the chat connection too: otherwise
short-lived call tokens and all other chat protocol data are exposed on that
connection.
