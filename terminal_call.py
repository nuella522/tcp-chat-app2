"""Optional terminal audio transport using the LiveKit RTC SDK."""
import asyncio
import threading


class CallSession:
    def __init__(self, call_message, send_control):
        self.group_id = call_message["group_id"]
        self.group_name = call_message["group_name"]
        self.call_id = call_message["call_id"]
        self._send_control = send_control
        self._thread = None
        self._loop = None
        self._stop_event = None
        self._stop_requested = threading.Event()

    def start(self, call_message):
        self._thread = threading.Thread(
            target=self._run,
            args=(call_message["url"], call_message["token"]),
            name="livekit-audio-call",
            daemon=True,
        )
        self._thread.start()

    def stop(self):
        self._stop_requested.set()
        if self._loop is not None and self._stop_event is not None:
            self._loop.call_soon_threadsafe(self._stop_event.set)

    def _notify_server(self):
        try:
            self._send_control({
                "type": "call_leave",
                "group_id": self.group_id,
                "call_id": self.call_id,
            })
        except OSError as exc:
            print(f"\n! Could not notify the chat server that the call ended: {exc}")

    def _run(self, url, token):
        try:
            asyncio.run(self._run_async(url, token))
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            print(f"\n! Audio call failed: {exc}")
            self._notify_server()

    async def _run_async(self, url, token):
        from livekit import rtc

        loop = asyncio.get_running_loop()
        self._loop = loop
        self._stop_event = asyncio.Event()
        if self._stop_requested.is_set():
            self._stop_event.set()

        room = rtc.Room(loop=loop)
        media = rtc.MediaDevices(loop=loop)
        capture = None
        output = None
        try:
            capture = media.open_input()
            output = media.open_output()
            await output.start()

            def on_track_subscribed(track, publication, participant):
                if track.kind == rtc.TrackKind.KIND_AUDIO:
                    asyncio.create_task(output.add_track(track))

            def on_track_unsubscribed(track, publication, participant):
                if track.kind == rtc.TrackKind.KIND_AUDIO:
                    asyncio.create_task(output.remove_track(track))

            def on_disconnected(_reason):
                if not self._stop_requested.is_set():
                    self._notify_server()
                self._stop_event.set()

            room.on("track_subscribed", on_track_subscribed)
            room.on("track_unsubscribed", on_track_unsubscribed)
            room.on("disconnected", on_disconnected)
            try:
                await room.connect(url, token)
            except rtc.ConnectError as exc:
                raise RuntimeError(f"LiveKit connection failed: {exc}") from exc
            local_track = rtc.LocalAudioTrack.create_audio_track(
                "microphone", capture.source
            )
            await room.local_participant.publish_track(local_track)
            print(f"\n* Joined audio call: {self.group_name}. Use /call leave to hang up.")
            await self._stop_event.wait()
        finally:
            await room.disconnect()
            if output is not None:
                await output.aclose()
            if capture is not None:
                await capture.aclose()
            self._loop = None
            self._stop_event = None


_session = None
_session_lock = threading.Lock()


def start_call(call_message, send_control):
    global _session
    with _session_lock:
        if _session is not None and _session._thread.is_alive():
            print("\n! Leave the current call before joining another.")
            send_control({
                "type": "call_leave",
                "group_id": call_message["group_id"],
                "call_id": call_message["call_id"],
            })
            return
        _session = CallSession(call_message, send_control)
        _session.start(call_message)


def stop_call(notify_server=True):
    with _session_lock:
        current = _session
        if current is None:
            return
        if notify_server:
            current._notify_server()
        current.stop()
