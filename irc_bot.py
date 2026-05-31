#!/usr/bin/env python3
"""
irc_bot.py — Persistent IRC security alert bot for #services.

Architecture (asyncio, event-driven, zero busy-wait):
  IRCProtocol  — asyncio.Protocol; handles the raw IRC byte stream
  PipeReader   — watches the named FIFO via loop.add_reader()
  AlertBot     — owns the queue, orchestrates (re)connection and dispatch

IPC: irc_alert.py writes a message line to PIPE_PATH.
Run via systemd: swaygo-irc-bot.service
"""
import asyncio
import logging
import os
import signal
import ssl
import stat

# ── Configuration ─────────────────────────────────────────────────────────────
IRC_HOST        = "irc.swaygo.fr"
IRC_PORT        = 6697
IRC_NICK        = "SwaygoAlert"
IRC_CHANNEL     = "#services"
PIPE_PATH       = "/home/debian/webs/swaygo-dev/irc-alert.pipe"
RECONNECT_DELAY = 15   # seconds between reconnect attempts

log = logging.getLogger("irc_bot")


# ── IRC Protocol ──────────────────────────────────────────────────────────────

class IRCProtocol(asyncio.Protocol):
    """Handles the raw IRC connection: framing, PING/PONG, registration."""

    def __init__(self, bot: "AlertBot") -> None:
        self.bot       = bot
        self._buf      = ""
        self.transport: asyncio.Transport | None = None

    # ── asyncio.Protocol callbacks ────────────────────────────────────────────

    def connection_made(self, transport: asyncio.Transport) -> None:
        self.transport = transport
        log.info("TCP connection established — registering nick")
        self._send(f"NICK {IRC_NICK}")
        self._send("USER bot 0 * :Security Alert Bot")

    def data_received(self, data: bytes) -> None:
        self._buf += data.decode("utf-8", errors="replace")
        while "\r\n" in self._buf:
            line, self._buf = self._buf.split("\r\n", 1)
            self._handle_line(line)

    def connection_lost(self, exc: Exception | None) -> None:
        log.warning("Connection lost: %s", exc)
        self.transport = None
        self.bot.on_disconnected()

    # ── IRC line dispatch ─────────────────────────────────────────────────────

    def _handle_line(self, line: str) -> None:
        log.debug("<< %s", line)
        if line.startswith("PING"):
            self._send("PONG " + line[5:])
        elif " 001 " in line:
            log.info("Registered — joining %s", IRC_CHANNEL)
            self._send(f"JOIN {IRC_CHANNEL}")
            self.bot.on_ready()
        elif " 433 " in line:                      # nick in use
            self._send(f"NICK {IRC_NICK}_")
        elif " KICK " in line and IRC_NICK in line: # kicked from channel
            self._send(f"JOIN {IRC_CHANNEL}")
        elif line.startswith("ERROR"):
            log.error("Server ERROR: %s", line)
            if self.transport:
                self.transport.close()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _send(self, line: str) -> None:
        if self.transport:
            log.debug(">> %s", line)
            self.transport.write((line + "\r\n").encode("utf-8", errors="replace"))

    def privmsg(self, target: str, message: str) -> None:
        self._send(f"PRIVMSG {target} :\x02[SECURITY]\x02 {message[:400]}")

    def quit(self, reason: str = "Shutting down") -> None:
        self._send(f"QUIT :{reason}")


# ── Named Pipe Reader ─────────────────────────────────────────────────────────

class PipeReader:
    """
    Sets up the named FIFO and watches it with loop.add_reader().
    Incoming message lines are put onto the shared asyncio.Queue.
    Keeps a write-end open so the read-end never sees a spurious EOF.
    """

    def __init__(self, path: str, queue: asyncio.Queue) -> None:
        self.path  = path
        self.queue = queue
        self._rfd  = -1
        self._wfd  = -1

    def setup(self) -> None:
        if os.path.exists(self.path):
            if not stat.S_ISFIFO(os.stat(self.path).st_mode):
                os.unlink(self.path)
        if not os.path.exists(self.path):
            os.mkfifo(self.path, 0o600)
        os.chmod(self.path, 0o600)
        self._rfd = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK)
        self._wfd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
        log.info("Named pipe ready: %s", self.path)

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        loop.add_reader(self._rfd, self._on_data)

    def stop(self, loop: asyncio.AbstractEventLoop) -> None:
        if self._rfd >= 0:
            loop.remove_reader(self._rfd)
            os.close(self._rfd)
            self._rfd = -1
        if self._wfd >= 0:
            os.close(self._wfd)
            self._wfd = -1

    def _on_data(self) -> None:
        try:
            raw = os.read(self._rfd, 65536)
            for msg in raw.decode("utf-8", errors="replace").splitlines():
                msg = msg.strip()
                if msg:
                    self.queue.put_nowait(msg)
        except (BlockingIOError, OSError):
            pass


# ── Alert Bot ─────────────────────────────────────────────────────────────────

class AlertBot:
    """
    Owns the message queue, manages the connection lifecycle, and dispatches
    queued alerts once the bot is registered and the channel is joined.
    """

    def __init__(self) -> None:
        self._queue    : asyncio.Queue       = asyncio.Queue()
        self._pipe     : PipeReader          = PipeReader(PIPE_PATH, self._queue)
        self._protocol : IRCProtocol | None  = None
        self._ready    : bool                = False
        self._stopping : bool                = False

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._pipe.setup()
        self._pipe.start(loop)
        self._dispatch_task = asyncio.create_task(self._dispatch_loop())
        await self._connect()

    async def stop(self) -> None:
        self._stopping = True
        if self._protocol:
            self._protocol.quit("Security bot shutting down")
            await asyncio.sleep(0.5)
        self._dispatch_task.cancel()
        loop = asyncio.get_running_loop()
        self._pipe.stop(loop)
        loop.stop()

    # ── Connection management ─────────────────────────────────────────────────

    async def _connect(self) -> None:
        if self._stopping:
            return
        log.info("Connecting to %s:%d (TLS)…", IRC_HOST, IRC_PORT)
        ctx = ssl.create_default_context()
        loop = asyncio.get_running_loop()
        try:
            _, protocol = await loop.create_connection(
                lambda: IRCProtocol(self),
                host=IRC_HOST,
                port=IRC_PORT,
                ssl=ctx,
            )
            self._protocol = protocol
        except Exception as exc:
            log.warning("Connection failed: %s — retrying in %ds", exc, RECONNECT_DELAY)
            await asyncio.sleep(RECONNECT_DELAY)
            asyncio.create_task(self._connect())

    def on_disconnected(self) -> None:
        self._protocol = None
        self._ready    = False
        if not self._stopping:
            loop = asyncio.get_running_loop()
            loop.call_later(RECONNECT_DELAY, lambda: asyncio.create_task(self._connect()))

    def on_ready(self) -> None:
        self._ready = True

    # ── Message dispatch ──────────────────────────────────────────────────────

    async def _dispatch_loop(self) -> None:
        """
        Dequeues alert messages and forwards them to the channel.
        Holds messages in the queue while the bot is not yet connected.
        """
        while True:
            msg = await self._queue.get()
            # Wait until we have an active, registered connection
            while not (self._ready and self._protocol):
                await asyncio.sleep(1)
            self._protocol.privmsg(IRC_CHANNEL, msg)


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=None,  # stdout → captured by systemd journal
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    bot  = AlertBot()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: asyncio.create_task(bot.stop()))

    loop.run_until_complete(bot.start())
    loop.run_forever()
    loop.close()
    log.info("Stopped cleanly.")


if __name__ == "__main__":
    main()
