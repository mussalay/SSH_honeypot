"""Loopback-only SSH transport for the existing in-memory VirtualTerminal."""
import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import asyncssh
from dotenv import load_dotenv

from mitre import IDS, classify
from terminal import VirtualTerminal

ROOT = Path(__file__).resolve().parent
HOST, PORT, USERNAME = "127.0.0.1", 2222, "demo"
LOG_FILE = ROOT / "data/live_ssh.jsonl"
KEY_FILE = ROOT / ".cache/demo_ssh_host_key"
MAX_COMMAND = 2000
LOG = logging.getLogger(__name__)


def redact(text):
    """Preserve command structure, removing known secrets and credential fields."""
    text = str(text)
    for name in ("SSH_DEMO_PASSWORD", "TELEGRAM_BOT_TOKEN", "LLM_API_KEY"):
        secret = os.getenv(name)
        if secret:
            text = text.replace(secret, "[redacted]")
    text = re.sub(r"(?i)(?:https?|stratum\+tcp)://[^\s]+", "[url redacted]", text)
    text = re.sub(r"(?i)(?:authorization\s*[:=]\s*|\bbearer\s+)\S+(?:\s+\S+)?", "[credential redacted]", text)
    text = re.sub(r"(?i)(?:password|passwd|token|secret|api[_-]?key|--password|--token)\s*[:= ]\s*(?:\"[^\"]*\"|'[^']*'|\S+)",
                  "[credential redacted]", text)
    text = re.sub(r"ssh-(?:rsa|ed25519)\s+\S+|-----BEGIN .*PRIVATE KEY-----.*", "[key redacted]", text)
    return "".join(c for c in text if c.isprintable())[:MAX_COMMAND]


def read_live_events(path=LOG_FILE):
    """Read complete local-demo records only, allowing neither secrets nor raw extras into UI."""
    events, seen = [], set()
    try:
        with Path(path).open("rb") as handle:
            for line in handle:
                if not line.endswith(b"\n"):
                    continue
                try:
                    event = json.loads(line)
                    if (not isinstance(event, dict) or event.get("source") != "local_ssh_demo"
                            or not isinstance(event.get("session"), str)
                            or event.get("eventid") not in {
                                "cowrie.session.connect", "cowrie.login.failed", "cowrie.login.success",
                                "cowrie.session.opened", "cowrie.command.input", "cowrie.command.failed", "cowrie.session.closed"}):
                        continue
                    key = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
                    if key in seen:
                        continue
                    seen.add(key)
                    safe = {k: redact(event.get(k, "")) for k in ("timestamp", "session", "eventid", "username", "input")}
                    safe.update(source="local_ssh_demo", synthetic=False,
                                lifecycle_known=bool(event.get("event_uid") and event.get("session_id") == event["session"]),
                                source_ip=redact(event.get("source_ip", event.get("src_ip", ""))),
                                techniques=sorted({t for t in event.get("techniques", []) if t in IDS}))
                    events.append(safe)
                except (ValueError, TypeError, UnicodeError):
                    continue
    except FileNotFoundError:
        pass
    return events


def log_event(event_id, session_id, **details):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    event = {"eventid": event_id, "event_uid": uuid.uuid4().hex,
             "session": session_id, "session_id": session_id,
             "timestamp": datetime.now(timezone.utc).isoformat(),
             "source": "local_ssh_demo", "synthetic": False, **details}
    with LOG_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")


class HoneypotSSHServer(asyncssh.SSHServer):
    def __init__(self, password=None):
        self.connection_id = uuid.uuid4().hex[:12]
        self.password = password if password is not None else os.getenv("SSH_DEMO_PASSWORD", "")
        self.terminal = VirtualTerminal()
        self.username = ""
        self.authenticated = False
        self.failed_logins = 0
        self.command_count = 0
        self.techniques = set()
        self.shell_started = False
        self.closed = False
        self.started = time.monotonic()
        self.started_at = datetime.now(timezone.utc).isoformat()

    def emit(self, event_id, **details):
        log_event(event_id, self.connection_id, username=self.username,
                  src_ip=self.source_ip, source_ip=self.source_ip,
                  auth_success=self.authenticated, **details)

    def connection_made(self, conn):
        self.conn = conn
        self.source_ip = conn.get_extra_info("peername")[0]
        # Public AsyncSSH extra-info API also delegates through SSHServerProcess.
        conn.set_extra_info(honeypot=self, session_id=self.connection_id)
        self.emit("cowrie.session.connect")

    def begin_auth(self, username):
        self.username = redact(username)[:64]
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        success = bool(self.password) and secrets.compare_digest(username.encode(), USERNAME.encode()) and secrets.compare_digest(password.encode(), self.password.encode())
        self.username = redact(username)[:64]
        self.authenticated = success
        self.failed_logins += int(not success)
        self.emit("cowrie.login.success" if success else "cowrie.login.failed", success=success)
        return success

    def finish(self, reason):
        if self.closed:
            return
        self.closed = True
        self.emit("cowrie.session.closed", reason=reason, command_count=self.command_count,
                  failed_logins=self.failed_logins, techniques=sorted(self.techniques),
                  started_at=self.started_at, duration=round(time.monotonic() - self.started, 3))

    def connection_lost(self, exc):
        self.finish("disconnect")

    def connection_requested(self, *args, **kwargs):
        return False

    def server_requested(self, *args, **kwargs):
        return False

    def unix_connection_requested(self, *args, **kwargs):
        return False

    def unix_server_requested(self, *args, **kwargs):
        return False

    def tun_requested(self, *args, **kwargs):
        return False

    def tap_requested(self, *args, **kwargs):
        return False


async def handle_client(process):
    server = process.get_extra_info("honeypot")
    if (server is None or server.shell_started or process.command is not None
            or process.subsystem is not None or not process.get_terminal_type()):
        process.stderr.write("Only one interactive PTY shell is allowed per connection.\n")
        process.exit(1)
        return
    server.shell_started = True
    server.emit("cowrie.session.opened")
    process.stdout.write("Smart SSH Honeypot / LOCAL DEMO\nVirtual Linux only. Type help or exit.\n\n")
    reason = "eof"
    try:
        while True:
            process.stdout.write(f"root@edge-node:{server.terminal.cwd}# ")
            while True:
                try:
                    line = await process.stdin.readline()
                    break
                except asyncssh.TerminalSizeChanged:
                    continue
                except (asyncssh.BreakReceived, asyncssh.SignalReceived):
                    process.channel.clear_input()
                    process.stdout.write("^C\n")
                    line = "\n"
                    break
                except asyncssh.SoftEOFReceived:
                    line = ""
                    break
            if not line:
                process.stdout.write("logout\n")
                break
            command = line.rstrip("\r\n")
            if not command.strip():
                continue
            if len(command) > MAX_COMMAND:
                server.emit("cowrie.command.failed", reason="command_length_limit")
                process.stdout.write("Input exceeds 2000 characters.\n")
                continue
            techniques = classify({"commands": json.dumps([command])})["techniques"]
            server.techniques.update(techniques)
            server.command_count += 1
            server.emit("cowrie.command.input", input=redact(command), techniques=techniques)
            if command.strip() == "exit":
                reason = "exit"
                process.stdout.write("logout\n")
                break
            result = server.terminal.execute(command, mode="Standard", real=False)
            if not result["success"]:
                server.emit("cowrie.command.failed", reason="virtual_command_rejected")
            if result["text"]:
                # The AsyncSSH PTY editor handles echo and LF -> CRLF exactly once.
                process.stdout.write(result["text"] + "\n")
            await process.stdout.drain()
    except (asyncssh.Error, OSError, EOFError):
        reason = "disconnect"
    finally:
        server.finish(reason)
        process.exit(0)
        await process.wait_closed()
        server.conn.close()


async def start_server():
    if not os.getenv("SSH_DEMO_PASSWORD"):
        raise ValueError("Set SSH_DEMO_PASSWORD in .env before starting the server.")
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not KEY_FILE.exists():
        key = asyncssh.generate_private_key("ssh-ed25519")
        try:
            with KEY_FILE.open("xb") as handle:
                handle.write(key.export_private_key())
        except FileExistsError:
            pass
    return await asyncssh.create_server(
        HoneypotSSHServer, HOST, PORT, server_host_keys=[str(KEY_FILE)],
        process_factory=handle_client, sftp_factory=None, allow_scp=False,
        agent_forwarding=False, x11_forwarding=False, encoding="utf-8", errors="replace",
        public_key_auth=False, kbdint_auth=False,
        line_editor=True, line_echo=True, max_line_length=MAX_COMMAND + 1,
        login_timeout=30, window=65536)


async def main():
    load_dotenv(ROOT / ".env")
    server = await start_server()
    print(f"Smart SSH Honeypot / LOCAL DEMO: {HOST}:{PORT}. Ctrl+C to stop.", flush=True)
    async with server:
        await server.wait_closed()


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("SSH server stopped.")
    except (OSError, ValueError, asyncssh.Error):
        raise SystemExit("SSH server unavailable: check SSH_DEMO_PASSWORD, host key and localhost port 2222.") from None
