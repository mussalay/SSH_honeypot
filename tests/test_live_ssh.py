"""Real loopback SSH protocol tests with temporary logs/keys and Mock Telegram API."""
import asyncio
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import asyncssh

import ssh_server as ssh
import telegram_bot as telegram
from test_telegram_bot import MockAPI

TEST_PASSWORD = "offline-demo-password-only"


class RetryPasswords(asyncssh.SSHClient):
    def __init__(self):
        self.passwords = iter(["incorrect-demo-password", TEST_PASSWORD])

    def password_auth_requested(self):
        return next(self.passwords, None)


class LiveSSHTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.log = self.root / "data/live_ssh.jsonl"
        self.key = self.root / "host_key"
        (self.root / "mitre_rules.json").write_bytes((ssh.ROOT / "mitre_rules.json").read_bytes())
        self.env = patch.dict(os.environ, {"SSH_DEMO_PASSWORD": TEST_PASSWORD,
                                          "TELEGRAM_BOT_TOKEN": "", "LLM_API_KEY": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.config = patch.multiple(ssh, LOG_FILE=self.log, KEY_FILE=self.key, PORT=0)
        self.config.start()
        self.addCleanup(self.config.stop)
        self.listener = await ssh.start_server()
        self.port = self.listener.get_port()
        self.clients = []

    async def asyncTearDown(self):
        for client in self.clients:
            client.close()
            await client.wait_closed()
        self.listener.close()
        await self.listener.wait_closed()
        await asyncio.sleep(.02)

    def records(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    async def connect(self, **kwargs):
        options = {"username": "demo", "password": TEST_PASSWORD,
                   "known_hosts": None, "client_keys": [], "agent_path": None}
        options.update(kwargs)
        client = await asyncssh.connect("127.0.0.1", self.port, **options)
        self.clients.append(client)
        return client

    async def shell(self, client):
        process = await client.create_process(term_type="xterm", term_size=(100, 30))
        await asyncio.wait_for(process.stdout.readuntil("# "), 3)
        return process

    async def command(self, process, text):
        process.stdin.write(text + "\n")
        return await asyncio.wait_for(process.stdout.readuntil("# "), 3)

    async def logout(self, process):
        process.stdin.write("exit\n")
        result = await asyncio.wait_for(process.wait(), 3)
        self.assertEqual(result.exit_status, 0)
        await asyncio.sleep(.02)

    async def test_commands_state_isolation_single_identity_and_echo(self):
        client = await self.connect()
        process = await self.shell(client)
        response = await self.command(process, "whoami")
        self.assertEqual(response.count("whoami"), 1)
        self.assertIn("root\r\n", response)
        self.assertNotIn("\r\r\n", response)
        for command, expected in [("pwd", "/root"), ("mkdir /tmp/demo", "/root#"),
                                  ("cd /tmp/demo", "/tmp/demo#"), ("touch marker", "/tmp/demo#"),
                                  ("ls", "marker"), ("cat /etc/hostname", "edge-node"),
                                  ("cat marker", "/tmp/demo#")]:
            self.assertIn(expected, await self.command(process, command))
        other_client = await self.connect()
        other = await self.shell(other_client)
        self.assertIn("/root", await self.command(other, "pwd"))
        self.assertIn("no such directory", await self.command(other, "cd /tmp/demo"))
        self.assertIn("no such virtual file", await self.command(process, "cat /Windows/win.ini"))
        self.assertIn("disabled", await self.command(process, "whoami; anything"))
        await self.logout(process)
        await self.logout(other)
        rows = self.records()
        connections = {e["session"] for e in rows if e["eventid"] == "cowrie.session.connect"}
        self.assertEqual(len(connections), 2)
        self.assertEqual({e["session"] for e in rows}, connections)
        for sid in connections:
            group = [e for e in rows if e["session"] == sid]
            self.assertEqual(sum(e["eventid"] == "cowrie.session.closed" for e in group), 1)
            self.assertTrue(any(e["eventid"] == "cowrie.command.failed" for e in group))
            self.assertTrue(all(e["session_id"] == sid and e["source"] == "local_ssh_demo" and not e["synthetic"] for e in group))
            self.assertTrue(all(e["timestamp"].endswith("+00:00") and "auth_success" in e for e in group))

    async def test_auth_retry_and_failure_share_connection_identity(self):
        client = await self.connect(password=None, client_factory=RetryPasswords)
        process = await self.shell(client)
        await self.logout(process)
        rows = self.records()
        self.assertEqual(len({e["session"] for e in rows}), 1)
        self.assertEqual(sum(e["eventid"] == "cowrie.login.failed" for e in rows), 1)
        self.assertEqual(sum(e["eventid"] == "cowrie.login.success" for e in rows), 1)
        with self.assertRaises(asyncssh.PermissionDenied):
            await self.connect(password="incorrect-demo-password", preferred_auth=["password"])
        await asyncio.sleep(.02)
        rows = self.records()
        self.assertEqual(sum(e["eventid"] == "cowrie.session.closed" for e in rows), 2)
        self.assertNotIn(TEST_PASSWORD, self.log.read_text())
        self.assertNotIn("incorrect-demo-password", self.log.read_text())
        self.assertTrue(all("password" not in e for e in rows))

    async def test_ctrl_c_ctrl_d_and_abrupt_disconnect_close_once(self):
        client = await self.connect()
        process = await self.shell(client)
        process.stdin.write("unfinished\x03")
        interrupted = await asyncio.wait_for(process.stdout.readuntil("# "), 3)
        self.assertIn("^C", interrupted)
        self.assertIn("root", await self.command(process, "whoami"))
        process.stdin.write("\x04")
        await asyncio.wait_for(process.wait(), 3)
        await client.wait_closed()
        other = await self.connect()
        await self.shell(other)
        other.abort()
        await other.wait_closed()
        await asyncio.sleep(.03)
        rows = self.records()
        self.assertEqual(sum(e["eventid"] == "cowrie.session.closed" for e in rows), 2)
        self.assertFalse(any(e.get("input", "").startswith("unfinished") for e in rows))

    async def test_exec_sftp_scp_forwarding_and_second_shell_are_rejected(self):
        client = await self.connect()
        for command in ("whoami", "scp -t /tmp/file"):
            result = await client.run(command)
            self.assertNotEqual(result.exit_status, 0)
        with self.assertRaises((asyncssh.Error, OSError)):
            await client.start_sftp_client()
        with self.assertRaises(asyncssh.ChannelOpenError):
            await client.open_connection("127.0.0.1", self.port)
        with self.assertRaises(asyncssh.ChannelListenError):
            await client.forward_remote_port("127.0.0.1", 0, "127.0.0.1", self.port)
        process = await self.shell(client)
        denied = await client.create_process(term_type="xterm")
        self.assertNotEqual((await asyncio.wait_for(denied.wait(), 3)).exit_status, 0)
        await self.logout(process)
        self.assertFalse(any(e["eventid"] == "cowrie.command.input" and e.get("input") == "whoami" for e in self.records()))

    async def test_length_redaction_mitre_and_persistent_host_key(self):
        fingerprint = hashlib.sha256(self.key.read_bytes()).hexdigest()
        client = await self.connect()
        process = await self.shell(client)
        await self.command(process, "uname -a")
        await self.command(process, "echo token=not-for-logs")
        await self.command(process, "echo " + TEST_PASSWORD)
        await self.command(process, "curl https://user:secret@example.invalid/path?token=hidden")
        await self.command(process, "x" * 2001)
        await self.logout(process)
        text = self.log.read_text(encoding="utf-8")
        for secret in (TEST_PASSWORD, "not-for-logs", "user:secret", "token=hidden"):
            self.assertNotIn(secret, text)
        self.assertTrue(any("T1082" in e.get("techniques", []) for e in self.records()))
        self.assertTrue(any(e.get("reason") == "command_length_limit" for e in self.records()))
        extra = await ssh.start_server()
        extra.close()
        await extra.wait_closed()
        self.assertEqual(fingerprint, hashlib.sha256(self.key.read_bytes()).hexdigest())

    async def test_local_telegram_flow_mock_retry_restart_and_dedup(self):
        api = MockAPI()
        app = telegram.build_application("123456:OFFLINE_TEST_TOKEN", 42, self.root, api)
        await app.initialize()
        self.addAsyncCleanup(app.shutdown)
        monitor = app.bot_data["monitor"]
        client = await self.connect(password=None, client_factory=RetryPasswords)
        process = await self.shell(client)
        for _ in range(4):
            await self.command(process, "uname -a")
        await self.logout(process)
        context = SimpleNamespace(bot=app.bot)
        await monitor.poll(context)
        self.assertFalse(api.messages)
        self.assertEqual(monitor.pending["LOCAL DEMO / T1082"], 1)
        monitor.last_sent = time.time() - 61
        api.fail_send = True
        await monitor.poll(context)
        self.assertTrue(monitor.pending)
        api.fail_send = False
        monitor.retry_at = 0
        await monitor.poll(context)
        text = api.messages[-1]["text"]
        for label in ("LOCAL DEMO", "Connections: 1", "Failed logins: 1", "Successful logins: 1", "Closed sessions: 1", "T1082: 1", "Commands in closed sessions: 5"):
            self.assertIn(label, text)
        self.assertNotIn("uname", text)
        self.assertNotIn(TEST_PASSWORD, text)
        self.assertEqual(api.messages[-1]["chat_id"], 42)
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write(self.log.read_text(encoding="utf-8"))
        restarted = telegram.AlertMonitor(self.root, 42)
        calls = len(api.messages)
        await restarted.poll(context)
        self.assertEqual(len(api.messages), calls)
        self.assertFalse(restarted.pending)
        # Upgrade an existing synthetic-only state without replaying historical local events.
        state = json.loads(restarted.path.read_text())
        state.pop("live_initialized")
        state["seen"] = []
        state["pending"] = {"Botnet": 2}
        restarted.path.write_text(json.dumps(state))
        migrated = telegram.AlertMonitor(self.root, 42)
        self.assertEqual(migrated.pending, {"Botnet": 2})
        self.assertTrue(migrated.live_initialized)

    async def test_reader_handles_partial_records_and_dashboard_preserves_pages(self):
        client = await self.connect()
        process = await self.shell(client)
        await self.command(process, "uname -a")
        await self.logout(process)
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write('bad json\n[]\n{"session":')
        events = ssh.read_live_events(self.log)
        self.assertTrue(events)
        self.assertTrue(all("password" not in event for event in events))
        from streamlit.testing.v1 import AppTest
        with patch("ssh_server.read_live_events", return_value=events):
            app = await asyncio.to_thread(lambda: AppTest.from_file(str(ssh.ROOT / "app.py"), default_timeout=30).run())
            for page in ("Live SSH Monitor", "Overview", "Machine Learning", "MITRE ATT&CK", "A/B Experiment", "Live Terminal"):
                await asyncio.to_thread(lambda: app.radio(key="workspace").set_value(page).run())
                self.assertFalse(list(app.exception), [e.message for e in app.exception])
                if page == "Live SSH Monitor":
                    self.assertEqual(app.dataframe[0].value.iloc[0].command_count, 2)
                    self.assertIn("T1082", app.dataframe[0].value.iloc[0].techniques)
                    self.assertFalse(app.dataframe[0].value.iloc[0].active)
