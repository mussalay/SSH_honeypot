"""Offline Bot API integration tests: real PTB routing, no Telegram traffic."""
import importlib
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from telegram import Update
from telegram.request import BaseRequest

import telegram_bot as bot
from generator import generate


class MockAPI(BaseRequest):
    def __init__(self):
        self.calls = []
        self.fail_send = False

    @property
    def read_timeout(self):
        return 5

    async def initialize(self):
        pass

    async def shutdown(self):
        pass

    async def do_request(self, url, method, request_data=None, **kwargs):
        endpoint = url.rsplit("/", 1)[-1]
        data = request_data.parameters if request_data else {}
        self.calls.append((endpoint, data))
        if endpoint == "getMe":
            result = {"id": 987, "is_bot": True, "first_name": "Test", "username": "test_bot"}
        elif endpoint == "sendMessage":
            if self.fail_send:
                return 429, json.dumps({"ok": False, "error_code": 429, "description": "Too Many Requests",
                                        "parameters": {"retry_after": 120}}).encode()
            result = {"message_id": len(self.calls), "date": 1,
                      "chat": {"id": data["chat_id"], "type": "private"}, "text": data["text"]}
        elif endpoint == "answerCallbackQuery":
            result = True
        else:
            raise AssertionError(f"Unexpected Mock API method: {endpoint}")
        return 200, json.dumps({"ok": True, "result": result}).encode()

    @property
    def messages(self):
        return [data for endpoint, data in self.calls if endpoint == "sendMessage"]


class TelegramTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.network = patch("socket.socket.connect", side_effect=AssertionError("Network forbidden in tests"))
        self.network.start()
        self.addCleanup(self.network.stop)
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        (self.root / "data").mkdir()
        (self.root / "results").mkdir()
        self.log = self.root / "data/cowrie.json"
        self.log.write_text("", encoding="utf-8")
        with closing(sqlite3.connect(self.root / "data/honeypot.db")) as connection, connection:
            connection.execute("CREATE TABLE sessions (behavior TEXT, success REAL, attempts REAL, "
                               "failed_logins REAL, command_count REAL, synthetic REAL, password TEXT)")
            connection.execute("INSERT INTO sessions VALUES ('Brute Force',1,12,11,2,1,'TOP_SECRET')")
        (self.root / "data/sessions.csv").write_text(
            "behavior,success,attempts,failed_logins,command_count,synthetic,password\n"
            "Brute Force,1,12,11,2,True,TOP_SECRET\n", encoding="utf-8")
        (self.root / "results/mitre.json").write_text(json.dumps([
            {"session_id": "TOP_SECRET", "techniques": ["T1110", "TOP_SECRET"],
             "evidence": [{"evidence": "password=TOP_SECRET"}]}]), encoding="utf-8")
        (self.root / "mitre_rules.json").write_text('[{"id":"T1110"}]', encoding="utf-8")
        (self.root / "results/ml_metadata.json").write_text(
            '{"labels_used_as_features":false,"embedding_model":"TOP_SECRET"}', encoding="utf-8")
        (self.root / "results/ml_metrics.csv").write_text(
            "experiment,ARI,NMI,silhouette,noise_fraction\nTF-IDF + HDBSCAN,0.68,0.70,,0.028\n",
            encoding="utf-8")
        self.api = MockAPI()
        self.app = bot.build_application("123456:OFFLINE_TEST_TOKEN", 42, self.root, self.api)
        await self.app.initialize()
        self.addAsyncCleanup(self.app.shutdown)
        self.monitor = self.app.bot_data["monitor"]

    async def command(self, command, chat=42):
        text = "/" + command
        update = Update.de_json({"update_id": 1, "message": {
            "message_id": 1, "date": 1, "chat": {"id": chat, "type": "private"},
            "from": {"id": chat, "is_bot": False, "first_name": "Test"}, "text": text,
            "entities": [{"type": "bot_command", "offset": 0, "length": len(text.split()[0])}],
        }}, self.app.bot)
        await self.app.process_update(update)
        return self.api.messages[-1]["text"]

    async def callback(self, data, chat=42):
        update = Update.de_json({"update_id": 2, "callback_query": {
            "id": "callback", "chat_instance": "instance", "data": data,
            "from": {"id": chat, "is_bot": False, "first_name": "Test"},
            "message": {"message_id": 1, "date": 1, "chat": {"id": chat, "type": "private"}},
        }}, self.app.bot)
        await self.app.process_update(update)

    def append(self, sid, behavior="Brute Force", synthetic=True):
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"session": sid, "eventid": "cowrie.session.connect",
                                     "synthetic": synthetic, "behavior": behavior,
                                     "password": "TOP_SECRET", "input": "token=TOP_SECRET"}) + "\n")

    async def poll(self, monitor=None):
        await (monitor or self.monitor).poll(SimpleNamespace(bot=self.app.bot))

    async def test_all_commands_and_buttons_use_real_artifacts_without_secrets(self):
        for command in bot.COMMANDS:
            with self.subTest(command=command):
                text = await self.command(command)
                self.assertNotIn("недоступны", text)
                self.assertNotIn("TOP_SECRET", text)
                self.assertNotIn("OFFLINE_TEST_TOKEN", text)
                self.assertIn("reply_markup", self.api.messages[-1])
                self.assertEqual(self.api.messages[-1]["parse_mode"], "HTML")
                await self.callback(command)
        self.assertIn("Попыток входа: 12", await self.command("stats"))
        self.assertIn("T1110: 1", await self.command("mitre"))
        self.assertIn("ARI=0.6800", await self.command("ml"))
        self.assertIn("Неизвестная", await self.command("unknown"))

    async def test_access_denied_before_reading_or_toggling(self):
        with patch.object(bot, "render", side_effect=AssertionError("No unauthorized reads")):
            for command in bot.COMMANDS:
                self.assertEqual(await self.command(command, chat=99), "Доступ запрещён.")
            await self.command("alerts off", chat=99)
            count = len(self.api.messages)
            await self.callback("stats", chat=99)
            self.assertEqual(len(self.api.messages), count)
            self.assertTrue(self.monitor.enabled)
            self.assertEqual(self.api.calls[-1][1]["text"], "Доступ запрещён.")

    async def test_baseline_generation_duplicates_restart_and_rate_limit(self):
        generate(self.log, 12, seed=1)
        monitor = bot.AlertMonitor(self.root, 42)  # Existing empty baseline: these are new.
        await self.poll(monitor)
        self.assertEqual(sum(monitor.pending.values()), 12)
        generate(self.log, 1000, seed=1)
        await self.poll(monitor)
        self.assertEqual(sum(monitor.pending.values()), 1000)
        self.assertEqual(len(self.api.messages), 0)
        monitor.last_sent = time.time() - 61
        await self.poll(monitor)
        self.assertEqual(len(self.api.messages), 1)
        text = self.api.messages[-1]["text"]
        self.assertIn("SIMULATED", text)
        self.assertIn("1000", text)
        for name in bot.KINDS:
            self.assertIn(name, text)
        restarted = bot.AlertMonitor(self.root, 42)
        generate(self.log, 1000, seed=1)  # File rewrite with the same sessions.
        await self.poll(restarted)
        self.assertEqual(len(self.api.messages), 1)
        self.assertFalse(restarted.pending)
        self.append("new", "Persistence")
        await self.poll(restarted)
        self.assertEqual(len(self.api.messages), 1)
        self.assertEqual(restarted.pending["Persistence"], 1)

    async def test_first_launch_skips_history_and_off_discards_backlog(self):
        self.append("history")
        self.monitor.path.unlink()
        monitor = bot.AlertMonitor(self.root, 42)
        await self.poll(monitor)
        self.assertFalse(monitor.pending)
        self.app.bot_data["monitor"] = monitor
        self.assertIn("выключены", await self.command("alerts off"))
        self.append("while-disabled")
        self.assertIn("включены", await self.command("alerts on"))
        self.assertFalse(monitor.pending)
        self.assertIn("Используйте", await self.command("alerts invalid"))
        self.append("after-enabled", "Botnet")
        await self.poll(monitor)
        self.assertEqual(monitor.pending, {"Botnet": 1})
        restarted = bot.AlertMonitor(self.root, 42)
        self.assertEqual(restarted.pending, {"Botnet": 1})

    async def test_delivery_failure_retry_preserves_summary_and_honors_retry_after(self):
        self.append("new")
        self.monitor.last_sent = time.time() - 61
        self.api.fail_send = True
        await self.poll()
        self.assertEqual(self.monitor.pending, {"Brute Force": 1})
        self.assertGreater(self.monitor.retry_at, time.time() + 110)
        restarted = bot.AlertMonitor(self.root, 42)
        calls = len(self.api.messages)
        await self.poll(restarted)
        self.assertEqual(len(self.api.messages), calls)
        restarted.retry_at = 0
        self.api.fail_send = False
        await self.poll(restarted)
        self.assertFalse(restarted.pending)
        self.assertEqual(self.api.messages[-1]["chat_id"], 42)

    async def test_partial_malformed_non_synthetic_and_untrusted_fields(self):
        self.append("real", synthetic=False)
        self.append("odd", behavior="<b>TOP_SECRET</b>")
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write('broken\n[]\n{"session":"partial","synthetic":true,')
        await self.poll()
        self.assertEqual(self.monitor.pending, {bot.OTHER: 1})
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write('"eventid":"cowrie.session.connect","behavior":"Botnet"}\n')
        self.monitor.last_sent = time.time() - 61
        await self.poll()
        text = self.api.messages[-1]["text"]
        self.assertIn("Botnet: 1", text)
        self.assertNotIn("TOP_SECRET", text)
        self.assertNotIn("partial", text)

    async def test_missing_corrupt_sources_csv_fallback_and_corrupt_state(self):
        (self.root / "data/honeypot.db").unlink()
        self.assertIn("Источник: CSV", await self.command("stats"))
        (self.root / "data/sessions.csv").unlink()
        self.assertIn("недоступны", await self.command("stats"))
        (self.root / "results/mitre.json").write_text("not json TOP_SECRET", encoding="utf-8")
        self.assertIn("недоступны", await self.command("mitre"))
        self.monitor.path.write_text("broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            bot.AlertMonitor(self.root, 42)

    async def test_import_does_not_start_or_load_env(self):
        with patch("telegram.ext.Application.builder", side_effect=AssertionError("Import started bot")), \
                patch("dotenv.load_dotenv", side_effect=AssertionError("Import loaded secrets")):
            importlib.reload(bot)


if __name__ == "__main__":
    unittest.main()
