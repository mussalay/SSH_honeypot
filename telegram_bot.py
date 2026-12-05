"""Read-only Telegram companion. Start explicitly with python telegram_bot.py."""
import csv
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup
from telegram.error import RetryAfter, TelegramError
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, MessageHandler, filters

ROOT = Path(__file__).resolve().parent
POLL_SECONDS = 10
ALERT_SECONDS = 60
KINDS = ("Brute Force", "Reconnaissance", "Cryptomining", "Botnet", "Persistence", "Honeypot Detection")
OTHER = "Other suspicious"
LIVE_ALERTS = {
    "cowrie.session.connect": "LOCAL DEMO / Connections",
    "cowrie.login.failed": "LOCAL DEMO / Failed logins",
    "cowrie.login.success": "LOCAL DEMO / Successful logins",
    "cowrie.session.closed": "LOCAL DEMO / Closed sessions",
}
LIVE_COMMANDS = "LOCAL DEMO / Commands in closed sessions"
COMMANDS = {
    "start": "Главная", "status": "Статус", "stats": "Статистика",
    "attacks": "Сценарии", "mitre": "MITRE ATT&CK", "ml": "ML", "alerts": "Уведомления",
}
LOG = logging.getLogger(__name__)


def kind(value):
    # Never echo arbitrary log fields, commands, credentials or model metadata.
    return value if value in KINDS else OTHER


def number(value):
    result = float(value or 0)
    if not math.isfinite(result):
        raise ValueError("Non-finite metric")
    return result


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sessions(root):
    """Select only fields required by the bot; never read credential columns."""
    fields = "behavior, success, attempts, failed_logins, command_count, synthetic"
    database = root / "data/honeypot.db"
    if database.exists():
        try:
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as connection:
                connection.row_factory = sqlite3.Row
                return [dict(row) for row in connection.execute(f"SELECT {fields} FROM sessions")], "SQLite"
        except sqlite3.Error:
            pass
    with (root / "data/sessions.csv").open(encoding="utf-8-sig", newline="") as handle:
        return [{key: row[key] for key in fields.split(", ")} for row in csv.DictReader(handle)], "CSV"


class AlertMonitor:
    """Observe generator JSONL without changing the generator or training pipeline."""

    def __init__(self, root, chat_id):
        self.root = root
        self.chat_id = chat_id
        self.path = root / ".cache/telegram_bot_state.json"
        self.source_stamp = {}
        self.live_initialized = False
        self.rule_ids = {rule["id"] for rule in read_json(root / "mitre_rules.json")}
        self.allowed_pending = {*KINDS, OTHER, *LIVE_ALERTS.values(), LIVE_COMMANDS,
                                *("LOCAL DEMO / " + technique for technique in self.rule_ids)}
        self.enabled = True
        self.seen = set()
        self.pending = Counter()
        self.last_sent = time.time()
        self.retry_at = 0
        if self.path.exists():
            state = read_json(self.path)
            if (not isinstance(state, dict) or state.get("version") != 1 or not isinstance(state.get("seen"), list)
                    or not isinstance(state.get("enabled"), bool)
                    or not isinstance(state.get("pending"), dict)
                    or any(not isinstance(s, str) or len(s) != 64 for s in state["seen"])
                    or any(k not in self.allowed_pending or type(v) is not int or v < 0
                           for k, v in state["pending"].items())):
                raise ValueError("Invalid alert state")
            self.seen = set(state["seen"])
            self.pending = Counter(state["pending"])
            self.enabled = state["enabled"]
            self.last_sent = number(state["last_sent"])
            self.retry_at = number(state.get("retry_at", 0))
            self.live_initialized = state.get("live_initialized") is True
            if not self.live_initialized:
                self.scan(baseline=True, live_only=True)
                self.save()
        else:
            # The first launch establishes a baseline, including shuffled historical logs.
            self.scan(baseline=True)
            self.save()

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps({
            "version": 1, "seen": sorted(self.seen), "pending": dict(self.pending),
            "enabled": self.enabled, "last_sent": self.last_sent, "retry_at": self.retry_at,
            "live_initialized": self.live_initialized,
        }), encoding="utf-8")
        temporary.replace(self.path)

    def scan(self, baseline=False, live_only=False):
        changed = not self.live_initialized
        for filename, live in (("cowrie.json", False), ("live_ssh.jsonl", True)):
            if live_only and not live:
                continue
            source = self.root / "data" / filename
            skip_history = baseline or (live and not self.live_initialized)
            try:
                stat = source.stat()
            except FileNotFoundError:
                continue
            stamp = (stat.st_mtime_ns, stat.st_size)
            if self.source_stamp.get(filename) == stamp:
                continue
            # Rescans handle shuffled generator rewrites and duplicate/rotated JSONL records.
            with source.open("rb") as handle:
                for line in handle:
                    if not line.endswith(b"\n"):
                        continue
                    try:
                        event = json.loads(line)
                        if not isinstance(event, dict) or not isinstance(event.get("session"), str) or not event["session"]:
                            continue
                        alerts = []
                        if live:
                            if event.get("source") != "local_ssh_demo" or event.get("synthetic") is True:
                                continue
                            event_id = event.get("eventid")
                            if event_id in LIVE_ALERTS:
                                identity = ["local_ssh_demo", event["session"], event_id,
                                            event.get("event_uid", event.get("timestamp"))]
                                alerts.append((identity, LIVE_ALERTS[event_id], 1))
                                count = event.get("command_count", 0)
                                if event_id == "cowrie.session.closed" and type(count) is int and count > 0:
                                    alerts.append((identity + ["commands"], LIVE_COMMANDS, count))
                            elif event_id == "cowrie.command.input":
                                for technique in set(event.get("techniques", [])) & self.rule_ids:
                                    # One finding per technique per connection, never one alert per command.
                                    alerts.append((["local_ssh_demo", event["session"], technique],
                                                   "LOCAL DEMO / " + technique, 1))
                        elif (event.get("synthetic") is True and event.get("eventid") == "cowrie.session.connect"
                              and isinstance(event.get("behavior"), str) and event["behavior"]):
                            label = kind(event["behavior"])
                            alerts.append(([event["session"], label], label, 1))
                        for identity, label, count in alerts:
                            key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
                            if key in self.seen:
                                continue
                            self.seen.add(key)
                            if not skip_history and self.enabled:
                                self.pending[label] += count
                            changed = True
                    except (ValueError, TypeError, UnicodeError):
                        continue
            self.source_stamp[filename] = stamp
        self.live_initialized = True
        if changed and not baseline:
            self.save()

    def toggle(self, enabled):
        self.enabled = enabled
        if not enabled:
            self.pending.clear()
        self.save()

    async def poll(self, context):
        try:
            self.scan()
            now = time.time()
            if not self.enabled or not self.pending or now < max(self.last_sent + ALERT_SECONDS, self.retry_at):
                return
            synthetic = {k: v for k, v in self.pending.items() if not k.startswith("LOCAL DEMO / ")}
            local = {k.removeprefix("LOCAL DEMO / "): v for k, v in self.pending.items() if k.startswith("LOCAL DEMO / ")}
            lines = []
            if synthetic:
                lines.extend(["<b>SIMULATED · новые синтетические сценарии</b>", f"Сессий: <b>{sum(synthetic.values())}</b>"])
                lines.extend(f"• {name}: {count}" for name, count in sorted(synthetic.items()))
                lines.append("Учебные события генератора; метки сценариев — ground truth.")
            if local:
                lines.append("<b>LOCAL DEMO · localhost SSH</b>")
                lines.extend(f"• {name}: {count}" for name, count in sorted(local.items()))
                lines.append("Техники MITRE: число подключений с совпадением. Команды и учётные данные не отправляются.")
            self.save()  # Persist observations before attempting any network delivery.
            try:
                await context.bot.send_message(chat_id=self.chat_id, text="\n".join(lines), parse_mode="HTML")
            except TelegramError as exc:
                delay = ALERT_SECONDS
                if isinstance(exc, RetryAfter):
                    delay = exc.retry_after
                    delay = delay.total_seconds() if hasattr(delay, "total_seconds") else delay
                self.retry_at = now + max(ALERT_SECONDS, delay)
                self.save()
                LOG.warning("Telegram unavailable; alert summary retained for retry.")
                return
            self.last_sent = time.time()
            self.retry_at = 0
            self.pending.clear()
            self.save()
        except (OSError, ValueError, TypeError):
            LOG.warning("Alert source/state unavailable; check local files and permissions.")


def keyboard():
    buttons = [InlineKeyboardButton(label, callback_data=name) for name, label in COMMANDS.items()]
    return InlineKeyboardMarkup([buttons[i:i + 2] for i in range(0, len(buttons), 2)])


def render(command, root, monitor):
    if command == "start":
        return ("<b>Smart SSH Honeypot</b>\nSIMULATED · учебная платформа\n"
                + "\n".join(f"/{name} — {label}" for name, label in COMMANDS.items())
                + "\n/alerts on · включить\n/alerts off · выключить")
    if command == "alerts":
        return ("<b>SIMULATED · уведомления</b>\n"
                f"Состояние: {'включены' if monitor.enabled else 'выключены'}\n"
                f"В очереди: {sum(monitor.pending.values())}\n"
                f"Проверка JSONL: {POLL_SECONDS} с. Сводка: не чаще раза в {ALERT_SECONDS} с.\n"
                "/alerts on · включить\n/alerts off · выключить")
    if command == "status":
        rows, origin = sessions(root)
        files = ("data/cowrie.json", "results/mitre.json", "results/ml_metrics.csv")
        return ("<b>Статус</b>\nБот: работает (long polling)\n"
                f"Агрегаты: {origin}, сессий {len(rows)}\n"
                + "\n".join(f"{name}: {'есть' if (root / name).is_file() else 'нет'}" for name in files)
                + "\nДоступность файлов не означает, что генератор сейчас запущен.")
    if command in ("stats", "attacks"):
        rows, origin = sessions(root)
        synthetic = [r for r in rows if str(r["synthetic"]).lower() in ("1", "1.0", "true")]
        lines = [f"<b>SIMULATED · {'статистика' if command == 'stats' else 'сценарии'}</b>",
                 f"Источник: {origin}; синтетических сессий: {len(synthetic)} из {len(rows)}"]
        if command == "stats":
            for field, label in (("success", "Успешных входов (сессии)"), ("attempts", "Попыток входа"),
                                 ("failed_logins", "Ошибок входа"), ("command_count", "Команд")):
                lines.append(f"{label}: {int(sum(number(r[field]) for r in synthetic))}")
        else:
            lines.extend(f"• {name}: {count}" for name, count in Counter(kind(r["behavior"]) for r in synthetic).most_common())
            lines.append("Метки генератора, не предсказания ML.")
        return "\n".join(lines)
    if command == "mitre":
        records = read_json(root / "results/mitre.json")
        allowed = {r["id"] for r in read_json(root / "mitre_rules.json")}
        counts = Counter(t for r in records for t in set(r["techniques"]) if t in allowed)
        return (f"<b>SIMULATED · MITRE ATT&amp;CK</b>\nРазмеченных сессий: {len(records)}\n"
                + "\n".join(f"• {technique}: {count} сессий" for technique, count in counts.most_common(12))
                + "\nЭвристики; доказательства и тексты команд не отправляются.")
    if command == "ml":
        metadata = read_json(root / "results/ml_metadata.json")
        lines = ["<b>SIMULATED · сохранённые ML-метрики</b>"]
        experiments = {f"{model} + {algorithm}" for model in ("TF-IDF", "MiniLM") for algorithm in ("K-Means", "HDBSCAN")}
        with (root / "results/ml_metrics.csv").open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                if row["experiment"] not in experiments:
                    continue
                metrics = []
                for key in ("ARI", "NMI", "silhouette", "noise_fraction"):
                    value = f"{number(row[key]):.4f}" if row[key] else "н/д"
                    metrics.append(f"{key}={value}")
                lines.append(f"<b>{row['experiment']}</b>\n" + "; ".join(metrics))
        if metadata.get("labels_used_as_features") is False:
            lines.append("Метки поведения не использованы как признаки.")
        lines.append("Чтение результатов без загрузки моделей и переобучения.")
        return "\n".join(lines)
    return "Неизвестная команда. Откройте /start."


async def handle(update, context):
    monitor = context.application.bot_data["monitor"]
    query = update.callback_query
    if update.effective_chat is None or update.effective_chat.id != monitor.chat_id:
        if query:
            await query.answer("Доступ запрещён.", show_alert=True)
        elif update.effective_message:
            await update.effective_message.reply_text("Доступ запрещён.")
        return
    if query:
        await query.answer()
        command = query.data
    else:
        text = update.effective_message.text or ""
        command = text.split()[0].split("@")[0].lstrip("/") if text else "start"
    try:
        if command == "alerts" and not query and context.args:
            if context.args not in (["on"], ["off"]):
                text = "Используйте /alerts, /alerts on или /alerts off."
            else:
                monitor.scan()  # Mark events observed while disabled before enabling again.
                monitor.toggle(context.args == ["on"])
                text = render(command, monitor.root, monitor)
        else:
            text = render(command, monitor.root, monitor)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError):
        text = "Данные временно недоступны или повреждены. Проверьте файлы проекта."
    await context.bot.send_message(chat_id=monitor.chat_id, text=text, parse_mode="HTML", reply_markup=keyboard())


async def on_error(update, context):
    # Exception strings/tracebacks can contain API URLs with tokens or log contents.
    LOG.warning("Telegram operation failed; check configuration and service availability.")


def build_application(token, chat_id, root=ROOT, request=None):
    root = Path(root).resolve()
    monitor = AlertMonitor(root, chat_id)
    builder = Application.builder().token(token)
    if request is not None:
        builder = builder.request(request).get_updates_request(request)
    application = builder.build()
    application.bot_data["monitor"] = monitor
    application.add_handler(CommandHandler(list(COMMANDS), handle))
    application.add_handler(CallbackQueryHandler(handle))
    application.add_handler(MessageHandler(filters.ALL, handle))
    application.add_error_handler(on_error)
    application.job_queue.run_repeating(monitor.poll, interval=POLL_SECONDS, first=POLL_SECONDS)
    return application


def main():
    load_dotenv(ROOT / ".env")
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    raw_chat = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not token or not re.fullmatch(r"-?[1-9][0-9]*", raw_chat):
        raise SystemExit("Заполните TELEGRAM_BOT_TOKEN и числовой TELEGRAM_CHAT_ID в .env.")
    # HTTP libraries otherwise log request URLs containing the bot token.
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    for name in ("httpx", "httpcore", "telegram", "apscheduler"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        application = build_application(token, int(raw_chat))
        application.run_polling(allowed_updates=["message", "callback_query"], drop_pending_updates=True)
    except (OSError, ValueError, TypeError, KeyError, TelegramError):
        raise SystemExit("Бот не запущен: проверьте .env, локальные данные и доступность Telegram.") from None


if __name__ == "__main__":
    main()
