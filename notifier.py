"""Telegram alerts. The bot token comes from your .env file (never from the website).

Setup: create a bot with @BotFather, open the bot in Telegram, press Start and send any message,
then press 'Find chat and test' in TheWatcher Settings."""
import json
import urllib.error
import urllib.request

import config
import db

LAST_ERROR = ""
EMOJI = {"crit": "🔴", "high": "🟠", "med": "🟡"}


def _setting(key, default=""):
    rows = db.query("SELECT value FROM settings WHERE key=?", (key,))
    return rows[0]["value"] if rows else default


def _set(key, value):
    db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, value))


def _call(token, method, payload=None):
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/{method}",
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json"} if payload is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            desc = json.load(e).get("description", "")
        except Exception:
            desc = ""
        raise RuntimeError(desc or f"Telegram error {e.code}")
    except Exception:
        raise RuntimeError("Could not reach Telegram. Check the internet connection.")


def chat_id():
    return config.telegram_chat_id() or _setting("telegram_chat_id")


def find_chat_and_test():
    """Finds your chat with the bot (you must have sent it a message), saves the chat id, sends a test."""
    global LAST_ERROR
    token = config.get("telegram")
    if not token:
        return {"ok": False, "message": "Telegram token not found in .env (TELEGRAM_BOT_TOKEN)."}
    try:
        bot = _call(token, "getMe")["result"]
        chat = None
        if not config.telegram_chat_id():
            for u in reversed(_call(token, "getUpdates")["result"]):
                c = (u.get("message") or u.get("edited_message") or u.get("channel_post") or {}).get("chat")
                if c:
                    chat = c
                    break
            if not chat:
                return {"ok": False, "message": f"Open @{bot.get('username', 'your bot')} in Telegram, press Start, "
                                                "send it any message, then press this button again."}
            _set("telegram_chat_id", str(chat["id"]))
            _set("telegram_chat_name", chat.get("first_name") or chat.get("title") or str(chat["id"]))
        _call(token, "sendMessage", {"chat_id": chat_id(), "text": "✅ TheWatcher is connected. You will get alerts here."})
    except RuntimeError as e:
        msg = str(e)
        if "Unauthorized" in msg or "Not Found" in msg:
            msg = "Telegram rejected the token. Copy it again from BotFather into .env."
        LAST_ERROR = msg
        return {"ok": False, "message": msg}
    LAST_ERROR = ""
    _set("telegram_alerts", "true")
    return {"ok": True, "message": "Connected. A test message was sent to your Telegram."}


def send(text):
    global LAST_ERROR
    token, chat = config.get("telegram"), chat_id()
    if not token or not chat:
        LAST_ERROR = "Telegram is not connected."
        return False
    try:
        _call(token, "sendMessage", {"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True})
        LAST_ERROR = ""
        return True
    except RuntimeError as e:
        LAST_ERROR = str(e)
        return False


def alerts(threats):
    """One message per scan with up to 8 new alerts. threats: list of {type, severity, source, target, extra}."""
    if not threats or _setting("telegram_alerts") != "true":
        return False
    if _setting("alert_unknown_devices", "true") != "true":
        threats = [t for t in threats if t["type"] != "Unknown device joined"]
        if not threats:
            return False
    lines = []
    for t in threats[:8]:
        extra = f" ({t['extra']})" if t.get("extra") else ""
        lines.append(f"{EMOJI.get(t['severity'], '⚪')} {t['type']}: {t['source']} → {t['target']}{extra}")
    more = f"\n…and {len(threats) - 8} more" if len(threats) > 8 else ""
    plural = "s" if len(threats) > 1 else ""
    return send(f"⚠️ TheWatcher: {len(threats)} new alert{plural}\n" + "\n".join(lines) + more
                + "\nOpen the dashboard to review.")
