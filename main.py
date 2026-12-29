import os
import re
import hashlib
import hmac
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, HTTPException
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, MessageHandler, CallbackQueryHandler, ContextTypes, filters

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bona-deobf")

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "").strip()
PUBLIC_URL = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
MAX_FILE_BYTES = 5 * 1024 * 1024

if not BOT_TOKEN:
    raise RuntimeError("BOT_TOKEN environment variable is required")
if not WEBHOOK_SECRET:
    raise RuntimeError("WEBHOOK_SECRET environment variable is required")
if not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", WEBHOOK_SECRET):
    raise RuntimeError("WEBHOOK_SECRET must contain only letters, numbers, underscores, or hyphens")
if not PUBLIC_URL:
    raise RuntimeError("RENDER_EXTERNAL_URL is missing; deploy this service on Render")

bot_app = Application.builder().token(BOT_TOKEN).build()
# Per-user short-lived state. It is intentionally in memory; a restart clears pending uploads.
sessions = {}


def detect_obfuscator(source: str):
    low = source.lower()
    hits = []
    if "luaobfuscator.com" in low or "welcome to luaobfuscator" in low:
        hits.append(("LuaObfuscator.com", "LuaObfuscator banner detected; version and VM format are checked separately."))
    if "luraph" in low or "lpH" in source or "Luraph" in source:
        hits.append(("Luraph-style", "Possible Luraph-family source; version needs engine-level verification."))
    if "prometheus" in low or "prometheus" in source:
        hits.append(("Prometheus-style", "Possible Prometheus marker; not proof of the exact protector."))
    if "crustfuscator" in low or "crust" in low and "fusc" in low:
        hits.append(("Crustfuscator-style", "Possible Crustfuscator marker."))
    if "dexutility" in low or "dex utility" in low:
        hits.append(("DEXUTILITY", "Possible DEXUTILITY serialized payload format."))
    if not hits:
        if re.search(r"\\x[0-9a-f]{2}|\\[0-9]{2,3}", source, re.I) and len(source) > 3000:
            hits.append(("Unknown packed/encoded Lua", "Encoded strings detected; protector is not identified."))
        else:
            hits.append(("Plain/unknown Lua or Luau", "No reliable obfuscator signature found."))
    return hits


def clean_readability(source: str) -> str:
    # Conservative whitespace-only cleanup. Does not execute or rewrite Lua expressions.
    lines = [line.rstrip() for line in source.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    out = []
    blank = 0
    for line in lines:
        if line.strip():
            out.append(line)
            blank = 0
        else:
            blank += 1
            if blank <= 2:
                out.append("")
    return "\n".join(out).strip() + "\n"


def decode_lua_string_body(body: str) -> str:
    """Decode common Lua short-string escapes without evaluating Lua code."""
    # A string made only of 8-bit binary groups is also decoded when printable.
    binary = re.fullmatch(r"(?:[01]{8})(?:\s+[01]{8})*", body)
    if binary:
        try:
            decoded = "".join(chr(int(part, 2)) for part in body.split())
            if all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
                return decoded
        except ValueError:
            pass

    out = []
    i = 0
    simple = {
        "a": "\a", "b": "\b", "f": "\f", "n": "\n",
        "r": "\r", "t": "\t", "v": "\v",
        "\\": "\\", '"': '"', "'": "'",
    }
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue

        nxt = body[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "z":
            i += 2
            while i < len(body) and body[i].isspace():
                i += 1
        elif nxt == "x" and i + 3 < len(body) and re.fullmatch(r"[0-9a-fA-F]{2}", body[i + 2:i + 4]):
            out.append(chr(int(body[i + 2:i + 4], 16)))
            i += 4
        elif nxt.isdigit():
            j = i + 1
            while j < min(i + 4, len(body)) and body[j].isdigit():
                j += 1
            value = int(body[i + 1:j], 10)
            if value <= 255:
                out.append(chr(value))
            else:
                out.append(body[i:j])
            i = j
        elif nxt == "\n":
            out.append("\n")
            i += 2
        elif nxt == "\r":
            out.append("\n")
            i += 2
            if i < len(body) and body[i] == "\n":
                i += 1
        else:
            # Keep unknown escapes unchanged rather than guessing their meaning.
            out.append("\\" + nxt)
            i += 2
    return "".join(out)


def quote_lua_string(value: str) -> str:
    """Return a valid double-quoted Lua string."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 32 or code == 127:
            out.append("\\%03d" % code)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def deobfuscate_static(source: str):
    """Apply safe, syntax-local string decoding; never execute uploaded code."""
    out = []
    i = 0
    decoded_count = 0
    n = len(source)

    while i < n:
        # Preserve Lua line comments.
        if source.startswith("--", i):
            # Preserve long comments too.
            m = re.match(r"--\[(=*)\[", source[i:])
            if m:
                close = "]" + m.group(1) + "]"
                end = source.find(close, i + len(m.group(0)))
                if end == -1:
                    out.append(source[i:])
                    break
                end += len(close)
                out.append(source[i:end])
                i = end
            else:
                end = source.find("\n", i)
                if end == -1:
                    out.append(source[i:])
                    break
                out.append(source[i:end])
                i = end
            continue

        # Preserve Lua long-bracket strings without rewriting their contents.
        long_open = re.match(r"\[(=*)\[", source[i:])
        if long_open:
            close = "]" + long_open.group(1) + "]"
            end = source.find(close, i + len(long_open.group(0)))
            if end == -1:
                out.append(source[i:])
                break
            end += len(close)
            out.append(source[i:end])
            i = end
            continue

        # Decode only quoted short-string literals.
        if source[i] in ("'", '"'):
            quote = source[i]
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == quote:
                    break
                j += 1
            if j >= n:
                out.append(source[i:])
                break

            original = source[i + 1:j]
            decoded = decode_lua_string_body(original)
            if decoded != original:
                out.append(quote_lua_string(decoded))
                decoded_count += 1
            else:
                out.append(source[i:j + 1])
            i = j + 1
            continue

        out.append(source[i])
        i += 1

    cleaned = clean_readability("".join(out))
    return cleaned, decoded_count


async def show_progress(status_message, completed: int, total: int, stage: str):
    """Display progress based on completed processing stages, not a fake timer."""
    percent = max(0, min(100, round((completed / total) * 100)))
    binary = format(percent, "08b")
    bar_filled = percent // 10
    bar = "█" * bar_filled + "░" * (10 - bar_filled)
    text = (
        "🧩 BONA DEOBF BOT\n\n"
        f"🔢 Binary: {binary}\n"
        f"📊 Progress: {percent}%\n"
        f"[{bar}]\n\n"
        f"{stage}"
    )
    await status_message.edit_text(text)



def analyze_vm_structure(source: str):
    """Identify VM-like structure using static text heuristics only; never run Lua."""
    low = source.lower()
    findings = []
    score = 0

    checks = [
        (bool(re.search(r"function\\s+v\\d+\\s*\\([^)]*\\).*?while\\s+true\\s+do", source, re.S)),
         "Nested state-machine functions", 1),
        (bool(re.search(r"local\\s+function\\s+v\\d+\\s*\\([^)]*\\).*?return\\s+function\\s*\\(", source, re.S)),
         "Function factory / closure-based interpreter pattern", 1),
        (bool(re.search(r"while\\s+true\\s+do", source)) and bool(re.search(r"if\\s*\\(?[^\\n]{0,100}\\bthen", source)),
         "Loop-and-branch dispatch pattern", 1),
        (bool(re.search(r"string\\.byte|\\bbyte\\s*\\(", source)) and bool(re.search(r"string\\.char|\\bchar\\s*\\(", source)),
         "Byte-oriented string decoding helpers", 1),
        (bool(re.search(r"table\\.concat|\\bconcat\\s*\\(", source)) and bool(re.search(r"\\bselect\\s*\\(", source)),
         "Packed constant / variadic helper pattern", 1),
        (bool(re.search(r"\\bNaN\\b|ldexp", source)) and bool(re.search(r"tonumber|\\bbyte\\b", source)),
         "Numeric constant or floating-point decoder helpers", 1),
    ]
    for matched, label, points in checks:
        if matched:
            findings.append(label)
            score += points

    if "luaobfuscator.com" in low or "welcome to luaobfuscator" in low:
        findings.insert(0, "LuaObfuscator.com signature/banner")
        score += 3

    # Look for common VM-related structure names without assuming they are present.
    if re.search(r"local\\s+function\\s+v\\d+\\s*\\([^)]*\\).*?\\bv\\d+\\s*\\[\\s*\\d+\\s*\\]", source, re.S):
        findings.append("Indexed instruction / prototype table access")
        score += 1

    remote_refs = re.findall(r"https?://[^\\s\\\"']+", source, re.I)
    if remote_refs:
        findings.append(f"External URL literal(s) found: {len(remote_refs)}")
    vm_like = score >= 3
    return {
        "classification": "VM-like structure detected" if vm_like else "VM not confirmed",
        "confidence": "heuristic",
        "score": score,
        "findings": findings or ["No strong VM structure markers found"],
        "external_url_count": len(remote_refs),
        "note": "Static indicators only. This is not bytecode decoding or devirtualization."
    }


def report_for(source: str, filename: str, detections) -> str:
    digest = hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()
    lines = [
        "BONA DEOBF BOT — Analysis",
        f"File: {filename}",
        f"Size: {len(source.encode('utf-8', 'replace')):,} bytes",
        f"Lines: {len(source.splitlines()):,}",
        f"SHA-256: {digest}",
        "",
        "Detection:",
    ]
    for name, note in detections:
        lines.append(f"• {name}: {note}")
    vm = analyze_vm_structure(source)
    lines += [
        "",
        "VM STRUCTURE ANALYSIS:",
        f"• Classification: {vm['classification']}",
        f"• Confidence: {vm['confidence']}",
        f"• Heuristic score: {vm['score']}",
    ]
    lines.extend("• " + item for item in vm["findings"])
    lines += [
        "• " + vm["note"],
        "",
        "Safety: the uploaded Lua/Luau source was inspected as text only. It was NOT executed.",
        "Result: detection is heuristic; it does not prove the protector or version.",
    ]
    return "\n".join(lines)


def version_keyboard():
    versions = ["v14.7", "v14.8", "v14.9", "v15", "v15.1", "Auto Select"]
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(v, callback_data="ver:" + v) for v in versions[i:i+2]]
        for i in range(0, len(versions), 2)
    ])


def engine_keyboard():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("Recommended: BONA Static Analyzer", callback_data="engine:static")],
        [InlineKeyboardButton("Other engines (not installed yet)", callback_data="engine:other")]
    ])


def method_keyboard():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("Deobfuscate (static)", callback_data="method:cleanup")],
        [InlineKeyboardButton("Analyze Only", callback_data="method:analyze")],
        [InlineKeyboardButton("VM Structure Analysis (static)", callback_data="method:vm")],
        [InlineKeyboardButton("Full Devirtualization (not available yet)", callback_data="method:full")],
        [InlineKeyboardButton("Behavior Tracing (not available yet)", callback_data="method:trace")]
    ])


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_message is None:
        return
    log.info("Handling /start from user_id=%s chat_id=%s",
             update.effective_user.id if update.effective_user else "unknown",
             update.effective_chat.id if update.effective_chat else "unknown")
    await update.effective_message.reply_text(
        "🧩 BONA DEOBF BOT\n\nSend me a .lua or .luau file. I will inspect it as text, detect likely obfuscator markers, and recommend an available engine.\n\nCurrent build: static string deobfuscation + readability cleanup. Uploaded code is never executed."
    )


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    if msg is None or msg.document is None:
        return
    doc = msg.document
    log.info("Received document user_id=%s filename=%s bytes=%s",
             update.effective_user.id if update.effective_user else "unknown",
             doc.file_name, doc.file_size)
    filename = doc.file_name or "uploaded.lua"
    if not filename.lower().endswith((".lua", ".luau")):
        await msg.reply_text("Please upload a .lua or .luau file.")
        return
    if doc.file_size and doc.file_size > MAX_FILE_BYTES:
        await msg.reply_text("File too large. Current limit: 5 MB.")
        return
    try:
        tg_file = await context.bot.get_file(doc.file_id)
        raw = await tg_file.download_as_bytearray()
        if len(raw) > MAX_FILE_BYTES:
            await msg.reply_text("File too large. Current limit: 5 MB.")
            return
        source = bytes(raw).decode("utf-8-sig", errors="replace")
    except Exception:
        log.exception("Could not download uploaded file")
        await msg.reply_text("I couldn't download that file. Please try again.")
        return

    detections = detect_obfuscator(source)
    sessions[msg.from_user.id] = {
        "source": source,
        "filename": filename,
        "detections": detections,
        "version": "Auto Select",
        "engine": "static",
    }
    summary = "\n".join("• " + name + " — " + note for name, note in detections)
    await msg.reply_text("🔎 Detection result:\n" + summary + "\n\nVersion selection:", reply_markup=version_keyboard())


async def callbacks(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    uid = query.from_user.id
    session = sessions.get(uid)
    if not session:
        await query.edit_message_text("Your pending file expired. Please upload it again.")
        return
    data = query.data or ""
    if data.startswith("ver:"):
        session["version"] = data.split(":", 1)[1]
        await query.edit_message_text(
            f"Selected version: {session['version']}\n\nRecommended engine: BONA Static Analyzer. Choose an engine:",
            reply_markup=engine_keyboard()
        )
    elif data == "engine:static":
        session["engine"] = "static"
        await query.edit_message_text("Engine selected: BONA Static Analyzer\n\nChoose a method:", reply_markup=method_keyboard())
    elif data == "engine:other":
        await query.edit_message_text("Other deobfuscation engines have not been integrated or verified yet. Choose the available static analyzer instead.")
    elif data.startswith("method:"):
        method = data.split(":", 1)[1]
        if method in ("full", "trace"):
            await query.edit_message_text(
                "That method is not implemented in this hosted build yet. Full devirtualization and behavior tracing require a compatible, verified engine. Your uploaded code will not be executed."
            )
            return

        source = session["source"]
        filename = session["filename"]
        total = 5
        status = await query.message.reply_text(
            "🧩 BONA DEOBF BOT\n\n🔢 Binary: 00000000\n📊 Progress: 0%\n[░░░░░░░░░░]\n\n⏳ Starting..."
        )
        await show_progress(status, 1, total, "[1/5] File loaded and ready ✅")
        await show_progress(status, 2, total, "[2/5] Selected method validated ✅")

        # Analyze stored text only; uploaded code is never executed.
        detections = detect_obfuscator(source)
        await show_progress(status, 3, total, "[3/5] Protector markers analyzed ✅")

        if method in ("analyze", "vm"):
            report = report_for(source, filename, detections)
            output = report.encode("utf-8")
            output_name = filename + (".vm-analysis.txt" if method == "vm" else ".analysis.txt")
            caption = "BONA VM structure report — heuristic static inspection only; no bytecode reconstruction and no code execution." if method == "vm" else "BONA analysis report — static text inspection only."
        elif method == "cleanup":
            cleaned, decoded_count = deobfuscate_static(source)
            output = cleaned.encode("utf-8")
            output_name = filename.rsplit(".", 1)[0] + "_deobfuscated.lua"
            caption = f"Static deobfuscation complete: decoded {decoded_count} string literal(s) and cleaned formatting. No code was executed; VM devirtualization is not included."
        else:
            await status.edit_text("Unknown method. Please upload the file again.")
            return

        await show_progress(status, 4, total, "[4/5] Output generated and prepared ✅")
        await show_progress(status, 5, total, "[5/5] Export ready ✅")
        await context.bot.send_document(
            chat_id=query.message.chat_id,
            document=output,
            filename=output_name,
            caption=caption
        )
        await status.edit_text(
            "🧩 BONA DEOBF BOT\n\n🔢 Binary: 01100100\n📊 Progress: 100%\n[██████████]\n\n✅ Finished. Your file has been sent above."
        )
        sessions.pop(uid, None)



async def on_telegram_error(update: object, context: ContextTypes.DEFAULT_TYPE):
    log.error("Telegram update handler failed: %s", context.error, exc_info=context.error)


bot_app.add_handler(CommandHandler("start", start))
bot_app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
bot_app.add_handler(CallbackQueryHandler(callbacks))
bot_app.add_error_handler(on_telegram_error)


@asynccontextmanager
async def lifespan(api: FastAPI):
    await bot_app.initialize()
    await bot_app.start()
    webhook_url = PUBLIC_URL + "/telegram/webhook"
    log.info("Starting Telegram application; webhook target=%s", webhook_url)
    await bot_app.bot.set_webhook(
        url=webhook_url,
        secret_token=WEBHOOK_SECRET,
        allowed_updates=Update.ALL_TYPES,
        drop_pending_updates=False,
    )
    info = await bot_app.bot.get_webhook_info()
    if info.url != webhook_url:
        raise RuntimeError("Telegram webhook URL verification failed")
    log.info("Telegram webhook ready: url=%s pending=%s",
             info.url, info.pending_update_count)
    yield
    try:
        # Keep the webhook registered across Render restarts/deploys.
        await bot_app.stop()
        await bot_app.shutdown()
    except Exception:
        log.exception("Error while stopping Telegram application")


api = FastAPI(title="BONA DEOBF BOT", lifespan=lifespan)


@api.get("/")
async def health():
    return {"service": "BONA DEOBF BOT", "status": "online"}


@api.get("/health")
async def detailed_health():
    try:
        info = await bot_app.bot.get_webhook_info()
        return {
            "service": "BONA DEOBF BOT",
            "status": "online",
            "telegram_webhook_set": bool(info.url),
            "webhook_matches_render_url": info.url == PUBLIC_URL + "/telegram/webhook",
            "pending_updates": info.pending_update_count,
            "last_webhook_error": info.last_error_message,
        }
    except Exception as exc:
        log.exception("Health check could not query Telegram")
        return {"service": "BONA DEOBF BOT", "status": "degraded",
                "telegram_error": type(exc).__name__}


@api.post("/telegram/webhook")
async def telegram_webhook(request: Request):
    secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(secret, WEBHOOK_SECRET):
        log.warning("Rejected Telegram webhook: secret header missing or mismatched")
        raise HTTPException(status_code=403, detail="Invalid webhook secret")
    try:
        data = await request.json()
        update = Update.de_json(data, bot_app.bot)
        if update is None:
            raise ValueError("Telegram update payload could not be parsed")
        log.info("Webhook received update_id=%s message=%s callback=%s",
                 update.update_id, bool(update.effective_message),
                 bool(update.callback_query))
        await bot_app.update_queue.put(update)
        return {"ok": True}
    except HTTPException:
        raise
    except Exception:
        log.exception("Failed to accept Telegram webhook update")
        raise HTTPException(status_code=400, detail="Invalid Telegram update")
