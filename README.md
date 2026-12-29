# BONA DEOBF BOT

Telegram bot for Lua/Luau file inspection.

## Current capabilities

- Telegram webhook deployment on Render.
- Accepts `.lua` and `.luau` documents up to 5 MB.
- Heuristic obfuscator-marker detection (not proof of protector/version).
- Hybrid selection flow: version → recommended engine → method.
- Analyze Only report.
- Conservative whitespace-only Readability Cleanup.
- Does not execute uploaded Lua/Luau code.

## Not implemented yet

Full devirtualization, behavior tracing, and third-party deobfuscation engines are not included in this starter deployment. The bot explicitly reports these methods as unavailable rather than pretending to deobfuscate a file.

## Deploy on Render Free

1. Open Render and create a **New Web Service**.
2. Connect this repository: `BONA-SOMS/bot-deobf-by-bona`.
3. Use these settings:
   - Runtime: Python
   - Build command: `pip install -r requirements.txt`
   - Start command: `uvicorn main:api --host 0.0.0.0 --port $PORT`
   - Instance type: Free
4. Add environment variable `BOT_TOKEN` with your Telegram bot token from BotFather.
5. Add `WEBHOOK_SECRET` with a long random secret (letters and numbers; 32+ characters).
6. Deploy. Render provides `RENDER_EXTERNAL_URL` automatically; the app registers its Telegram webhook on startup.
7. Open the service URL. The root page should return JSON with `"status": "online"`.

## Important Free-tier notes

Render Free web services can spin down after inactivity and take time to wake up. This can delay Telegram webhook updates. Free instances also have limited memory and ephemeral local storage. This project keeps pending upload state in memory, so a restart clears a pending selection; ask the user to upload the file again.

## Safety

Uploaded Lua/Luau is treated as untrusted text. Do not add code that executes user uploads on the web service. Any future dynamic analysis engine must run in a separately isolated sandbox with no secrets, no network access, strict CPU/memory/time limits, and disposable storage.
