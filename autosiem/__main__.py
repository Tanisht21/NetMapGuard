import asyncio, os, uvicorn
from .app import app, agent_app, TOKEN, AGENT_PORT
if os.geteuid() != 0: print("NOTE: not running as root - root-only logs (/var/log/secure, httpd...) and other users' processes may be invisible.")
cfg = lambda a, host, port: uvicorn.Config(a, host=host, port=port, log_level="warning")
ui = uvicorn.Server(cfg(app, os.environ.get("AUTOSIEM_HOST", "127.0.0.1"), int(os.environ.get("AUTOSIEM_PORT", "8088"))))
intake = uvicorn.Server(cfg(agent_app, os.environ.get("AUTOSIEM_AGENT_HOST", "0.0.0.0"), AGENT_PORT))
print(f"Dashboard: http://127.0.0.1:{ui.config.port}   Agent intake: port {AGENT_PORT}   Agent token: {TOKEN}")
async def main(): await asyncio.gather(ui.serve(), intake.serve())
try: asyncio.run(main())
except KeyboardInterrupt: pass
