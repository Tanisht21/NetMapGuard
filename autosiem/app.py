import asyncio, hmac, json, os, secrets
from typing import Optional
from fastapi import Body, FastAPI, Header, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from .discovery import discover
from .logs import LogHub
from .netscan import NetScanner

app, hub, state = FastAPI(title="AutoSIEM"), LogHub(), {"topology": {"nodes": [], "edges": []}}
scanner = None                              # created at startup (needs the running event loop)
TOKEN = os.environ.get("AUTOSIEM_TOKEN") or secrets.token_urlsafe(9)      # shared secret for agents running on the VMs
AGENT_PORT = int(os.environ.get("AUTOSIEM_AGENT_PORT", "8089"))
agent_app = FastAPI(title="AutoSIEM agent intake")                         # separate port: dashboard can stay on 127.0.0.1, VMs only reach this
STATIC = os.path.join(os.path.dirname(__file__), "static")

async def refresh():
    while True:
        state["topology"] = await asyncio.to_thread(discover)
        hub.sync(state["topology"]["nodes"])
        await scanner.refresh_local()
        await asyncio.sleep(int(os.environ.get("AUTOSIEM_INTERVAL", "3")))

def analysis():
    return {"services": hub.summary(), "alerts": list(hub.alerts)[::-1], "journal": hub.journal,
            "files": [{"service": v["svc"], "path": p} for p, v in hub.files.items()], "root": os.geteuid() == 0}

@app.on_event("startup")
async def startup():
    global scanner
    scanner = NetScanner()
    await hub.start_journal()
    asyncio.create_task(refresh()); asyncio.create_task(hub.run()); asyncio.create_task(scanner.run())

@app.get("/api/topology")
def topology(): return state["topology"]

@app.get("/api/network")
def network_api(): return scanner.snapshot()

@app.post("/api/network/scan")              # body: {"subnets": "192.168.1.0/24, 10.0.0.0/24"} (optional; default = auto-detect)
def network_scan(body: Optional[dict] = Body(default=None)):
    try: scanner.request((body or {}).get("subnets"))
    except ValueError as e: return JSONResponse({"error": str(e)}, status_code=400)
    except RuntimeError as e: return JSONResponse({"error": str(e)}, status_code=409)
    return {"started": True}

@app.get("/api/agent/info")
def agent_info(): return {"port": AGENT_PORT, "token": TOKEN}

@agent_app.get("/agent.py")
def agent_script(): return FileResponse(os.path.join(os.path.dirname(__file__), "agent.py"), media_type="text/x-python")

@agent_app.post("/api/agent/report")
async def agent_report(request: Request, x_token: str = Header(default="")):
    if scanner is None: return JSONResponse({"error": "collector is starting"}, status_code=503)
    if not hmac.compare_digest(x_token.encode(), TOKEN.encode()): return JSONResponse({"error": "bad token"}, status_code=401)
    body = await request.body()
    if len(body) > 2_000_000: return JSONResponse({"error": "report too large"}, status_code=413)
    try: rep = json.loads(body)
    except ValueError: return JSONResponse({"error": "invalid json"}, status_code=400)
    scanner.ingest(rep if isinstance(rep, dict) else {}, request.client.host if request.client else "")
    return {"ok": True}

@app.get("/api/analysis")
def analysis_api(): return analysis()

@app.websocket("/ws")                       # real-time push: topology + analysis + network every second
async def ws(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            await ws.send_json({"topology": state["topology"], "analysis": analysis(), "network": scanner.snapshot()}); await asyncio.sleep(1)
    except (WebSocketDisconnect, RuntimeError): pass

@app.get("/")
def index(): return FileResponse(os.path.join(STATIC, "index.html"))
