import asyncio, os
from typing import Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from .discovery import discover
from .logs import LogHub

app, hub, state = FastAPI(title="AutoSIEM"), LogHub(), {"topology": {"nodes": [], "edges": []}}
STATIC = os.path.join(os.path.dirname(__file__), "static")

async def refresh():
    while True:
        state["topology"] = await asyncio.to_thread(discover)
        hub.sync(state["topology"]["nodes"])
        await asyncio.sleep(int(os.environ.get("AUTOSIEM_INTERVAL", "3")))

def analysis():
    return {"services": hub.summary(), "alerts": list(hub.alerts)[::-1], "journal": hub.journal,
            "files": [{"service": v["svc"], "path": p} for p, v in hub.files.items()], "root": os.geteuid() == 0}

@app.on_event("startup")
async def startup():
    await hub.start_journal()
    asyncio.create_task(refresh()); asyncio.create_task(hub.run())

@app.get("/api/topology")
def topology(): return state["topology"]

@app.get("/api/analysis")
def analysis_api(): return analysis()

@app.websocket("/ws")                       # real-time push: topology + analysis every second
async def ws(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            await ws.send_json({"topology": state["topology"], "analysis": analysis()}); await asyncio.sleep(1)
    except (WebSocketDisconnect, RuntimeError): pass

@app.get("/")
def index(): return FileResponse(os.path.join(STATIC, "index.html"))
