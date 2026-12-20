"""
NetRadar — Standalone Live PC Network Globe & App Inspector.
Port: 8766 (default).
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import List, Set

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
import uvicorn

from netradar_engine import NetRadarEngine, reveal_in_explorer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
os.makedirs(STATIC_DIR, exist_ok=True)

PORT = int(os.environ.get("NETRADAR_PORT", "8766"))

app = FastAPI(title="NetRadar", version="2.0.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

radar = NetRadarEngine(poll_interval=2.0)
clients: Set[WebSocket] = set()


async def _broadcaster() -> None:
    while True:
        await asyncio.sleep(2.0)
        if not clients:
            continue
        payload = json.dumps({"type": "radar_update", "data": radar.get_snapshot()})
        dead: List[WebSocket] = []
        for ws in list(clients):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            clients.discard(ws)


@app.on_event("startup")
async def on_startup() -> None:
    radar.start()
    asyncio.create_task(_broadcaster())


@app.on_event("shutdown")
async def on_shutdown() -> None:
    radar.stop()


@app.get("/", response_class=HTMLResponse)
async def home() -> Response:
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/api/snapshot")
async def snapshot() -> JSONResponse:
    return JSONResponse(radar.get_snapshot())


@app.post("/api/watch-ip")
async def watch_ip(request: Request) -> JSONResponse:
    body = await request.json()
    ip = str(body.get("ip", "")).strip()
    if not ip:
        raise HTTPException(status_code=400, detail="Missing IP")
    watched = radar.toggle_watch_ip(ip)
    return JSONResponse({"ok": True, "ip": ip, "watched": watched})


@app.post("/api/reveal-exe")
async def reveal_exe(request: Request) -> JSONResponse:
    body = await request.json()
    ok = reveal_in_explorer(str(body.get("exe", "")))
    return JSONResponse({"ok": ok})


@app.post("/api/quit-app")
async def quit_app(request: Request) -> JSONResponse:
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Local PC only")
    body = await request.json()
    pids = body.get("pids")
    if not isinstance(pids, list):
        pid = int(body.get("pid", 0))
        pids = [pid] if pid else []
    res = radar.kill_pids([int(p) for p in pids])
    return JSONResponse(res)


@app.get("/api/export")
async def export_report() -> Response:
    payload = json.dumps(radar.get_snapshot(), indent=2)
    fname = f"netradar_report_{time.strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        content=payload,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket) -> None:
    await ws.accept()
    clients.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "radar_update", "data": radar.get_snapshot()}))
        while True:
            _ = await ws.receive_text()
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        clients.discard(ws)


if __name__ == "__main__":
    print("=" * 54)
    print(f"  NetRadar Live Globe running at http://127.0.0.1:{PORT}")
    print("=" * 54)
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
