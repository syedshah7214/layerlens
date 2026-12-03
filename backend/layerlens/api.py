"""LayerLens HTTP API + dashboard.  Run: uvicorn layerlens.api:app --port 8409"""

import json
import tempfile
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from . import __version__
from .analyze import AnalysisError, analyze
from .image import ImageError, read_image

HERE = Path(__file__).resolve().parent
SAMPLES = {p.stem: p for p in sorted((HERE / "samples").glob("*.json"))}
MAX_JSON_BODY = 10_000_000
MAX_ARCHIVE = 500 * 1024 * 1024

app = FastAPI(title="LayerLens", version=__version__, description="Container image layer waste and risk analyzer.")


@app.middleware("http")
async def guard(request: Request, call_next):
    length = request.headers.get("content-length")
    limit = MAX_ARCHIVE if request.url.path == "/api/analyze-archive" else MAX_JSON_BODY
    if length and length.isdigit() and int(length) > limit:
        return JSONResponse({"detail": f"request is too large (max {limit // 1_000_000} MB)"}, status_code=413)
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
        )
    return response


class AnalyzeIn(BaseModel):
    sample: Literal["shop-api-bloated", "shop-api-slim"] | None = "shop-api-bloated"
    listing: dict | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/samples")
def samples() -> list[str]:
    return list(SAMPLES)


@app.post("/api/analyze")
def analyze_endpoint(body: AnalyzeIn) -> dict:
    if body.listing is not None:
        listing, source = body.listing, "uploaded listing"
    elif body.sample:
        listing, source = json.loads(SAMPLES[body.sample].read_text(encoding="utf-8")), f"sample '{body.sample}'"
    else:
        raise HTTPException(422, "send 'listing' or 'sample'")
    try:
        res = analyze(listing)
    except AnalysisError as exc:
        raise HTTPException(422, str(exc)) from exc
    res["source"] = source
    return res


@app.post("/api/analyze-archive")
async def analyze_archive(request: Request) -> dict:
    """Raw body = the file written by `docker save -o image.tar <image>` (optionally gzip-compressed)."""
    received = 0
    with tempfile.TemporaryFile() as tmp:
        async for chunk in request.stream():
            received += len(chunk)
            if received > MAX_ARCHIVE:
                raise HTTPException(413, "archive is larger than 500 MB — use the CLI for big images")
            tmp.write(chunk)
        if not received:
            raise HTTPException(422, "empty body")
        tmp.seek(0)
        try:
            res = analyze(read_image(tmp))
        except (ImageError, AnalysisError) as exc:
            raise HTTPException(422, str(exc)) from exc
    res["source"] = "uploaded archive"
    return res


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(HERE / "static" / "index.html")
