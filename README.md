<div align="center">

# 🐳 LayerLens

**`docker images` says 640 MB. Where did it all go?**
LayerLens reads a `docker save` archive layer by layer — without extracting it — and shows the bytes you ship but
never use: files deleted in a later layer, chmod copies, package caches, compilers, `.git` folders, and files that
look like secrets. Every finding comes with the fix and how much it saves.

`docker save / OCI archives` · `whiteouts & opaque dirs` · `wasted-bytes accounting` · `secret-looking paths` · `Dockerfile-order hints` · `efficiency grade` · `CLI + API + dashboard`

![Dashboard](docs/screenshots/dashboard.png)

</div>

## What it finds

| Finding | Why it matters |
|---|---|
| `DELETED_IN_LATER_LAYER` | `RUN rm` in a later layer does not shrink the image — the bytes stay in the earlier layer |
| `PERMISSION_COPY` | `chmod -R` / `chown -R` in its own RUN copies every file again |
| `CACHE_LEFT_BEHIND` | apt lists and archives, pip, npm, yarn, apk, Go and Maven caches |
| `BUILD_TOOLS_IN_RUNTIME` | gcc, make and headers belong in a builder stage |
| `VCS_METADATA` | `.git` copied in — size and history |
| `SENSITIVE_FILES` | `.env`, SSH keys, `*.pem`, `.npmrc`, cloud credentials (paths only — contents are never read) |
| `RUNS_AS_ROOT`, `LARGE_FILES`, `DUPLICATE_FILES` | runtime hardening and size hygiene |
| `CACHE_BUSTING_ORDER`, `SPLIT_APT_UPDATE` | Dockerfile order problems seen in the image history |

Efficiency = bytes visible in the final filesystem ÷ bytes in all layers. The grade also subtracts for high and
medium findings.

## Example (synthetic images built by `scripts/make_samples.py`)

| Image | Size | Efficiency | Grade | Could save |
|---|---:|---:|:---:|---:|
| `shop-api:1.8.0` — single stage, chmod layer, SQL dump deleted later | 640.4 MB | 75.0 % | F | ~523 MB |
| `shop-api:1.9.0-slim` — multi-stage, `COPY --chown`, non-root user | 75.3 MB | 100 % | A | — |

The samples are real `docker save`-format archives with filler file contents; the dashboard ships their compact
listings (90 KB and 46 KB) instead of the archives.

## Quick start

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn layerlens.api:app --port 8409                   # dashboard: http://localhost:8409
```

### CLI (works on any image you can `docker save`)

```bash
docker save -o myapp.tar myapp:latest
python -m layerlens analyze myapp.tar
python -m layerlens analyze myapp.tar --min-efficiency 90 --save-listing myapp.json
```

Exit codes: `0` no high-severity finding and efficiency ≥ `--min-efficiency` · `1` otherwise · `2` invalid input.
`--save-listing` writes a small JSON you can upload to the dashboard instead of the whole archive.

### API

`POST /api/analyze` (`{"sample": …}` or `{"listing": …}`) · `POST /api/analyze-archive` (raw `docker save` body, ≤ 500 MB, streamed to a temp file) · `GET /health` · OpenAPI at `/docs`.

## Security notes

The archive is treated as untrusted: nothing is extracted to disk, member counts and JSON sizes are capped, layer
tars are only read; environment variable **values are dropped** (only names are kept); secret detection looks at
paths, never contents.

## Engineering

Standard library only for the analysis (tarfile, hashlib), FastAPI for the API, single-file dashboard,
pytest with a ≥ 85 % coverage gate, ruff, pip-audit, Dependabot and GitHub Actions CI.

## License

MIT
