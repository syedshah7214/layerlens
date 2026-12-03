"""Build two synthetic `docker save` archives (bloated vs multi-stage) and store their layer listings.

The archives are real tar files in docker-save layout (manifest.json, config, one tar per layer, whiteouts) so the
listing goes through the same reader as a real image. File contents are filler bytes; sizes, paths and the
Dockerfile history mimic a typical Python API image. Seeded, so the output is reproducible.
"""

import hashlib
import io
import json
import random
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(ROOT))
from layerlens.image import read_image  # noqa: E402

OUT = ROOT / "layerlens" / "samples"
MB = 1024 * 1024
rng = random.Random(42)


class ZeroFile(io.RawIOBase):
    """Unique header + zeros, streamed (no big buffers in memory)."""

    def __init__(self, header: bytes, size: int):
        self.data, self.size, self.pos = header[:size], size, 0

    def readable(self):
        return True

    def readinto(self, b):
        n = min(len(b), self.size - self.pos)
        if n <= 0:
            return 0
        chunk = bytearray(n)
        if self.pos < len(self.data):
            part = self.data[self.pos : self.pos + n]
            chunk[: len(part)] = part
        b[:n] = chunk
        self.pos += n
        return n


def layer_tar(files, path):
    with tarfile.open(path, "w") as t:
        for name, size, content_key in files:
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = size
            ti.mode = 0o644
            t.addfile(ti, ZeroFile((content_key or name).encode(), size) if size else io.BytesIO(b""))


def spread(prefix, n, total, ext=""):
    weights = [rng.paretovariate(1.3) for _ in range(n)]
    s = sum(weights)
    return [(f"{prefix}/f{i:03d}{ext}", max(1024, int(total * w / s)), None) for i, w in enumerate(weights)]


def debian_base(scale=1.0):
    return (
        spread("/usr/lib/x86_64-linux-gnu", 160, int(38 * MB * scale), ".so")
        + spread("/usr/bin", 90, int(14 * MB * scale))
        + spread("/usr/share/doc", 70, int(6 * MB * scale))
        + spread("/usr/share/locale", 40, int(5 * MB * scale), ".mo")
        + spread("/etc", 50, 400_000)
        + [("/etc/ssl/certs/ca-certificates.crt", 210_000, None)]
    )


def python_runtime(slim=False):
    return spread("/usr/local/lib/python3.12", 300, int((38 if slim else 52) * MB), ".py") + [("/usr/local/bin/python3.12", 18_000, None)]


def app_files(with_junk):
    files = spread("/app/src/shopapi", 60, 2 * MB, ".py") + [("/app/requirements.txt", 900, None), ("/app/README.md", 4000, None)]
    if with_junk:
        files += spread("/app/.git/objects/pack", 6, 31 * MB, ".pack") + [("/app/.git/config", 300, None)]
        files += [("/app/.env", 600, None), ("/app/deploy/id_rsa", 3200, None)]
        files += spread("/app/tests", 40, 3 * MB, ".py") + [("/app/data/orders-dump.sql", 124 * MB, None)]
    return files


def build(name, tag, layers, user):
    tmp = Path(tempfile.mkdtemp())
    history, layer_paths = [], []
    for i, (cmd, files) in enumerate(layers):
        lp = f"{i:02d}{hashlib.sha256(cmd.encode()).hexdigest()[:10]}/layer.tar"
        (tmp / lp).parent.mkdir(parents=True)
        layer_tar(files, tmp / lp)
        layer_paths.append(lp)
        history.append({"created_by": cmd})
    config = {
        "config": {"User": user, "Env": ["PATH=/usr/local/bin:/usr/bin", "PYTHONUNBUFFERED=1", "DATABASE_URL=postgres://redacted"], "Cmd": ["gunicorn", "shopapi.wsgi"], "WorkingDir": "/app", "ExposedPorts": {"8000/tcp": {}}},
        "history": history[:1] + [{"created_by": "/bin/sh -c #(nop) ENV PYTHONUNBUFFERED=1", "empty_layer": True}] + history[1:],
    }
    (tmp / "config.json").write_text(json.dumps(config))
    (tmp / "manifest.json").write_text(json.dumps([{"Config": "config.json", "RepoTags": [tag], "Layers": layer_paths}]))
    archive = tmp / "image.tar"
    with tarfile.open(archive, "w") as t:
        for p in ["manifest.json", "config.json", *layer_paths]:
            t.add(tmp / p, arcname=p)
    size_mb = archive.stat().st_size / MB
    with archive.open("rb") as fh:
        listing = read_image(fh)
    (OUT / f"{name}.json").write_text(json.dumps(listing, separators=(",", ":")))
    shutil.rmtree(tmp, ignore_errors=True)
    print(name, tag, f"{size_mb:.0f} MB archive ->", f"{(OUT / f'{name}.json').stat().st_size // 1024} KB listing")


app = app_files(True)
build(
    "shop-api-bloated",
    "shop-api:1.8.0",
    [
        ("/bin/sh -c #(nop) ADD file:9b1c3f in / ", debian_base()),
        ("/bin/sh -c apt-get update", spread("/var/lib/apt/lists", 30, 46 * MB)),
        ("/bin/sh -c apt-get install -y build-essential python3-dev libpq-dev",
         spread("/usr/lib/gcc/x86_64-linux-gnu/12", 40, 96 * MB) + [("/usr/bin/gcc-12", 1_300_000, None), ("/usr/bin/g++-12", 1_400_000, None), ("/usr/bin/make", 260_000, None)]
         + spread("/usr/include", 400, 34 * MB, ".h") + spread("/var/cache/apt/archives", 70, 82 * MB, ".deb")),
        ("/bin/sh -c #(nop) COPY dir:4f2a9c in /app ", app),
        ("/bin/sh -c pip install -r /app/requirements.txt", python_runtime() + spread("/root/.cache/pip/http", 120, 71 * MB)),
        ("/bin/sh -c rm -rf /app/data/orders-dump.sql /app/tests", [("/app/data/.wh.orders-dump.sql", 0, None), ("/app/.wh.tests", 0, None)]),
        ("/bin/sh -c chmod -R 755 /app", [(p, s, p) for p, s, _ in app if not p.startswith(("/app/data", "/app/tests"))]),
    ],
    user="",
)
build(
    "shop-api-slim",
    "shop-api:1.9.0-slim",
    [
        ("/bin/sh -c #(nop) ADD file:1d7e0b in / ", debian_base(0.55)),
        ("/bin/sh -c #(nop) COPY dir:7aa1 in /usr/local/lib/python3.12 ", python_runtime(slim=True)),
        ("/bin/sh -c #(nop) COPY file:51c2 in /app/requirements.txt ", [("/app/requirements.txt", 900, None)]),
        ("/bin/sh -c #(nop) COPY --chown=app:app dir:0b3e in /app ", app_files(False)),
        ("/bin/sh -c useradd --uid 10001 app", [("/etc/passwd", 1100, None), ("/etc/group", 600, None)]),
    ],
    user="10001",
)
