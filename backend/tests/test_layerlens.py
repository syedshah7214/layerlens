import gzip
import io
import json
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from layerlens import cli
from layerlens.analyze import AnalysisError, _human, analyze
from layerlens.api import SAMPLES, app
from layerlens.image import ImageError, read_image

MB = 1024 * 1024
client = TestClient(app)


def _layer(files, gz=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files:
            if data is None:  # symlink
                ti = tarfile.TarInfo(name)
                ti.type = tarfile.SYMTYPE
                ti.linkname = "target"
                t.addfile(ti)
                continue
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw) if gz else raw


def make_image(layers, cmds, user="", gz_last=False, tag="demo:1"):
    """layers: list of [(path, bytes)], returns docker-save tar bytes."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        paths = []
        for i, files in enumerate(layers):
            data = _layer(files, gz=gz_last and i == len(layers) - 1)
            p = f"l{i}/layer.tar"
            ti = tarfile.TarInfo(p)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
            paths.append(p)
        history = [{"created_by": c} for c in cmds]
        history.insert(1, {"created_by": "ENV X=1", "empty_layer": True})
        cfg = json.dumps(
            {"config": {"User": user, "Env": ["SECRET_TOKEN=abc123", "PATH=/bin"]}, "history": history}
        ).encode()
        man = json.dumps([{"Config": "cfg.json", "RepoTags": [tag], "Layers": paths}]).encode()
        for name, data in (("cfg.json", cfg), ("manifest.json", man)):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return out.getvalue()


BLOAT = make_image(
    [
        [("usr/bin/app", b"A" * 1000), ("etc/os-release", b"debian")],
        [
            ("var/cache/apt/archives/x.deb", b"d" * (2 * MB)),
            ("app/big.sql", b"S" * (3 * MB)),
            ("app/.env", b"KEY=1"),
            ("app/.git/HEAD", b"ref"),
        ]
        + [(f"app/src/m{i}.py", bytes([i]) * (400 * 1024)) for i in range(4)],
        [("app/.wh.big.sql", b""), ("usr/bin/link", None)],
        [(f"app/src/m{i}.py", bytes([i]) * (400 * 1024)) for i in range(4)],
    ],
    [
        "/bin/sh -c #(nop) ADD file:x in /",
        "/bin/sh -c #(nop) COPY dir:y in /app",
        "/bin/sh -c rm /app/big.sql",
        "/bin/sh -c chmod -R 755 /app",
    ],
    gz_last=True,
)


def test_read_image_reads_layers_and_hides_env_values():
    listing = read_image(io.BytesIO(BLOAT))
    assert listing["image"] == "demo:1"
    assert len(listing["layers"]) == 4
    assert listing["layers"][1]["created_by"].endswith("COPY dir:y in /app")  # empty_layer history skipped
    assert listing["config"]["env_names"] == ["PATH", "SECRET_TOKEN"]
    assert "abc123" not in json.dumps(listing)
    kinds = {f[3] for f in listing["layers"][2]["files"]}
    assert kinds == {"w", "l"}
    assert listing["layers"][3]["size"] == 4 * 400 * 1024  # gzip-compressed (OCI-style) layer read too


def test_analyze_bloated():
    r = analyze(read_image(io.BytesIO(BLOAT)))
    kinds = {f["kind"] for f in r["findings"]}
    assert {
        "DELETED_IN_LATER_LAYER",
        "PERMISSION_COPY",
        "CACHE_LEFT_BEHIND",
        "SENSITIVE_FILES",
        "VCS_METADATA",
        "RUNS_AS_ROOT",
    } <= kinds
    assert r["wasted_bytes"] == 3 * MB + 4 * 400 * 1024
    assert r["layers"][1]["wasted"] == r["wasted_bytes"]
    assert r["efficiency_pct"] < 70 and r["grade"] in ("D", "F")
    sens = next(f for f in r["findings"] if f["kind"] == "SENSITIVE_FILES")
    assert any("/app/.env" in p for p in sens["paths"])
    assert r["findings"][0]["severity"] == "high"


def test_opaque_whiteout_and_clean_image():
    img = make_image(
        [[("opt/a/x", b"1" * 2000), ("opt/a/y", b"2" * 3000)], [("opt/a/.wh..wh..opq", b""), ("opt/a/z", b"3")]],
        ["ADD rootfs", "RUN rebuild"],
        user="1000",
    )
    r = analyze(read_image(io.BytesIO(img)))
    assert r["wasted_bytes"] == 5000 and r["final_bytes"] == 1
    assert not any(f["severity"] in ("high", "medium") for f in r["findings"])


def test_build_tools_duplicates_large_and_order_hints():
    big = b"\0" * (51 * MB)
    listing = {
        "image": "x",
        "config": {"user": "app"},
        "layers": [
            {"created_by": "/bin/sh -c apt-get update", "files": [["/var/lib/apt/lists/a", 2 * MB, "h0", "f"]]},
            {
                "created_by": "/bin/sh -c #(nop) COPY dir:abc in /app ",
                "files": [
                    ["/usr/bin/gcc-12", 6 * MB, "h1", "f"],
                    ["/data/a.bin", len(big), "dup", "f"],
                    ["/data/b.bin", len(big), "dup", "f"],
                ],
            },
            {
                "created_by": "/bin/sh -c pip install -r requirements.txt",
                "files": [["/root/.cache/pip/x", 2 * MB, "h2", "f"]],
            },
        ],
    }
    kinds = {f["kind"] for f in analyze(listing)["findings"]}
    assert {
        "BUILD_TOOLS_IN_RUNTIME",
        "DUPLICATE_FILES",
        "LARGE_FILES",
        "CACHE_BUSTING_ORDER",
        "SPLIT_APT_UPDATE",
    } <= kinds


@pytest.mark.parametrize(
    "listing",
    [{}, {"layers": []}, {"layers": [{"files": "x"}]}, {"layers": [{"files": [["/a", "big", None, "f"]]}]}],
)
def test_bad_listing(listing):
    with pytest.raises(AnalysisError):
        analyze(listing)


def _tar(members):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return out.getvalue()


@pytest.mark.parametrize(
    ("data", "msg"),
    [
        (b"not a tar at all", "not a tar"),
        (_tar([("x", b"1")]), "manifest.json"),
        (_tar([("manifest.json", b"{bad")]), "valid JSON"),
        (_tar([("manifest.json", b"{}")]), "docker save manifest"),
        (_tar([("manifest.json", b'[{"Config":"c.json","Layers":["l.tar"]}]'), ("c.json", b"[]")]), "config"),
        (_tar([("manifest.json", b'[{"Config":"c.json","Layers":["l.tar"]}]'), ("c.json", b"{}")]), "missing"),
        (
            _tar(
                [("manifest.json", b'[{"Config":"c.json","Layers":["l.tar"]}]'), ("c.json", b"{}"), ("l.tar", b"junk")]
            ),
            "not a valid tar",
        ),
    ],
)
def test_bad_archives(data, msg):
    with pytest.raises(ImageError, match=msg):
        read_image(io.BytesIO(data))


def test_samples_tell_the_story():
    bloated = analyze(json.loads(SAMPLES["shop-api-bloated"].read_text()))
    slim = analyze(json.loads(SAMPLES["shop-api-slim"].read_text()))
    assert bloated["grade"] == "F" and slim["grade"] == "A"
    assert bloated["potential_saving_bytes"] > 400 * MB
    assert slim["findings"] == []


def test_human():
    assert _human(512) == "512 B" and _human(1536) == "1.5 KB" and _human(3 * 1024**3) == "3.0 GB"


def test_api():
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/api/samples").json() == ["shop-api-bloated", "shop-api-slim"]
    r = client.post("/api/analyze", json={"sample": "shop-api-slim"})
    assert r.status_code == 200 and r.json()["grade"] == "A"
    assert r.headers["x-content-type-options"] == "nosniff"
    up = client.post("/api/analyze-archive", content=BLOAT, headers={"content-type": "application/octet-stream"})
    assert up.status_code == 200 and up.json()["source"] == "uploaded archive"
    assert client.post("/api/analyze-archive", content=b"junk").status_code == 422
    assert client.post("/api/analyze-archive", content=b"").status_code == 422
    listing = read_image(io.BytesIO(BLOAT))
    assert client.post("/api/analyze", json={"listing": listing}).json()["source"] == "uploaded listing"
    assert client.post("/api/analyze", json={"listing": {}}).status_code == 422
    assert client.post("/api/analyze", json={"sample": None}).status_code == 422
    big = client.post(
        "/api/analyze", content=b"{}", headers={"content-length": "99999999", "content-type": "application/json"}
    )
    assert big.status_code == 413
    assert "LayerLens" in client.get("/").text


def test_cli(tmp_path, capsys):
    img = tmp_path / "img.tar"
    img.write_bytes(BLOAT)
    listing = tmp_path / "listing.json"
    assert cli.main(["analyze", str(img), "--save-listing", str(listing)]) == 1
    out = capsys.readouterr().out
    assert "DELETED_IN_LATER_LAYER" in out and "fix:" in out
    assert cli.main(["analyze", str(listing), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["image"] == "demo:1"
    slim = str(Path(SAMPLES["shop-api-slim"]))
    assert cli.main(["analyze", slim]) == 0
    assert cli.main(["analyze", slim, "--min-efficiency", "101"]) == 1
    bad = tmp_path / "bad.tar"
    bad.write_bytes(b"nope")
    assert cli.main(["analyze", str(bad)]) == 2
