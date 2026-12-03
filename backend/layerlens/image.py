"""Read a `docker save` / OCI image archive into a compact layer listing — without extracting anything to disk.

The archive is untrusted input: members are only *read*, never extracted; counts and sizes are capped; environment
variable values are never kept (they often hold secrets), only their names.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import tarfile
from typing import IO

MAX_LAYERS = 200
MAX_FILES = 400_000
MAX_JSON = 8_000_000
HASH_LIMIT = 8 * 1024 * 1024  # hash files up to 8 MB for duplicate detection


class ImageError(ValueError):
    pass


def _norm(name: str) -> str:
    p = posixpath.normpath("/" + name.lstrip("./"))
    return "/" if p == "." else p


def _read_json(tf: tarfile.TarFile, name: str) -> object:
    try:
        m = tf.getmember(name)
    except KeyError as exc:
        raise ImageError(f"archive has no {name}") from exc
    if m.size > MAX_JSON:
        raise ImageError(f"{name} is too large")
    fh = tf.extractfile(m)
    if fh is None:
        raise ImageError(f"{name} is not a file")
    try:
        return json.loads(fh.read())
    except ValueError as exc:
        raise ImageError(f"{name} is not valid JSON") from exc


def _layer_files(fh: IO[bytes], budget: list[int]) -> tuple[list[list], int]:
    files: list[list] = []
    total = 0
    with tarfile.open(fileobj=fh, mode="r:*") as lt:
        for m in lt:
            budget[0] -= 1
            if budget[0] < 0:
                raise ImageError(f"image has more than {MAX_FILES:,} files")
            path = _norm(m.name)
            base = posixpath.basename(path)
            if base == ".wh..wh..opq":
                files.append([posixpath.dirname(path), 0, None, "o"])
            elif base.startswith(".wh."):
                files.append([posixpath.join(posixpath.dirname(path), base[4:]), 0, None, "w"])
            elif m.isfile():
                sha = None
                if m.size <= HASH_LIMIT:
                    data = lt.extractfile(m)
                    sha = hashlib.sha256(data.read()).hexdigest()[:16] if data else None
                files.append([path, m.size, sha, "f"])
                total += m.size
            elif m.issym() or m.islnk():
                files.append([path, 0, None, "l"])
    return files, total


def read_image(fileobj: IO[bytes]) -> dict:
    try:
        tf = tarfile.open(fileobj=fileobj, mode="r:*")  # noqa: SIM115 - closed by the with-block below
    except tarfile.TarError as exc:
        raise ImageError("not a tar archive (expected the output of `docker save`)") from exc
    with tf:
        manifest = _read_json(tf, "manifest.json")
        if not isinstance(manifest, list) or not manifest or not isinstance(manifest[0], dict):
            raise ImageError("manifest.json is not a docker save manifest")
        entry = manifest[0]
        layer_paths = entry.get("Layers") or []
        if len(layer_paths) > MAX_LAYERS:
            raise ImageError(f"more than {MAX_LAYERS} layers")
        cfg = _read_json(tf, entry.get("Config", ""))
        if not isinstance(cfg, dict):
            raise ImageError("image config is not an object")
        history = [h for h in cfg.get("history", []) if not h.get("empty_layer")]
        c = cfg.get("config") or {}
        budget = [MAX_FILES]
        layers = []
        for i, lp in enumerate(layer_paths):
            try:
                member = tf.getmember(lp)
            except KeyError as exc:
                raise ImageError(f"layer {lp} missing from archive") from exc
            fh = tf.extractfile(member)
            if fh is None:
                raise ImageError(f"layer {lp} is not a file")
            try:
                files, size = _layer_files(fh, budget)
            except tarfile.TarError as exc:
                raise ImageError(f"layer {i + 1} is not a valid tar") from exc
            created_by = history[i].get("created_by", "") if i < len(history) else ""
            layers.append(
                {
                    "digest": posixpath.basename(posixpath.dirname(lp)) or posixpath.basename(lp),
                    "created_by": created_by[:2000],
                    "size": size,
                    "files": files,
                }
            )
        return {
            "image": (entry.get("RepoTags") or ["<untagged>"])[0],
            "config": {
                "user": c.get("User") or "",
                "env_names": sorted({str(e).split("=", 1)[0] for e in c.get("Env") or []}),
                "cmd": c.get("Cmd"),
                "entrypoint": c.get("Entrypoint"),
                "workdir": c.get("WorkingDir") or "",
                "exposed_ports": sorted((c.get("ExposedPorts") or {}).keys()),
            },
            "layers": layers,
        }
