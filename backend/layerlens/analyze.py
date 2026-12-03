"""Find wasted bytes and risky content in a container image listing (see image.py)."""

from __future__ import annotations

import fnmatch
import re
from collections import defaultdict

MB = 1024 * 1024


class AnalysisError(ValueError):
    pass


CACHE_DIRS = {
    "/var/cache/apt": "apt package cache",
    "/var/lib/apt/lists": "apt package lists",
    "/var/cache/apk": "apk cache",
    "/var/cache/yum": "yum cache",
    "/var/cache/dnf": "dnf cache",
    "/root/.cache/pip": "pip download cache",
    "/root/.npm": "npm cache",
    "/usr/local/share/.cache/yarn": "yarn cache",
    "/root/.cache/go-build": "Go build cache",
    "/root/.m2/repository": "Maven repository",
    "/tmp": "files left in /tmp",  # noqa: S108 - a path inside the image, not a temp file we create
}
BUILD_TOOLS = [
    "/usr/bin/gcc*",
    "/usr/bin/g++*",
    "/usr/bin/make",
    "/usr/lib/gcc/*",
    "/usr/libexec/gcc/*",
    "/usr/include/*",
]
SENSITIVE = [
    ("*/.env", "environment file"),
    ("*/.env.*", "environment file"),
    ("*/id_rsa", "SSH private key"),
    ("*/id_ed25519", "SSH private key"),
    ("*.pem", "PEM key or certificate"),
    ("*.key", "private key"),
    ("*/.aws/credentials", "AWS credentials file"),
    ("*/.npmrc", "npm config (may hold a token)"),
    ("*/.pypirc", "PyPI config (may hold a token)"),
    ("*/.docker/config.json", "Docker registry credentials"),
    ("*/.git-credentials", "git credentials"),
]
SAFE_KEYS = ("/etc/ssl/", "/usr/share/ca-certificates/", "/usr/lib/ssl/", "/usr/local/lib/python", "/usr/lib/python")


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"  # pragma: no cover


def _short(cmd: str) -> str:
    c = re.sub(r"^/bin/sh -c (#\(nop\) )?", "", cmd or "").strip()
    c = re.sub(r"\s+", " ", c)
    return c or "(no history)"


def analyze(listing: dict) -> dict:
    layers = listing.get("layers")
    if not isinstance(layers, list) or not layers:
        raise AnalysisError("listing has no layers")
    fs: dict[str, tuple[int, int, str | None]] = {}  # path -> (layer, size, sha)
    waste_by_layer = [0] * len(layers)
    wasted_items: list[dict] = []
    rewrites = [0] * len(layers)
    rewrite_bytes = [0] * len(layers)
    deleted_bytes_by_layer = [0] * len(layers)

    def drop(path: str, reason: str, by: int) -> None:
        li, size, _ = fs.pop(path)
        waste_by_layer[li] += size
        if reason == "deleted":
            deleted_bytes_by_layer[by] += size
        if size:
            wasted_items.append({"path": path, "size": size, "layer": li, "removed_in": by, "reason": reason})

    for li, layer in enumerate(layers):
        files = layer.get("files")
        if not isinstance(files, list):
            raise AnalysisError(f"layer {li + 1} has no file list")
        for item in files:
            try:
                path, size, sha, kind = item
                size = int(size)
            except (TypeError, ValueError) as exc:
                raise AnalysisError(f"layer {li + 1}: bad file entry") from exc
            if kind in ("w", "o"):
                victims = [p for p in fs if (_under(p, path) if kind == "w" else p.startswith(path.rstrip("/") + "/"))]
                for p in victims:
                    drop(p, "deleted", li)
                continue
            if path in fs:
                old = fs[path]
                if sha and old[2] == sha:
                    rewrites[li] += 1
                    rewrite_bytes[li] += old[1]
                drop(path, "overwritten", li)
            fs[path] = (li, size, sha)

    total = sum(int(sz) for layer in layers for _, sz, _, k in layer["files"] if k == "f")
    final = sum(v[1] for v in fs.values())
    wasted = total - final
    findings: list[dict] = []

    def add(
        kind: str, severity: str, title: str, detail: str, saving: int = 0, fix: str = "", paths: list | None = None
    ) -> None:
        findings.append(
            {
                "kind": kind,
                "severity": severity,
                "title": title,
                "detail": detail,
                "saving": saving,
                "fix": fix,
                "paths": (paths or [])[:8],
            }
        )

    # files added in one layer and deleted in a later one
    for li in range(len(layers)):
        if deleted_bytes_by_layer[li] >= MB:
            removed = sorted(
                (w for w in wasted_items if w["removed_in"] == li and w["reason"] == "deleted"),
                key=lambda w: -w["size"],
            )
            add(
                "DELETED_IN_LATER_LAYER",
                "high",
                f"{_human(deleted_bytes_by_layer[li])} deleted in a later layer is still shipped",
                f"Layer {li + 1} (`{_short(layers[li].get('created_by', ''))[:80]}`) removes files that earlier layers added. Deleting never shrinks an image — the bytes stay in the earlier layer.",
                deleted_bytes_by_layer[li],
                "Delete files in the same RUN that created them, or use a multi-stage build.",
                [w["path"] for w in removed],
            )
    # chmod / chown copies
    for li in range(len(layers)):
        if rewrite_bytes[li] >= MB and rewrites[li] >= 3:
            add(
                "PERMISSION_COPY",
                "high",
                f"Layer {li + 1} re-adds {rewrites[li]} unchanged files ({_human(rewrite_bytes[li])})",
                f"`{_short(layers[li].get('created_by', ''))[:80]}` changed only metadata (chmod/chown/touch), so every file was copied again.",
                rewrite_bytes[li],
                "Use COPY --chown=user:group / --chmod instead of a separate chmod or chown RUN.",
            )
    # caches
    for root, label in CACHE_DIRS.items():
        hits = [(p, v[1]) for p, v in fs.items() if _under(p, root)]
        size = sum(s for _, s in hits)
        if size >= MB:
            fix = {
                "/var/cache/apt": "apt-get install --no-install-recommends … && rm -rf /var/lib/apt/lists/* in the same RUN",
                "/var/lib/apt/lists": "apt-get update && apt-get install … && rm -rf /var/lib/apt/lists/* in one RUN",
                "/root/.cache/pip": "pip install --no-cache-dir",
                "/root/.npm": "npm ci && npm cache clean --force (same RUN), or a multi-stage build",
            }.get(root, "Clean it in the same RUN that created it, or use a cache mount (RUN --mount=type=cache).")
            add(
                "CACHE_LEFT_BEHIND",
                "medium",
                f"{label} left in the image: {_human(size)}",
                f"{len(hits)} files under {root}.",
                size,
                fix,
                [p for p, _ in sorted(hits, key=lambda x: -x[1])],
            )
    # build tools
    tool_hits = [(p, v[1]) for p, v in fs.items() if any(fnmatch.fnmatch(p, pat) for pat in BUILD_TOOLS)]
    tool_size = sum(s for _, s in tool_hits)
    if tool_size >= 5 * MB:
        add(
            "BUILD_TOOLS_IN_RUNTIME",
            "medium",
            f"Compilers and headers in the final image: {_human(tool_size)}",
            "gcc, make and /usr/include are needed to build wheels or native modules, not to run them.",
            tool_size,
            "Multi-stage build: compile in a builder stage, COPY only the result into a slim runtime stage.",
            [p for p, _ in sorted(tool_hits, key=lambda x: -x[1])],
        )
    # VCS metadata
    git = [(p, v[1]) for p, v in fs.items() if "/.git/" in p + "/" and not p.startswith("/usr/")]
    if git:
        gsize = sum(s for _, s in git)
        add(
            "VCS_METADATA",
            "medium",
            f".git directory copied into the image ({_human(gsize)})",
            "The full repository history ships with the image — size and possible leaked history.",
            gsize,
            "Add .git to .dockerignore.",
            sorted({p.split("/.git/")[0] + "/.git" for p, _ in git}),
        )
    # sensitive files — paths only, contents are never read
    sens = []
    for p in fs:
        if p.startswith(SAFE_KEYS) or "/.git/" in p:
            continue
        for pat, label in SENSITIVE:
            if fnmatch.fnmatch(p, pat):
                sens.append(f"{p} — {label}")
                break
    if sens:
        add(
            "SENSITIVE_FILES",
            "high",
            f"{len(sens)} file(s) that often contain secrets",
            "Anyone who can pull the image can read these. Contents were not inspected.",
            0,
            "Add them to .dockerignore, pass secrets with RUN --mount=type=secret or at runtime, and rotate anything that leaked.",
            sens,
        )
    # large single files
    big = sorted(((p, v[1]) for p, v in fs.items() if v[1] >= 50 * MB), key=lambda x: -x[1])
    if big:
        add(
            "LARGE_FILES",
            "low",
            f"{len(big)} file(s) over 50 MB",
            "Large data files, dumps or archives often belong in a volume or object storage, not in the image.",
            0,
            "Check whether these need to be in the image.",
            [f"{p} ({_human(s)})" for p, s in big],
        )
    # running as root
    user = (listing.get("config") or {}).get("user", "")
    if user in ("", "root", "0", "0:0"):
        add(
            "RUNS_AS_ROOT",
            "medium",
            "Container runs as root",
            "No USER is set, so the process runs as UID 0 inside the container.",
            0,
            "Create a user and add USER app (or a numeric UID) at the end of the Dockerfile.",
        )
    # Dockerfile-order hints from history
    hist = [_short(layer.get("created_by", "")) for layer in layers]
    copy_all = next(
        (i for i, h in enumerate(hist) if re.match(r"(COPY|ADD) (dir:|\.|\./)", h) or re.match(r"COPY \S+ in /app", h)),
        None,
    )
    install = next(
        (
            i
            for i, h in enumerate(hist)
            if re.search(
                r"pip install|npm (ci|install)|yarn install|go mod download|bundle install|composer install", h
            )
        ),
        None,
    )
    if copy_all is not None and install is not None and copy_all < install:
        add(
            "CACHE_BUSTING_ORDER",
            "low",
            "Source code is copied before dependencies are installed",
            f"Any code change invalidates layer {install + 1} (`{hist[install][:60]}`), so dependencies reinstall on every build.",
            0,
            "COPY the dependency manifest first (requirements.txt, package*.json), install, then COPY the rest.",
        )
    for i, h in enumerate(hist):
        if re.search(r"apt-get update", h) and not re.search(r"apt-get (-\S+ )*install", h):
            add(
                "SPLIT_APT_UPDATE",
                "low",
                f"`apt-get update` runs alone in layer {i + 1}",
                "A cached update layer goes stale and later installs can fail or fetch old packages; its package lists also stay in the image.",
                0,
                "Run apt-get update && apt-get install … && rm -rf /var/lib/apt/lists/* in one RUN.",
            )
            break
    # duplicates in the final filesystem
    by_sha: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for p, (_, s, sha) in fs.items():
        if sha and s >= 64 * 1024:
            by_sha[sha].append((p, s))
    dup = sum(sum(s for _, s in group[1:]) for group in by_sha.values() if len(group) > 1)
    if dup >= MB:
        groups = sorted((g for g in by_sha.values() if len(g) > 1), key=lambda g: -g[0][1] * (len(g) - 1))
        add(
            "DUPLICATE_FILES",
            "low",
            f"Identical files stored more than once: {_human(dup)}",
            f"{len(groups)} groups of files with the same content at different paths.",
            dup,
            "Copy once and symlink, or check why the same artifact is copied twice.",
            [" = ".join(p for p, _ in g[:3]) for g in groups],
        )

    sev = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (sev[f["severity"]], -f["saving"]))
    # savings overlap (a cache can also be "deleted later"); cap at the reclaimable part of the image
    potential = min(
        total,
        wasted
        + sum(
            f["saving"]
            for f in findings
            if f["kind"] in ("CACHE_LEFT_BEHIND", "BUILD_TOOLS_IN_RUNTIME", "VCS_METADATA", "DUPLICATE_FILES")
        ),
    )
    efficiency = 100.0 * final / total if total else 100.0
    high = sum(f["severity"] == "high" for f in findings)
    score = efficiency - 8 * high - 3 * sum(f["severity"] == "medium" for f in findings)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"

    # per-layer view
    layer_out = []
    for li, layer in enumerate(layers):
        top = sorted((f for f in layer["files"] if f[3] == "f"), key=lambda f: -int(f[1]))[:12]
        layer_out.append(
            {
                "index": li + 1,
                "command": _short(layer.get("created_by", "")),
                "size": int(layer.get("size") or sum(int(f[1]) for f in layer["files"] if f[3] == "f")),
                "wasted": waste_by_layer[li],
                "files": sum(1 for f in layer["files"] if f[3] == "f"),
                "deletes": sum(1 for f in layer["files"] if f[3] in ("w", "o")),
                "top_files": [[f[0], int(f[1])] for f in top],
            }
        )
    # directory breakdown of the final filesystem (2 levels)
    dirs: dict[str, int] = defaultdict(int)
    for p, (_, s, _) in fs.items():
        parts = p.strip("/").split("/")
        dirs["/" + "/".join(parts[:2]) if len(parts) > 2 else "/" + parts[0]] += s
    top_dirs = sorted(dirs.items(), key=lambda kv: -kv[1])[:12]
    return {
        "image": listing.get("image", "<image>"),
        "config": listing.get("config", {}),
        "total_bytes": total,
        "final_bytes": final,
        "wasted_bytes": wasted,
        "potential_saving_bytes": potential,
        "efficiency_pct": round(efficiency, 1),
        "grade": grade,
        "file_count": len(fs),
        "layers": layer_out,
        "findings": findings,
        "top_dirs": [{"path": k, "bytes": v} for k, v in top_dirs],
        "wasted_files": sorted(wasted_items, key=lambda w: -w["size"])[:25],
    }
