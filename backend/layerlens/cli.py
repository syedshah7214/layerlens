"""LayerLens command line.

    docker save -o image.tar myapp:latest
    python -m layerlens analyze image.tar
    python -m layerlens analyze image.tar --save-listing listing.json --min-efficiency 90
    python -m layerlens analyze listing.json --format json

Exit codes: 0 = no high-severity finding and efficiency >= --min-efficiency, 1 = otherwise, 2 = invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyze import AnalysisError, _human, analyze
from .image import ImageError, read_image


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="layerlens", description="Find wasted space and risky files in a container image")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("path", help="docker save archive (.tar / .tar.gz) or a LayerLens listing (.json)")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--min-efficiency", type=float, default=0, help="fail below this efficiency percentage")
    a.add_argument("--save-listing", help="write the compact layer listing (for the dashboard) to this file")
    args = p.parse_args(argv)
    path = Path(args.path)
    try:
        if path.suffix == ".json":
            listing = json.loads(path.read_text(encoding="utf-8"))
        else:
            with path.open("rb") as fh:
                listing = read_image(fh)
        res = analyze(listing)
    except (OSError, ValueError, ImageError, AnalysisError) as exc:
        print(f"layerlens: {exc}", file=sys.stderr)
        return 2
    if args.save_listing:
        Path(args.save_listing).write_text(json.dumps(listing, separators=(",", ":")), encoding="utf-8")
    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(f"LayerLens: {res['image']}  grade {res['grade']}  efficiency {res['efficiency_pct']}%")
        print(
            f"  layers {_human(res['total_bytes'])} · final filesystem {_human(res['final_bytes'])} · wasted {_human(res['wasted_bytes'])} · could save ~{_human(res['potential_saving_bytes'])}"
        )
        for layer in res["layers"]:
            waste = f"  ({_human(layer['wasted'])} wasted)" if layer["wasted"] else ""
            print(f"  {layer['index']:>2}. {_human(layer['size']):>9}  {layer['command'][:70]}{waste}")
        for f in res["findings"]:
            save = f"  [-{_human(f['saving'])}]" if f["saving"] else ""
            print(f"  {f['severity'].upper():<6} {f['kind']}: {f['title']}{save}")
            if f["fix"]:
                print(f"         fix: {f['fix']}")
    bad = any(f["severity"] == "high" for f in res["findings"]) or res["efficiency_pct"] < args.min_efficiency
    return 1 if bad else 0
