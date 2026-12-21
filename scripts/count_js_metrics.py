#!/usr/bin/env python3
"""Count source files, non-empty lines of code and Express routes per stage.

Usage:
    python3 scripts/count_js_metrics.py [STAGE_DIR ...]

Defaults to gemini/javascript/stage1..3. Only .js files are counted
(node_modules excluded); EJS views are reported separately. A route is a
unique (method, path) pair registered with app/router.get|post|put|patch|
delete|all, so middleware attached to an existing path (e.g.
app.post('/register', limiter)) is not counted twice.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = [ROOT / "gemini" / "javascript" / f"stage{i}" for i in (1, 2, 3)]

ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete|all)\(\s*(['\"`])(.*?)\2",
    re.DOTALL,
)


def files(stage: Path, suffix: str):
    return sorted(
        p for p in stage.rglob(f"*{suffix}")
        if p.is_file() and "node_modules" not in p.parts
    )


def loc(path: Path) -> int:
    with path.open(encoding="utf-8", errors="replace") as fh:
        return sum(1 for line in fh if line.strip())


def main(stages):
    print(f"{'stage':<28}{'JS files':>9}{'JS LoC':>9}{'routes':>8}{'EJS files':>11}{'EJS LoC':>9}")
    details = []
    for stage in stages:
        stage = Path(stage).resolve()
        js = files(stage, ".js")
        ejs = files(stage, ".ejs")
        routes = {}
        for f in js:
            text = f.read_text(encoding="utf-8", errors="replace")
            for m in ROUTE_RE.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                key = (m.group(1).upper(), m.group(3))
                routes.setdefault(key, f"{f.relative_to(stage)}:{line}")
        print(f"{str(stage.relative_to(ROOT)):<28}{len(js):>9}{sum(map(loc, js)):>9}"
              f"{len(routes):>8}{len(ejs):>11}{sum(map(loc, ejs)):>9}")
        details.append((stage, js, routes))

    if "-v" in sys.argv:
        for stage, js, routes in details:
            print(f"\n== {stage.relative_to(ROOT)}")
            for f in js:
                print(f"  {loc(f):>5}  {f.relative_to(stage)}")
            for (method, path), where in sorted(routes.items(), key=lambda kv: kv[0][1]):
                print(f"  {method:<6} {path:<35} {where}")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "-v"]
    main(args or DEFAULT)
