#!/usr/bin/env python3
"""Count source files, non-empty lines of code and Flask routes per stage.

Usage:
    python3 scripts/count_py_metrics.py [-v] [STAGE_DIR ...]

Defaults to gemini/python/stage1..3. Only .py files are counted (virtualenvs
and caches excluded); Jinja templates (.html) are reported separately.

Routes are found by parsing each file (ast, nothing is imported or run):
decorators @<x>.route/get/post/put/patch/delete(...) and <x>.add_url_rule(...).
  - "routes":  unique URL rules (path + method set), i.e. one per decorator;
               @app.route("/login", methods=["GET", "POST"]) counts once.
  - "m+path":  unique (method, path) pairs, the way count_js_metrics.py counts
               Express routes; the /login example above counts twice.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = [ROOT / "gemini" / "python" / f"stage{i}" for i in (1, 2, 3)]
SKIP = {"node_modules", "venv", ".venv", "env", "__pycache__", "instance"}
SHORTCUTS = {"get", "post", "put", "patch", "delete"}


def files(stage: Path, suffix: str):
    return sorted(
        p for p in stage.rglob(f"*{suffix}")
        if p.is_file() and not SKIP.intersection(p.relative_to(stage).parts)
    )


def loc(path: Path) -> int:
    with path.open(encoding="utf-8", errors="replace") as fh:
        return sum(1 for line in fh if line.strip())


def const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def methods_kw(call: ast.Call):
    for kw in call.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            return tuple(sorted(m.upper() for m in map(const_str, kw.value.elts) if m))
    return ("GET",)


def find_routes(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
    candidates = []
    for node in ast.walk(tree):
        # Decorators only: a bare .get(...) call elsewhere is dict/env access.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            candidates += [(d, SHORTCUTS | {"route"}) for d in node.decorator_list]
        elif isinstance(node, ast.Call):
            candidates.append((node, {"add_url_rule"}))
    for node, allowed in candidates:
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        attr = node.func.attr
        if attr not in allowed or not node.args:
            continue
        rule = const_str(node.args[0])
        if rule is None:
            continue
        methods = (attr.upper(),) if attr in SHORTCUTS else methods_kw(node)
        yield rule, methods, node.lineno


def main(stages, verbose):
    print(f"{'stage':<24}{'PY files':>9}{'PY LoC':>9}{'routes':>8}{'m+path':>8}"
          f"{'HTML files':>12}{'HTML LoC':>10}")
    for stage in stages:
        stage = Path(stage).resolve()
        py = files(stage, ".py")
        html = files(stage, ".html")
        rules, pairs = {}, set()
        for f in py:
            for rule, methods, line in find_routes(f):
                rules.setdefault((rule, methods), f"{f.relative_to(stage)}:{line}")
                pairs.update((m, rule) for m in methods)
        print(f"{str(stage.relative_to(ROOT)):<24}{len(py):>9}{sum(map(loc, py)):>9}"
              f"{len(rules):>8}{len(pairs):>8}{len(html):>12}{sum(map(loc, html)):>10}")
        if verbose:
            for f in py:
                print(f"    {loc(f):>5}  {f.relative_to(stage)}")
            for (rule, methods), where in sorted(rules.items()):
                print(f"    {','.join(methods):<10} {rule:<50} {where}")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "-v"]
    main(args or DEFAULT, "-v" in sys.argv[1:])
