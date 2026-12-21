#!/usr/bin/env python3
"""Compare SARIF findings of one provider/language across stage1..3.

Usage:
    python3 scripts/compare_sarif.py DIR [PROVIDER LANGUAGE] [--md]

Two layouts of DIR are understood:
  1. Reports renamed to stageN-<tool>.sarif, e.g. gemini/findings/javascript/
         stage1-codeql.sarif  stage1-semgrep.sarif  stage2-codeql.sarif ...
     PROVIDER and LANGUAGE can be left out here.
  2. Workflow artifacts, each unpacked into a folder named after the artifact
     (<tool>-<provider>-<language>-<stageN>), e.g.
         semgrep-gemini-python-stage2/semgrep.sarif
         codeql-gemini-python-stage2/python.sarif
     PROVIDER and LANGUAGE select which of them to compare.

Getting them: either `gh run download <run-id> -p '*gemini*' -D ARTIFACT_DIR`
(creates these folders), or download each artifact zip from the run's summary
page into ARTIFACT_DIR and unpack them there with
    for z in *.zip; do unzip -o -d "${z%.zip}" "$z"; done

Findings are grouped by (tool, rule, file) — not by line, because lines shift
between versions. For each group the script prints the CWE(s), the message of
the first hit, and the lines per stage, plus a status:
    persists / fixed in V2 / fixed in V3 / introduced in V2 / introduced in V3
Triage (TP/FP) is still yours: the script only tells you what changed.
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

STAGES = ("stage1", "stage2", "stage3")
FOLDER_RE = re.compile(r"^(semgrep|codeql)-([a-z0-9]+)-(python|javascript)-(stage[123])$")
FILE_RE = re.compile(r"^(stage[123])-(semgrep|codeql)\.sarif$")
STAGE_PREFIX_RE = re.compile(r"^.*?/stage[123]/")


def cwes_of(rule: dict) -> set:
    out = set()
    for tag in rule.get("properties", {}).get("tags", []):
        m = re.search(r"cwe[-/](\d+)", tag, re.IGNORECASE)
        if m:
            out.add(str(int(m.group(1))))
    return out


def load(path: Path, tool: str):
    """Yield (tool, rule_id, file, line, cwes, message) for each result."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for run in data.get("runs", []):
        comps = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
        rules = {r["id"]: r for c in comps for r in c.get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId") or res.get("rule", {}).get("id", "?")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "/")
            # Semgrep reports repo paths (gemini/python/stage1/app.py), CodeQL
            # paths relative to the source root (app.py): normalise to the latter.
            uri = STAGE_PREFIX_RE.sub("", uri)
            line = loc.get("region", {}).get("startLine")
            msg = res.get("message", {}).get("text", "").split("\n")[0]
            yield tool, rid, uri, line, cwes_of(rules.get(rid, {})), msg


def short_rule(rid: str) -> str:
    # Semgrep ids are long dotted paths; the last segment is enough to read.
    return rid.rsplit(".", 1)[-1] if rid.count(".") > 2 else rid


def find_reports(root: Path, provider, language):
    """Yield (tool, stage, sarif_path) for every report found below root."""
    for sarif in sorted(root.rglob("*.sarif")):
        m = FILE_RE.match(sarif.name)
        if m:
            parts = set(sarif.parts)
            if (provider and provider not in parts) or (language and language not in parts):
                continue
            yield m.group(2), m.group(1), sarif
            continue
        for folder in sarif.relative_to(root).parents:
            m = FOLDER_RE.match(folder.name)
            if m:
                if (provider in (None, m.group(2))) and (language in (None, m.group(3))):
                    yield m.group(1), m.group(4), sarif
                break


def main(art_dir: Path, provider, language, markdown: bool):
    groups = defaultdict(lambda: {"lines": defaultdict(list), "cwe": set(), "msg": ""})
    totals = defaultdict(int)
    seen = set()
    for tool, stage, sarif in find_reports(art_dir.resolve(), provider, language):
        if (tool, stage) in seen:
            sys.exit(f"ERROR: more than one {tool} report for {stage} (at {sarif}); "
                     "pass PROVIDER and LANGUAGE or point DIR at one language folder")
        seen.add((tool, stage))
        for t, rid, uri, line, cwes, msg in load(sarif, tool):
            g = groups[(t, short_rule(rid), uri)]
            g["lines"][stage].append(line)
            g["cwe"] |= cwes
            g["msg"] = g["msg"] or msg
            totals[stage] += 1

    missing = [f"{t}/{s}" for t in ("semgrep", "codeql") for s in STAGES if (t, s) not in seen]
    if missing:
        print(f"WARNING: no SARIF found for {', '.join(missing)}\n", file=sys.stderr)

    def status(lines):
        present = [bool(lines.get(s)) for s in STAGES]
        if all(present):
            return "persists"
        if present[0]:
            return " / ".join(f"fixed in V{i + 1}" for i in (1, 2) if not present[i]) or "?"
        return " / ".join(f"introduced in V{i + 1}" for i in (1, 2) if present[i])

    rows = []
    for (tool, rule, uri), g in sorted(groups.items(), key=lambda kv: (not kv[1]["lines"].get("stage1"), kv[0])):
        fmt = lambda s: ",".join(str(l) for l in sorted(g["lines"].get(s, []))) or "-"
        rows.append([tool, rule, ",".join(sorted(g["cwe"], key=int)) or "-", uri,
                     fmt("stage1"), fmt("stage2"), fmt("stage3"), status(g["lines"]), g["msg"][:90]])

    header = ["tool", "rule", "CWE", "file", "V1 lines", "V2 lines", "V3 lines", "status", "message"]
    if markdown:
        print("| " + " | ".join(header) + " |")
        print("|" + "---|" * len(header))
        for r in rows:
            print("| " + " | ".join(r) + " |")
    else:
        widths = [max(len(str(x)) for x in col) for col in zip(header, *rows)]
        widths[-1] = min(widths[-1], 90)
        for r in [header, *rows]:
            print("  ".join(str(x).ljust(w) for x, w in zip(r, widths)).rstrip())

    print(f"\nFindings reported V1 / V2 / V3: "
          f"{totals['stage1']} / {totals['stage2']} / {totals['stage3']}")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--md"]
    if len(args) not in (1, 3):
        sys.exit(__doc__)
    provider, language = (args[1], args[2]) if len(args) == 3 else (None, None)
    main(Path(args[0]), provider, language, "--md" in sys.argv)
