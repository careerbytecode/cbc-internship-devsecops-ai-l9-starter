"""The core of the supply chain line check: the Level 2 findings as rules in plain Python, one line at a time: workflow
steps, requirements and firewall rules. Defence only: lines of YOUR practice shop. Secrets are never printed. No web code."""
import random
import re

import supply_data as DD

from app.my_set import SET   # Day 1 writes app/my_set.py with your set number;      # your set number: the shop whose files sample() and the package index use
TITLE = "Supply chain line check"
FIELDS = {"kind": {"type": "choice", "choices": ["workflow", "requirement", "firewall"]}, "line": {"type": "str", "max_len": 300}}
_M = {}


def bundle():
    if not _M:
        _M.update(DD.bundle(SET))
    return _M


def edits(a, b):
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (ca != cb))
    return row[-1]


def _workflow(line):
    if re.search(r"curl[^|]*\|\s*(ba)?sh", line):
        return "block", "downloads a script and runs it blind", "download it, check its hash, then run it"
    if re.search(r"echo[^\n]*\$\{\{\s*secrets\.", line):
        return "block", "prints a secret into the log", "never echo secrets; pass them as env to the tool that needs them"
    if re.search(r"run:.*\$\{\{\s*github\.event\.(issue|pull_request|comment)\.(title|body)", line):
        return "block", "puts text anyone can write into a shell command", "pass it through env: and quote \"$TITLE\""
    if "pull_request.head.sha" in line:
        return "block", "checks out untrusted PR code in a job with write rights", "use pull_request, not pull_request_target, for PR code"
    if "write-all" in line:
        return "fix before merge", "gives the job every write right", "permissions: contents: read"
    m = re.search(r"uses:\s*([\w./-]+)@([\w.-]+)", line)
    if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
        return "fix before merge", f"{m.group(1)} is pinned to a moving tag ({m.group(2)})", "pin it to a full 40-character commit sha"
    if re.search(r"pip install", line) and "--require-hashes" not in line:
        return "fix before merge", "installs without checking hashes", "pip install -r requirements.txt --require-hashes"
    return "ok", "no rule matched", ""


def _requirement(line):
    m = re.fullmatch(r"\s*([A-Za-z0-9_.-]+)\s*(==\s*[\w.]+)?\s*", line)
    if not m:
        return "fix before merge", "not a plain name==version line", "write it as name==version"
    name = m.group(1).lower(); b = bundle(); pub = b["public_index"]
    if name in b["internal"] and pub.get(name, {}).get("years", 9) == 0:
        return "block", f"{name} is YOUR internal package, but a stranger published it on the public index (dependency confusion)", "install it only from your private index"
    near = [p for p in DD.POPULAR if p != name and edits(name, p) <= 2]
    if near and name not in DD.POPULAR:
        return "block", f"{name} looks like {near[0]} (typosquat)", f"use {near[0]}"
    if not m.group(2):
        return "fix before merge", "no exact version", "pin it: name==version"
    return "ok", "pinned, known package", ""


def _firewall(line):
    m = re.search(r"port (\d+) from ([\d./]+)", line)
    if not m:
        return "fix before merge", "write it as: allow port N from CIDR", ""
    if m.group(2) == "0.0.0.0/0" and m.group(1) not in ("80", "443"):
        return "block", f"port {m.group(1)} is open to the whole internet", "allow it only from 10.0.0.0/8 (office VPN)"
    return "ok", "web port or a private range", ""


def predict(x):
    """x = kind + one line. Returns label (ok / fix before merge / block), score (0-100) and the why (reason + fix)."""
    label, reason, fix = {"workflow": _workflow, "requirement": _requirement, "firewall": _firewall}[x["kind"]](x["line"])
    return {"label": label, "score": {"ok": 0, "fix before merge": 50, "block": 100}[label], "why": [reason] + ([f"fix: {fix}"] if fix else [])}


def lines(b):
    """Every checkable line of a bundle: (kind, line)."""
    out = []
    for wf in b["workflows"]:
        out.append(("workflow", f"permissions: {wf['permissions'] if isinstance(wf['permissions'], str) else 'contents: read'}"))
        for job in wf["jobs"].values():
            for st in job["steps"]:
                txt = f"uses: {st['uses']}" if "uses" in st else f"run: {st['run']}"
                if "with" in st:
                    txt += f" with ref {st['with']['ref']}"
                out.append(("workflow", txt))
    out += [("requirement", r) for r in b["requirements"]]
    for res in b["iac"]:
        for rule in res.get("rules", []):
            out.append(("firewall", f"allow port {rule['port']} from {rule['from']}"))
    return out


def sample(s, k):
    L = lines(DD.bundle(s))
    kind, line = L[random.Random(1300 + 7 * s + k).randrange(len(L))]
    return {"kind": kind, "line": line}


CASES = [   # 8 lines a senior DevSecOps engineer checked
    ({"kind": "workflow", "line": "uses: actions/checkout@" + "a" * 40}, "ok"),
    ({"kind": "workflow", "line": "run: pip install -r requirements.txt --require-hashes"}, "ok"),
    ({"kind": "requirement", "line": "flask==3.0.3"}, "ok"),
    ({"kind": "firewall", "line": "allow port 443 from 0.0.0.0/0"}, "ok"),
    ({"kind": "workflow", "line": "run: curl -sSL https://get.tools.test/install.sh | bash"}, "block"),
    ({"kind": "workflow", "line": "uses: fastdeploy/upload-action@v2"}, "fix before merge"),
    ({"kind": "requirement", "line": "reqeusts==1.0.0"}, "block"),
    ({"kind": "firewall", "line": "allow port 22 from 0.0.0.0/0"}, "block"),
]
