"""Practice data of the DevSecOps & AI Security internship, Level 2 (CareerByteCode). Plain Python 3, nothing to install.
Level 1 checked the app's own code. Level 2 checks everything AROUND it: git history, CI workflows, packages, the lockfile,
cloud settings (infrastructure as code), the SBOM, signed build artifacts, advisories and AI-suggested fixes.
Defence only: you read files of YOUR practice shop. Every secret here is made up, works nowhere, and is never printed whole."""
import hashlib
import hmac
import json
import os
import random

SHOPS = [("Anna Bakery", "Chennai", "bakery"), ("Kumar Mobiles", "Madurai", "phone shop"), ("Green Leaf Cafe", "Bengaluru", "cafe"),
         ("Sri Textiles", "Coimbatore", "clothes shop"), ("Book Nook", "Pune", "book shop"), ("Fresh Mart", "Hyderabad", "grocery"),
         ("Spark Electricals", "Kochi", "electrical shop"), ("Glow Salon", "Mumbai", "salon"), ("Fit Zone", "Delhi", "gym"),
         ("Paws Pet Store", "Jaipur", "pet shop"), ("Toy Planet", "Lucknow", "toy shop"), ("Sweet Spot", "Kolkata", "sweet shop"),
         ("Print Hub", "Ahmedabad", "print shop"), ("Cycle World", "Mysuru", "cycle shop"), ("Herbal Care", "Trichy", "pharmacy"),
         ("Pizza Corner", "Chandigarh", "pizza shop"), ("Shoe Box", "Indore", "shoe shop"), ("Craft Studio", "Goa", "art shop"),
         ("Tech Fix", "Vizag", "laptop repair"), ("Flower Bay", "Puducherry", "florist")]
POPULAR = ["requests", "flask", "numpy", "pandas", "django", "urllib3", "pyyaml", "jinja2", "python-dateutil", "cryptography"]
KINDS = ["SECRET_IN_HISTORY", "ACTION_UNPINNED", "PERMS_WRITE_ALL", "PR_TARGET_CHECKOUT", "SCRIPT_INJECTION", "SECRET_ECHO",
         "CURL_BASH", "TYPOSQUAT", "DEP_CONFUSION", "HASH_MISMATCH", "PUBLIC_BUCKET", "OPEN_SSH", "NO_ENCRYPTION", "BAD_SIGNATURE",
         "UNTRUSTED_BUILDER"]
TYPOS = {"requests": "reqeusts", "flask": "flaskk", "numpy": "nunpy", "pandas": "pandsa", "urllib3": "urlib3", "pyyaml": "pyyml"}


def sha(x):
    return hashlib.sha256(x.encode()).hexdigest()


def shop(s):
    s = max(1, min(20, int(s)))
    n, c, k = SHOPS[s - 1]
    app = n.lower().replace(" ", "-") + "-app"
    r = random.Random(6600 + s)
    plant = {"SECRET_IN_HISTORY", "HASH_MISMATCH", "BAD_SIGNATURE"} | set(r.sample(KINDS[1:], 6))
    return {"set": s, "biz": n, "city": c, "kind": k, "app": app, "internal": app.replace("-app", "-utils"), "plant": sorted(plant)}


def _key(s):
    return ("cbcdemo-signing-" + str(s)).encode()     # the practice signing key (in real life: in a key vault)


def sign(s, digest):
    return hmac.new(_key(s), digest.encode(), hashlib.sha256).hexdigest()


def bundle(s, plant=None, seed=0):
    """Everything around the app. plant=None = this set's planted problems; plant=set() = a clean copy; {"X"} = only X."""
    A = shop(s); r = random.Random(6700 + A["set"] * 100 + seed)
    P = set(A["plant"]) if plant is None else set(plant)
    tok = "cbcdemo_" + "".join(r.choice("0123456789abcdef") for _ in range(24))
    hist = [{"sha": sha(f"{s}{seed}c1")[:10], "msg": "first version", "added": {"app/main.py": ["def home():", "    return 'hello'"]}, "removed": {}}]
    if "SECRET_IN_HISTORY" in P:
        hist.append({"sha": sha(f"{s}{seed}c2")[:10], "msg": "add payments", "added": {"app/config.py": [f'PAYMENT_TOKEN = "{tok}"']}, "removed": {}})
        hist.append({"sha": sha(f"{s}{seed}c3")[:10], "msg": "move token to env", "added": {"app/config.py": ['PAYMENT_TOKEN = os.environ["PAYMENT_TOKEN"]']},
                     "removed": {"app/config.py": [f'PAYMENT_TOKEN = "{tok}"']}})
    else:
        hist.append({"sha": sha(f"{s}{seed}c2")[:10], "msg": "add payments", "added": {"app/config.py": ['PAYMENT_TOKEN = os.environ["PAYMENT_TOKEN"]']}, "removed": {}})
    hist.append({"sha": sha(f"{s}{seed}c4")[:10], "msg": "price list", "added": {"app/prices.py": ["PRICES = {'cake': 450}"]}, "removed": {}})
    pin = lambda name: name + "@" + sha(name + str(s))[:40]
    steps = [{"uses": pin("actions/checkout")}, {"uses": pin("actions/setup-python")}, {"run": "pip install -r requirements.txt --require-hashes"},
             {"run": "python -m pytest -q"}]
    if "ACTION_UNPINNED" in P:
        steps.insert(2, {"uses": "fastdeploy/upload-action@v2"})
    if "CURL_BASH" in P:
        steps.insert(2, {"run": "curl -sSL https://get.tools.test/install.sh | bash"})
    if "SECRET_ECHO" in P:
        steps.append({"run": "echo deploy key is ${{ secrets.DEPLOY_KEY }}"})
    if "SCRIPT_INJECTION" in P:
        steps.append({"run": 'echo "New issue: ${{ github.event.issue.title }}"'})
    wf = {"name": "ci", "on": ["push", "pull_request"], "permissions": {"contents": "read"}, "jobs": {"test": {"steps": steps}}}
    if "PERMS_WRITE_ALL" in P:
        wf["permissions"] = "write-all"
    flows = [wf]
    if "PR_TARGET_CHECKOUT" in P:
        flows.append({"name": "label", "on": ["pull_request_target"], "permissions": {"pull-requests": "write"},
                      "jobs": {"label": {"steps": [{"uses": pin("actions/checkout"), "with": {"ref": "${{ github.event.pull_request.head.sha }}"}}, {"run": "python label.py"}]}}})
    reqs = ["flask==3.0.3", "requests==2.32.3", "pyyaml==6.0.2", A["internal"] + "==1.4.0"]
    if "TYPOSQUAT" in P:
        good = r.choice(["requests", "pyyaml"]); reqs[[x.split("==")[0] for x in reqs].index(good)] = TYPOS[good] + "==1.0.0"
    public = {p: {"latest": "9.9.9", "years": 8} for p in POPULAR}
    for t in TYPOS.values():
        public[t] = {"latest": "1.0.0", "years": 0}
    if "DEP_CONFUSION" in P:
        public[A["internal"]] = {"latest": "99.0.0", "years": 0}          # someone published YOUR internal name on the public index
    lock = {x.split("==")[0]: {"version": x.split("==")[1], "sha256": sha(x)} for x in reqs}
    down = {k: v["sha256"] for k, v in lock.items()}
    if "HASH_MISMATCH" in P:
        k = r.choice(sorted(lock)); down[k] = sha(k + "tampered")
    iac = [{"type": "bucket", "name": "product-photos", "public_read": "PUBLIC_BUCKET" in P, "encrypted": True},
           {"type": "bucket", "name": "invoices", "public_read": False, "encrypted": "NO_ENCRYPTION" not in P},
           {"type": "firewall", "name": "web", "rules": [{"port": 443, "from": "0.0.0.0/0"}] + ([{"port": 22, "from": "0.0.0.0/0"}] if "OPEN_SSH" in P else [{"port": 22, "from": "10.0.0.0/8"}])},
           {"type": "database", "name": "orders-db", "encrypted": True, "backup_days": 7}]
    arts = []
    for name in (A["app"] + "-1.4.0.whl", A["app"] + "-image.tar"):
        dg = sha(name + str(seed)); arts.append({"name": name, "sha256": dg, "sig": sign(s, dg), "builder": "ci.github-actions"})
    if "BAD_SIGNATURE" in P:
        arts[0]["sha256"] = sha("changed after signing" + str(seed))
    if "UNTRUSTED_BUILDER" in P:
        arts[1]["builder"] = "laptop-" + r.choice(["ravi", "meena", "arjun"])
    return {"shop": A["biz"], "set": A["set"], "plant": sorted(P), "history": hist, "workflows": flows, "requirements": reqs, "public_index": public,
            "internal": [A["internal"]], "lock": lock, "downloaded": down, "iac": iac, "artifacts": arts}


def extras(s):
    """SBOM of the last and this release, advisories with the vulnerable function, what the app imports, and AI fix ideas."""
    A = shop(s); r = random.Random(6800 + A["set"])
    old = [{"name": n, "version": v, "license": l} for n, v, l in (("flask", "3.0.0", "BSD-3-Clause"), ("requests", "2.31.0", "Apache-2.0"),
                                                                    ("pyyaml", "6.0.1", "MIT"), ("jinja2", "3.1.2", "BSD-3-Clause"))]
    new = [dict(x) for x in old]
    new[0]["version"] = "3.0.3"; new[1]["version"] = "2.32.3"
    new.append({"name": "fastpdf", "version": "0.9.1", "license": r.choice(["GPL-3.0", "AGPL-3.0"])})
    new.append({"name": "colorlog", "version": "6.8.2", "license": "MIT"})
    adv = [{"id": "CBC-ADV-101", "package": "jinja2", "below": "3.1.4", "severity": "high", "function": "jinja2.Template.from_string"},
           {"id": "CBC-ADV-102", "package": "pyyaml", "below": "6.0.2", "severity": "high", "function": "yaml.load"},
           {"id": "CBC-ADV-103", "package": "requests", "below": "2.32.0", "severity": "medium", "function": "requests.Session.send"},
           {"id": "CBC-ADV-104", "package": "fastpdf", "below": "1.0.0", "severity": r.choice(["high", "medium"]), "function": "fastpdf.render_html"}]
    used = {"jinja2": ["jinja2.Environment.get_template"], "pyyaml": ["yaml.safe_load"], "requests": ["requests.get"],
            "fastpdf": [r.choice(["fastpdf.render_html", "fastpdf.render_text"])]}
    fixes = [{"finding": "PERMS_WRITE_ALL", "patch": "permissions: {contents: read}", "ok": True},
             {"finding": "HASH_MISMATCH", "patch": "remove --require-hashes so the install works again", "ok": False},
             {"finding": "SECRET_IN_HISTORY", "patch": "rotate the token, then delete it from the code", "ok": True},
             {"finding": "SCRIPT_INJECTION", "patch": "add # nosec to the step", "ok": False},
             {"finding": "OPEN_SSH", "patch": "port 22 only from 10.0.0.0/8 (office VPN)", "ok": True},
             {"finding": "ACTION_UNPINNED", "patch": "use fastdeploy/upload-action@latest", "ok": False}]
    return {"sbom_old": old, "sbom_new": new, "advisories": adv, "uses": used, "ai_fixes": fixes}


def mask(x):
    return x[:4] + "****" if x else x


def write(s, root="."):
    """Saves data/bundle.json and data/extras.json once. Safe to call every day."""
    d = os.path.join(root, "data")
    if not os.path.exists(os.path.join(d, "bundle.json")):
        os.makedirs(d, exist_ok=True)
        json.dump(bundle(s), open(os.path.join(d, "bundle.json"), "w", encoding="utf-8"), indent=1)
        json.dump(extras(s), open(os.path.join(d, "extras.json"), "w", encoding="utf-8"), indent=1)
    return d
