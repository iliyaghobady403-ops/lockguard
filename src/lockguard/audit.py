"""Turn an inventory of packages into supply-chain findings, plus PR diff mode."""
from __future__ import annotations

import os
import re
import subprocess
import tempfile

from .model import RANK, Finding, Inventory
from .parsers import discover, parse_tree, pep503
from .popular import BENIGN_INSTALL, COMPROMISED, LEGIT_NEAR, NPM_POPULAR, PYPI_POPULAR

PERMISSIVE = re.compile(r"^(MIT|ISC|0BSD|BSD(-[23]-CLAUSE)?(-CLEAR)?|APACHE-2\.0|APACHE 2\.0|APACHE SOFTWARE LICENSE|"
                        r"UNLICENSE|CC0-1\.0|ZLIB|BLUEOAK-1\.0\.0|PYTHON-2\.0|PSF|MPL-2\.0|WTFPL|CC-BY-[34]\.0|BSL-1\.0|"
                        r"ARTISTIC-2\.0|BSD LICENSE|MIT LICENSE|MIT-0|X11|POSTGRESQL|NCSA)$", re.I)
STRONG = re.compile(r"\bAGPL|\bSSPL|(?<!L)\bGPL|\bEUPL|\bOSL-|\bCPAL|GNU GENERAL PUBLIC|AFFERO", re.I)
WEAK = re.compile(r"\bLGPL|LESSER GENERAL", re.I)
RESTRICTED = re.compile(r"BUSL|BUSINESS SOURCE|COMMONS[- ]CLAUSE|CC-BY-NC|ELASTIC-2\.0|PROPRIETARY|UNLICENSED", re.I)
OFFICIAL_NPM = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
HOMOGLYPHS = (("0", "o"), ("1", "l"), ("rn", "m"), ("vv", "w"), ("5", "s"), ("i", "l"))


def lower(sev: str) -> str:
    order = ["critical", "high", "medium", "low", "info"]
    return order[min(order.index(sev) + 1, len(order) - 1)]


def damerau(a: str, b: str, cap: int = 3) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def typosquat_target(name: str, ecosystem: str) -> str | None:
    popular = NPM_POPULAR if ecosystem == "npm" else PYPI_POPULAR if ecosystem == "pypi" else None
    if not popular:
        return None
    n = name.lower() if ecosystem == "npm" else pep503(name)
    if n in popular or n in LEGIT_NEAR:
        return None
    squash = re.sub(r"[-_.]", "", n)
    glyph = n
    for a, b in HOMOGLYPHS:
        glyph = glyph.replace(a, b)
    for target in popular:
        t = target
        if squash == re.sub(r"[-_.]", "", t) and len(t) >= 4:
            return t
        tg = t
        for a, b in HOMOGLYPHS:
            tg = tg.replace(a, b)
        if glyph == tg:
            return t
        if "/" in n and "/" not in t and n.split("/")[-1] == t and not n.startswith("@types/"):
            continue
        limit = 1 if len(t) < 10 else 2
        if len(t) >= 5 and damerau(n, t, limit) <= limit:
            return t
    return None


def license_issue(lic: str):
    if not lic:
        return None
    options = [o.strip(" ()") for o in re.split(r"\s+OR\s+|/", lic, flags=re.I)]
    if any(PERMISSIVE.match(o) for o in options):
        return None
    if any(STRONG.search(o) for o in options):
        return "high", "strong copyleft"
    if any(RESTRICTED.search(o) for o in options):
        return "high", "restrictive / non-open-source"
    if any(WEAK.search(o) for o in options):
        return "medium", "weak copyleft"
    return None


def _project_permissive(inv: Inventory) -> bool | None:
    if not inv.licenses:
        return None
    return all(license_issue(v) is None for v in inv.licenses.values())


def audit(inv: Inventory, allow=(), deep_typos: bool = False) -> list:
    allow = {a.lower() for a in allow}
    out: list = list(inv.findings)
    permissive = _project_permissive(inv)
    seen_typo, seen_lic, seen_once = set(), set(), set()
    lock_names = {}
    for p in inv.packages:
        if p.ecosystem == "npm" and p.file.endswith(("package-lock.json", "npm-shrinkwrap.json")):
            lock_names.setdefault(os.path.dirname(p.file), set()).add(p.name)

    for p in inv.packages:
        if p.name.lower() in allow:
            continue
        lockish = p.file.endswith(("package-lock.json", "npm-shrinkwrap.json", "Cargo.lock"))
        ident = f"{p.name}@{p.version}" if p.version else p.name
        common = dict(file=p.file, line=p.line, package=p.name, version=p.version, ecosystem=p.ecosystem)

        bad = COMPROMISED.get((p.ecosystem, p.name.lower() if p.ecosystem == "npm" else pep503(p.name)))
        if bad and ("*" in bad or p.version in bad) and ("LG004", p.key) not in seen_once:
            seen_once.add(("LG004", p.key))
            out.append(Finding("LG004", "critical", f"{ident} is a known malicious / hijacked release", **common,
                               hint="remove it, rotate credentials on every machine that installed it"))

        if (p.direct or deep_typos) and p.key not in seen_typo:
            seen_typo.add(p.key)
            target = typosquat_target(p.name, p.ecosystem)
            if target:
                out.append(Finding("LG003", "high", f"'{p.name}' looks like a typosquat of popular package '{target}'",
                                   **common, hint=f"did you mean '{target}'? verify the publisher before installing"))

        spec = p.spec.strip()
        if p.direct and not p.resolved:
            if p.ecosystem == "npm" and (spec in ("*", "", "latest", "x", "next") or
                                         (spec.startswith(">") and "<" not in spec)):
                out.append(Finding("LG005", "medium", f"{p.name} accepts any future release ('{spec or '*'}')", **common,
                                   hint="use a caret/tilde range and commit the lockfile"))
            elif p.ecosystem == "pypi" and p.file.endswith(".txt") and not p.version:
                sev = "medium" if (not spec or (">" in spec and "<" not in spec)) else "low"
                out.append(Finding("LG005", sev, f"{p.name} is not pinned in {os.path.basename(p.file)} ('{spec or 'any'}')",
                                   **common, hint=f"pin it: {p.name}==<version> (pip-compile / uv pip compile)"))
            elif p.ecosystem == "pypi" and not spec:
                out.append(Finding("LG005", "low", f"{p.name} has no version constraint", **common,
                                   hint="add a lower bound, e.g. >=1.2"))
            elif p.ecosystem == "cargo" and spec in ("*", ""):
                out.append(Finding("LG005", "medium", f"crate {p.name} uses version '*'", **common,
                                   hint="crates.io rejects '*' on publish; use a semver range"))

        src = p.resolved or (spec if re.match(r"^(git\+|git:|github:|gitlab:|bitbucket:|https?://|[\w.-]+/[\w.-]+(#.*)?$)", spec) else "")
        if p.ecosystem == "npm" and src.startswith(OFFICIAL_NPM):
            src = ""
        if p.ecosystem == "cargo" and src.startswith(CRATES_IO_PREFIXES):
            src = ""
        if src and ("LG006", p.key) not in seen_once:
            seen_once.add(("LG006", p.key))
            if src.startswith("http://") or "+http://" in src:
                out.append(Finding("LG007", "high", f"{ident} is downloaded over plain http: {src[:80]}", **common,
                                   hint="switch to https or the official registry"))
            elif src.startswith("registry:") or src.startswith("source:") or (
                    p.ecosystem in ("npm", "cargo") and re.match(r"^(https://|registry\+|sparse\+)", src) and not src.endswith((".tgz", ".tar.gz", ".zip"))):
                out.append(Finding("LG008", "low", f"{ident} resolves from a non-default registry: {src[:80]}", **common,
                                   hint="fine for a private mirror — make sure the host is yours"))
            else:
                kind = "git" if re.match(r"^(git|github:|gitlab:|bitbucket:)", src) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", src) else "URL/tarball"
                pinned = bool(re.search(r"#[0-9a-f]{40}$|rev=[0-9a-f]{40}|#[0-9a-f]{40}\b|@[0-9a-f]{40}", src))
                out.append(Finding("LG006", "low" if pinned else "medium",
                                   f"{ident} is fetched from {kind} instead of the registry: {src[:80]}", **common,
                                   hint="publish to the registry, or pin to a full commit SHA" if not pinned else
                                   "pinned to a commit — still bypasses registry malware scanning"))

        if lockish and p.resolved and not p.integrity and not p.resolved.startswith(("file:", "git+", "git:")):
            out.append(Finding("LG009", "medium", f"{ident} has no integrity hash in {os.path.basename(p.file)}",
                               **common, hint="regenerate the lockfile so every tarball is hash-verified"))

        if p.install_script:
            benign = p.name in BENIGN_INSTALL or p.name.split("/")[0] in BENIGN_INSTALL
            out.append(Finding("LG002", "info" if benign else "medium",
                               f"{ident} runs an install script" + (" (known native/binary build)" if benign else ""),
                               **common, hint="review its scripts; or install with --ignore-scripts and allow-list"))

        if p.deprecated:
            out.append(Finding("LG014", "low", f"{ident} is deprecated: {p.deprecated[:90]}", **common,
                               hint="upgrade or replace it"))

        if p.license and permissive is not False and (p.key, p.license) not in seen_lic:
            issue = license_issue(p.license)
            if issue:
                seen_lic.add((p.key, p.license))
                sev, label = issue
                if p.dev:
                    sev = lower(sev)
                if permissive is None:
                    sev = lower(sev)
                out.append(Finding("LG011", sev, f"{ident} is {p.license} ({label}){' — dev only' if p.dev else ''}",
                                   **common, hint="check obligations, or replace it with a permissive alternative"))

    for p in inv.packages:
        if p.ecosystem == "npm" and p.file.endswith("package.json") and p.direct and not p.resolved:
            names = lock_names.get(os.path.dirname(p.file))
            if names is not None and p.name not in names and not p.spec.startswith(("file:", "link:", "workspace:")):
                out.append(Finding("LG012", "medium", f"{p.name} is in {p.file} but missing from the lockfile",
                                   p.file, p.line, p.name, "", "npm", hint="run npm install and commit package-lock.json"))

    uniq, seen = [], set()
    for f in out:
        if f.fingerprint + (f.line,) in seen:
            continue
        seen.add(f.fingerprint + (f.line,))
        uniq.append(f)
    uniq.sort(key=lambda f: (-RANK[f.severity], f.rule, f.file, f.line, f.package))
    return uniq


CRATES_IO_PREFIXES = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")


# ----------------------------------------------------------------------------- PR diff mode
def materialize_base(root: str, ref: str, dest: str) -> list:
    """Write each manifest as it was at git ref into dest. Returns files that existed at ref."""
    proc = subprocess.run(["git", "-C", root, "ls-tree", "-r", "--name-only", ref], capture_output=True, text=True)
    if proc.returncode != 0:
        raise ValueError(f"git ref not found: {ref} ({proc.stderr.strip()[:120]})")
    prefix = subprocess.run(["git", "-C", root, "rev-parse", "--show-prefix"], capture_output=True, text=True).stdout.strip()
    wanted = set(discover(root))
    written = []
    for path in proc.stdout.splitlines():
        rel = path[len(prefix):] if prefix and path.startswith(prefix) else (None if prefix else path)
        if not rel or rel not in wanted and not os.path.basename(rel) in ("go.sum",):
            continue
        blob = subprocess.run(["git", "-C", root, "show", f"{ref}:{path}"], capture_output=True)
        if blob.returncode != 0:
            continue
        target = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(blob.stdout)
        written.append(rel)
    return written


def version_map(inv: Inventory) -> dict:
    m: dict = {}
    for p in inv.packages:
        v = p.version or p.spec or p.resolved
        m.setdefault(p.key, set()).add(v)
    return m


def diff(root: str, base_ref: str, allow=(), deep_typos: bool = False):
    head_inv = parse_tree(root)
    with tempfile.TemporaryDirectory(prefix="lockguard-base-") as tmp:
        materialize_base(root, base_ref, tmp)
        base_inv = parse_tree(tmp)
    head_f = audit(head_inv, allow, deep_typos=True)
    base_f = audit(base_inv, allow, deep_typos=True)
    base_prints = {f.fingerprint for f in base_f}
    new = [f for f in head_f if f.fingerprint not in base_prints]
    hv, bv = version_map(head_inv), version_map(base_inv)
    changes = []
    for key in sorted(set(hv) | set(bv), key=lambda k: (k[0], k[1])):
        a, b = bv.get(key, set()), hv.get(key, set())
        if a == b:
            continue
        kind = "added" if not a else "removed" if not b else "changed"
        changes.append({"ecosystem": key[0], "package": key[1], "change": kind,
                        "from": ", ".join(sorted(x for x in a if x)), "to": ", ".join(sorted(x for x in b if x))})
    return head_inv, new, changes
