"""Manifest & lockfile parsers: npm, PyPI, Cargo and Go (stdlib only)."""
from __future__ import annotations

import json
import os
import re

from . import minitoml
from .model import Finding, Inventory, Package

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", "target", ".tox",
             ".next", ".cache", "site-packages", "coverage", ".terraform"}
LIFECYCLE = ("preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepublish", "prepare")
DANGEROUS_SCRIPT = re.compile(
    r"\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b|powershell|\|\s*(?:ba|z)?sh\b|\b(?:ba)?sh\s+-c\b|\bnode\s+-e\b|"
    r"\bpython3?\s+-c\b|\beval\b|base64|/dev/tcp|\bnc\s|\bncat\b|chmod\s+\+x|https?://|\.ssh/|\bnpx\s+-y\b", re.I)


def find_line(text: str, needle: str, start_at: str | None = None) -> int:
    base = text.find(start_at) if start_at else 0
    idx = text.find(needle, max(base, 0))
    if idx < 0:
        idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0


def discover(root: str) -> list:
    hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info"))
        for fn in sorted(filenames):
            low = fn.lower()
            rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
            if low in ("package.json", "package-lock.json", "npm-shrinkwrap.json", "pyproject.toml", "cargo.toml",
                       "cargo.lock", "go.mod") or (low.endswith(".txt") and (low.startswith(("requirements", "constraints"))
                                                                              or "/requirements/" in "/" + rel)):
                hits.append(rel)
    return hits


def parse_tree(root: str) -> Inventory:
    inv = Inventory()
    for rel in discover(root):
        path = os.path.join(root, rel)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        inv.files.append(rel)
        name = os.path.basename(rel).lower()
        try:
            if name == "package.json":
                parse_package_json(text, rel, inv, root)
            elif name in ("package-lock.json", "npm-shrinkwrap.json"):
                parse_package_lock(text, rel, inv)
            elif name == "pyproject.toml":
                parse_pyproject(text, rel, inv)
            elif name == "cargo.toml":
                parse_cargo_toml(text, rel, inv)
            elif name == "cargo.lock":
                parse_cargo_lock(text, rel, inv)
            elif name == "go.mod":
                parse_go_mod(text, rel, inv, root)
            else:
                parse_requirements(text, rel, inv)
        except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
            inv.findings.append(Finding("LG012", "low", f"Could not parse {rel}: {exc.__class__.__name__}", rel, 1,
                                        hint="fix the syntax so it can be audited"))
    return inv


# ----------------------------------------------------------------------------- npm
NPM_SECTIONS = (("dependencies", False), ("optionalDependencies", False), ("peerDependencies", False),
                ("devDependencies", True))


def parse_package_json(text: str, rel: str, inv: Inventory, root: str) -> None:
    data = json.loads(text)
    lic = data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    if lic:
        inv.licenses[rel] = str(lic)
    for hook in LIFECYCLE:
        cmd = (data.get("scripts") or {}).get(hook)
        if not cmd:
            continue
        line = find_line(text, f'"{hook}"', '"scripts"')
        if DANGEROUS_SCRIPT.search(cmd):
            inv.findings.append(Finding("LG001", "critical", f"'{hook}' script downloads or executes code: {cmd[:90]}",
                                        rel, line, hint="remove it, or vendor the logic into a reviewed build step"))
        elif hook != "prepare" or not re.search(r"husky|patch-package|is-ci|tsc|build", cmd):
            inv.findings.append(Finding("LG001", "low", f"'{hook}' script runs on every install: {cmd[:90]}",
                                        rel, line, hint="make sure this is intended; installs run it in CI too"))
    lock_dir = os.path.dirname(os.path.join(root, rel))
    has_lock = any(os.path.exists(os.path.join(lock_dir, n)) for n in
                   ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"))
    deps_total = 0
    for section, dev in NPM_SECTIONS:
        for name, spec in (data.get(section) or {}).items():
            deps_total += 1
            inv.packages.append(Package("npm", name, spec=str(spec), file=rel, direct=True, dev=dev,
                                        line=find_line(text, f'"{name}"', f'"{section}"')))
    if deps_total and not has_lock:
        inv.findings.append(Finding("LG012", "medium", f"{rel} declares {deps_total} dependencies but no lockfile is committed",
                                    rel, 1, hint="commit package-lock.json / yarn.lock / pnpm-lock.yaml for reproducible installs"))


def _npm_name(key: str) -> str:
    return key.rsplit("node_modules/", 1)[-1]


def parse_package_lock(text: str, rel: str, inv: Inventory) -> None:
    data = json.loads(text)
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        root_meta = pkgs.get("", {})
        direct = set((root_meta.get("dependencies") or {})) | set((root_meta.get("devDependencies") or {})) \
            | set((root_meta.get("optionalDependencies") or {}))
        if root_meta.get("license"):
            inv.licenses.setdefault(rel.replace("package-lock.json", "package.json"), str(root_meta["license"]))
        for key, meta in pkgs.items():
            if not key or meta.get("link") or "node_modules/" not in key:
                continue
            name = meta.get("name") or _npm_name(key)
            inv.packages.append(Package(
                "npm", name, version=str(meta.get("version", "")), file=rel, line=find_line(text, f'"{key}"'),
                direct=key == f"node_modules/{name}" and name in direct, dev=bool(meta.get("dev") or meta.get("devOptional")),
                resolved=str(meta.get("resolved", "")), integrity=str(meta.get("integrity", "")),
                license=_lic(meta.get("license")), install_script=bool(meta.get("hasInstallScript")),
                deprecated=str(meta.get("deprecated", ""))))
        return

    def walk(deps: dict, top: bool):
        for name, meta in (deps or {}).items():
            inv.packages.append(Package("npm", name, version=str(meta.get("version", "")), file=rel,
                                        line=find_line(text, f'"{name}"'), direct=top, dev=bool(meta.get("dev")),
                                        resolved=str(meta.get("resolved", "")), integrity=str(meta.get("integrity", ""))))
            walk(meta.get("dependencies"), False)

    walk(data.get("dependencies"), True)


def _lic(v) -> str:
    if isinstance(v, dict):
        return str(v.get("type", ""))
    if isinstance(v, list):
        return " OR ".join(_lic(x) for x in v)
    return str(v or "")


# ----------------------------------------------------------------------------- Python
_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(text: str, rel: str, inv: Inventory) -> None:
    logical, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        if not logical:
            start = i
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if line.endswith("\\"):
            logical += line[:-1] + " "
            continue
        logical += line
        _req_line(logical.strip(), rel, start, inv)
        logical = ""


def _req_line(s: str, rel: str, line: int, inv: Inventory) -> None:
    if not s:
        return
    opt = re.match(r"^(--extra-index-url|--index-url|-i|--trusted-host|-f|--find-links)[=\s]+(\S+)", s)
    if opt:
        flag, url = opt.groups()
        if url.startswith("http://"):
            inv.findings.append(Finding("LG007", "high", f"{flag} uses plain http: {url}", rel, line, ecosystem="pypi",
                                        hint="use https:// — packages can be swapped in transit"))
        if flag == "--extra-index-url":
            inv.findings.append(Finding("LG010", "high", f"--extra-index-url {url} lets the public index win for any "
                                        "internal package name (dependency confusion)", rel, line, ecosystem="pypi",
                                        hint="use a single --index-url proxy that serves internal + public packages"))
        elif flag == "--trusted-host":
            inv.findings.append(Finding("LG007", "medium", f"--trusted-host {url} disables TLS verification", rel, line,
                                        ecosystem="pypi", hint="remove --trusted-host and fix the certificate"))
        return
    if s.startswith(("-r", "-c", "--requirement", "--constraint", "--hash", "--require-hashes", "--no-binary",
                     "--only-binary", "--pre", "--prefer-binary")):
        return
    editable = re.match(r"^(?:-e|--editable)\s+(\S+)", s)
    src = editable.group(1) if editable else None
    if src is None and re.match(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file:)", s):
        src = s.split()[0]
    if src:
        egg = re.search(r"#egg=([A-Za-z0-9._-]+)", src)
        name = egg.group(1) if egg else os.path.basename(src.split("#")[0].split("@")[0]).split("-")[0] or src
        if not src.startswith(("file:", ".", "/")):
            inv.packages.append(Package("pypi", name, spec=src, file=rel, line=line, direct=True, resolved=src))
        return
    m = _REQ.match(s)
    if not m:
        return
    name, _, rest = m.groups()
    rest = rest.split(";")[0].strip()
    hashes = "--hash" in rest
    rest = re.sub(r"--hash[=\s]\S+", "", rest).strip()
    if rest.startswith("@"):
        url = rest[1:].strip()
        inv.packages.append(Package("pypi", name, spec=url, file=rel, line=line, direct=True, resolved=url))
        return
    version = ""
    pm = re.match(r"^===?\s*([^\s,]+)$", rest)
    if pm:
        version = pm.group(1)
    inv.packages.append(Package("pypi", name, version=version, spec=rest, file=rel, line=line, direct=True,
                                integrity="hash" if hashes else ""))


def parse_pyproject(text: str, rel: str, inv: Inventory) -> None:
    data = minitoml.loads(text)
    proj = data.get("project") or {}
    lic = proj.get("license")
    if isinstance(lic, dict):
        lic = lic.get("text") or lic.get("file")
    if not lic:
        for c in proj.get("classifiers") or []:
            if c.startswith("License ::"):
                lic = c.split("::")[-1].strip()
    poetry = (data.get("tool") or {}).get("poetry") or {}
    lic = lic or poetry.get("license")
    if lic:
        inv.licenses[rel] = str(lic)

    def add_pep508(req: str, dev: bool):
        m = _REQ.match(req.strip())
        if not m:
            return
        name, _, rest = m.groups()
        rest = rest.split(";")[0].strip()
        resolved = rest[1:].strip() if rest.startswith("@") else ""
        pm = re.match(r"^===?\s*([^\s,]+)$", rest)
        inv.packages.append(Package("pypi", name, version=pm.group(1) if pm else "", spec=rest, file=rel,
                                    line=find_line(text, f'"{name}'), direct=True, dev=dev, resolved=resolved))

    for req in proj.get("dependencies") or []:
        add_pep508(req, False)
    for group, reqs in (proj.get("optional-dependencies") or {}).items():
        for req in reqs or []:
            add_pep508(req, group in ("dev", "test", "tests", "lint", "docs"))
    for group, reqs in (data.get("dependency-groups") or {}).items():
        for req in reqs or []:
            if isinstance(req, str):
                add_pep508(req, True)

    def add_poetry(deps: dict, dev: bool):
        for name, spec in (deps or {}).items():
            if name.lower() == "python":
                continue
            p = Package("pypi", name, file=rel, line=find_line(text, name), direct=True, dev=dev)
            if isinstance(spec, dict):
                p.spec = str(spec.get("version", ""))
                p.resolved = str(spec.get("git") or spec.get("url") or "")
                if spec.get("source"):
                    p.resolved = p.resolved or f"source:{spec['source']}"
            else:
                p.spec = str(spec)
            if re.match(r"^==?\s*\d", p.spec):
                p.version = p.spec.lstrip("=").strip()
            inv.packages.append(p)

    add_poetry(poetry.get("dependencies"), False)
    add_poetry(poetry.get("dev-dependencies"), True)
    for gname, g in (poetry.get("group") or {}).items():
        add_poetry((g or {}).get("dependencies"), gname != "main")
    for src in poetry.get("source") or []:
        if isinstance(src, dict) and src.get("url"):
            url = str(src["url"])
            line = find_line(text, url)
            if url.startswith("http://"):
                inv.findings.append(Finding("LG007", "high", f"Poetry source '{src.get('name')}' uses plain http: {url}",
                                            rel, line, ecosystem="pypi", hint="use https://"))
            if str(src.get("priority", "")).lower() in ("supplemental", "secondary", "") and not src.get("default"):
                inv.findings.append(Finding("LG010", "medium", f"Poetry source '{src.get('name')}' is searched alongside "
                                            "PyPI; an attacker can publish the same name publicly", rel, line,
                                            ecosystem="pypi", hint="set priority = \"explicit\" and pin packages to it"))


# ----------------------------------------------------------------------------- Rust
def parse_cargo_toml(text: str, rel: str, inv: Inventory) -> None:
    data = minitoml.loads(text)
    lic = (data.get("package") or {}).get("license")
    if lic:
        inv.licenses[rel] = str(lic)
    for section, dev in (("dependencies", False), ("dev-dependencies", True), ("build-dependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            p = Package("cargo", name, file=rel, line=find_line(text, name, f"[{section}]"), direct=True, dev=dev)
            if isinstance(spec, dict):
                if spec.get("path") and not spec.get("version"):
                    continue
                p.spec = str(spec.get("version", ""))
                if spec.get("git"):
                    p.resolved = "git+" + str(spec["git"]) + (f"#{spec['rev']}" if spec.get("rev") else "")
                elif spec.get("registry"):
                    p.resolved = f"registry:{spec['registry']}"
                p.name = str(spec.get("package", name))
            else:
                p.spec = str(spec)
            inv.packages.append(p)


CRATES_IO = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")


def parse_cargo_lock(text: str, rel: str, inv: Inventory) -> None:
    data = minitoml.loads(text)
    for pkg in data.get("package") or []:
        src = str(pkg.get("source", ""))
        if not src:
            continue  # workspace member
        inv.packages.append(Package("cargo", str(pkg.get("name")), version=str(pkg.get("version", "")), file=rel,
                                    line=find_line(text, f'name = "{pkg.get("name")}"'),
                                    resolved=src, integrity=str(pkg.get("checksum", ""))))


# ----------------------------------------------------------------------------- Go
def parse_go_mod(text: str, rel: str, inv: Inventory, root: str) -> None:
    block = None
    requires = 0
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("//"):
            continue
        if s in (")",):
            block = None
            continue
        m = re.match(r"^(require|replace|exclude|retract)\s*\($", s)
        if m:
            block = m.group(1)
            continue
        kind, body = block, s
        m = re.match(r"^(require|replace)\s+(.+)$", s)
        if m and block is None:
            kind, body = m.group(1), m.group(2)
        if kind == "require":
            parts = body.split()
            if len(parts) >= 2:
                requires += 1
                inv.packages.append(Package("go", parts[0], version=parts[1], spec=parts[1], file=rel, line=i,
                                            direct="// indirect" not in body))
        elif kind == "replace" and "=>" in body:
            left, right = [x.strip() for x in body.split("=>", 1)]
            target = right.split()[0]
            local = target.startswith((".", "/"))
            inv.findings.append(Finding(
                "LG013", "medium" if local else "low",
                f"replace {left.split()[0]} => {right}" + (" (local path: builds differ outside this machine)" if local else ""),
                rel, i, package=left.split()[0], ecosystem="go",
                hint="remove the replace before release, or document why the fork is trusted"))
    if requires and not os.path.exists(os.path.join(root, os.path.dirname(rel), "go.sum")):
        inv.findings.append(Finding("LG012", "medium", f"{rel} has {requires} requirements but no go.sum checksums",
                                    rel, 1, ecosystem="go", hint="run 'go mod tidy' and commit go.sum"))
