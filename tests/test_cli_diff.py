import json

from conftest import git
from lockguard.cli import main


BASE_PKG = {"name": "app", "license": "MIT", "dependencies": {"react": "^18.3.1"}}
BASE_LOCK = {"lockfileVersion": 3, "packages": {
    "": {"dependencies": {"react": "^18.3.1"}},
    "node_modules/react": {"version": "18.3.1", "resolved": "https://registry.npmjs.org/react/-/react-18.3.1.tgz",
                           "integrity": "sha512-a", "license": "MIT"}}}


def test_diff_mode_reports_only_new_risks(make, tmp_path, capsys):
    root = make({"package.json": BASE_PKG, "package-lock.json": BASE_LOCK,
                 "requirements.txt": "--extra-index-url https://corp.example/simple\nflask\n"})
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    pkg = dict(BASE_PKG, dependencies={"react": "^18.3.1", "lodahs": "^4.17.21"})
    lock = json.loads(json.dumps(BASE_LOCK))
    lock["packages"][""]["dependencies"]["lodahs"] = "^4.17.21"
    lock["packages"]["node_modules/lodahs"] = {"version": "4.17.21", "hasInstallScript": True, "integrity": "sha512-b",
                                               "resolved": "https://registry.npmjs.org/lodahs/-/lodahs-4.17.21.tgz"}
    make({"package.json": pkg, "package-lock.json": lock}, root=root)
    code = main([str(root), "--base", "main", "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert {f["rule"] for f in data["findings"]} == {"LG003", "LG002"}
    assert {c["package"]: c["change"] for c in data["changes"]} == {"lodahs": "added"}


def test_diff_mode_clean_change(make, capsys):
    root = make({"package.json": BASE_PKG, "package-lock.json": BASE_LOCK})
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    lock = json.loads(json.dumps(BASE_LOCK))
    lock["packages"]["node_modules/react"]["version"] = "18.3.2"
    make({"package-lock.json": lock}, root=root)
    assert main([str(root), "--base", "main", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "18.3.1 → 18.3.2" in out and "No supply-chain risks found in this change" in out


def test_bad_ref(make, capsys):
    root = make({"package.json": BASE_PKG})
    git(root, "init", "-q")
    assert main([str(root), "--base", "nope"]) == 2


def test_all_formats(risky, tmp_path):
    for fmt in ("text", "json", "markdown", "html", "sarif"):
        out = tmp_path / f"r.{fmt}"
        assert main([str(risky), "-f", fmt, "-o", str(out)]) == 1
        assert out.stat().st_size > 500
    sarif = json.loads((tmp_path / "r.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    res = sarif["runs"][0]["results"]
    assert all(float(r["properties"]["security-severity"]) > 0 for r in res)
    md = (tmp_path / "r.markdown").read_text()
    assert md.startswith("## 🔒 lockguard") and "expresss" in md


def test_fail_on_threshold(risky, capsys):
    assert main([str(risky), "--fail-on", "never"]) == 0
    assert main(["--list-rules"]) == 0
    assert capsys.readouterr().out.count("LG0") >= 14
