from lockguard.audit import audit, damerau, license_issue, typosquat_target
from lockguard.parsers import parse_tree


def rules(findings):
    return {f.rule for f in findings}


def by(findings, rule):
    return [f for f in findings if f.rule == rule]


def test_risky_app_hits_every_rule(risky):
    f = audit(parse_tree(str(risky)))
    assert {"LG001", "LG002", "LG003", "LG004", "LG005", "LG006", "LG007", "LG009", "LG010", "LG011", "LG012",
            "LG013", "LG014"} <= rules(f)
    assert f[0].severity == "critical"


def test_compromised_versions_exact_match(risky):
    f = by(audit(parse_tree(str(risky))), "LG004")
    assert {x.package for x in f} == {"ua-parser-js", "chalk", "crossenv", "python3-dateutil"}
    assert len([x for x in f if x.package == "crossenv"]) == 1


def test_safe_versions_of_hijacked_packages_are_not_flagged(make):
    root = make({"package-lock.json": {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"chalk": "^5", "ua-parser-js": "^1"}},
        "node_modules/chalk": {"version": "5.3.0", "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz", "integrity": "sha512-x"},
        "node_modules/ua-parser-js": {"version": "1.0.38", "resolved": "https://registry.npmjs.org/ua-parser-js/-/ua-parser-js-1.0.38.tgz", "integrity": "sha512-y"}}}})
    assert audit(parse_tree(str(root))) == []


def test_typosquat_detection():
    assert typosquat_target("expresss", "npm") == "express"
    assert typosquat_target("lodahs", "npm") == "lodash"
    assert typosquat_target("crossenv", "npm") == "cross-env"
    assert typosquat_target("reqeusts", "pypi") == "requests"
    assert typosquat_target("djang0", "pypi") == "django"
    assert typosquat_target("python3-dateutil", "pypi") == "python-dateutil"
    for legit in ("express", "preact", "react-dom", "my-company-utils", "fastify", "python_dateutil", "Flask"):
        assert typosquat_target(legit, "npm" if legit != "Flask" and "_" not in legit else "pypi") is None, legit
    assert typosquat_target("anything", "go") is None


def test_damerau_transposition():
    assert damerau("reqeusts", "requests") == 1
    assert damerau("abc", "abc") == 0
    assert damerau("kitten", "sitting", 5) == 3


def test_license_classification():
    assert license_issue("MIT") is None and license_issue("Apache-2.0") is None
    assert license_issue("(GPL-2.0 OR MIT)") is None
    assert license_issue("AGPL-3.0-only")[0] == "high"
    assert license_issue("GPL-3.0")[0] == "high"
    assert license_issue("LGPL-2.1")[0] == "medium"
    assert license_issue("BUSL-1.1")[0] == "high"
    assert license_issue("") is None


def test_licenses_not_flagged_when_project_is_copyleft(make):
    root = make({"package.json": {"name": "x", "license": "GPL-3.0", "dependencies": {"g": "^1"}},
                 "package-lock.json": {"lockfileVersion": 3, "packages": {"": {"dependencies": {"g": "^1"}},
                                       "node_modules/g": {"version": "1.0.0", "license": "GPL-3.0",
                                                          "resolved": "https://registry.npmjs.org/g/-/g-1.0.0.tgz", "integrity": "sha512-z"}}}})
    assert by(audit(parse_tree(str(root))), "LG011") == []


def test_dev_dependency_license_is_downgraded(risky):
    f = {x.package: x.severity for x in by(audit(parse_tree(str(risky))), "LG011")}
    assert f == {"pdf-render-kit": "high", "gpl-lint-helper": "medium"}


def test_lifecycle_scripts(make):
    root = make({"package.json": {"name": "x", "scripts": {"preinstall": "node -e \"require('child_process')\"",
                                                           "postinstall": "node scripts/setup.js",
                                                           "prepare": "husky install"}}})
    f = by(audit(parse_tree(str(root))), "LG001")
    assert [(x.severity, x.message.split("'")[1]) for x in f] == [("critical", "preinstall"), ("low", "postinstall")]


def test_requirements_options_and_pins(make):
    root = make({"requirements.txt": "--index-url http://pypi.example.com/simple\n--trusted-host pypi.example.com\n"
                                     "Django==5.0.6 \\\n    --hash=sha256:abc\nrequests[socks]>=2,<3 ; python_version>'3.8'\n"
                                     "pkg @ https://example.com/pkg-1.0.tar.gz\n"})
    f = audit(parse_tree(str(root)))
    assert len(by(f, "LG007")) == 2
    unpinned = {x.package: x.severity for x in by(f, "LG005")}
    assert unpinned == {"requests": "low"}
    assert [x.package for x in by(f, "LG006")] == ["pkg"]


def test_poetry_and_cargo(make):
    root = make({"pyproject.toml": '[tool.poetry]\nlicense = "MIT"\n[tool.poetry.dependencies]\npython = "^3.11"\n'
                                   'reqeusts = "^2.31"\ninternal = { git = "https://github.com/acme/internal.git" }\n'
                                   '[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.example/simple"\npriority = "supplemental"\n',
                 "Cargo.toml": '[package]\nname = "x"\nlicense = "MIT"\n[dependencies]\nlocal = { path = "../local" }\n'
                               'priv = { version = "1", registry = "corp" }\n'})
    f = audit(parse_tree(str(root)))
    assert {x.package for x in by(f, "LG003")} == {"reqeusts"}
    assert {x.package for x in by(f, "LG006")} == {"internal"}
    assert {x.package for x in by(f, "LG008")} == {"priv"}
    assert len(by(f, "LG010")) == 1


def test_go_mod_with_sum_and_remote_replace(make):
    root = make({"go.mod": "module x\n\nrequire github.com/a/b v1.0.0\nreplace github.com/a/b => github.com/fork/b v1.0.1\n",
                 "go.sum": "github.com/a/b v1.0.0 h1:abc=\n"})
    f = audit(parse_tree(str(root)))
    assert [(x.rule, x.severity) for x in f] == [("LG013", "low")]


def test_allow_list(risky):
    f = audit(parse_tree(str(risky)), allow=["expresss", "crossenv"])
    assert not [x for x in f if x.package in ("expresss", "crossenv")]


def test_unparseable_manifest_reported(make):
    root = make({"package.json": "{ not json"})
    f = audit(parse_tree(str(root)))
    assert [x.rule for x in f] == ["LG012"] and "Could not parse" in f[0].message
