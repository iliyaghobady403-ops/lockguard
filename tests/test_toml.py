from lockguard.minitoml import MiniToml

DOC = '''
# comment
title = "x"   # trailing
[package]
name = "demo"
version = "0.1.0"
authors = ["a <a@x>", 'b']
[dependencies]
serde = { version = "1.0", features = ["derive", "rc"] }
tokio.version = "1"
"quoted.key" = true
n = 1_000
f = 1.5
multi = [
  "one",  # c
  "two",
]
[[package2]]
name = "a"
[[package2]]
name = "b"
[a.b.c]
d = """
text"""
'''


def test_fallback_parser_matches_expectations():
    d = MiniToml(DOC).parse()
    assert d["title"] == "x"
    assert d["package"]["authors"] == ["a <a@x>", "b"]
    assert d["dependencies"]["serde"] == {"version": "1.0", "features": ["derive", "rc"]}
    assert d["dependencies"]["tokio"] == {"version": "1"}
    assert d["dependencies"]["quoted.key"] is True
    assert d["dependencies"]["n"] == 1000 and d["dependencies"]["f"] == 1.5
    assert d["dependencies"]["multi"] == ["one", "two"]
    assert [p["name"] for p in d["package2"]] == ["a", "b"]
    assert d["a"]["b"]["c"]["d"] == "text"


def test_fallback_agrees_with_tomllib_when_available():
    try:
        import tomllib
    except ModuleNotFoundError:
        return
    import os
    root = os.path.join(os.path.dirname(os.path.dirname(__file__)), "examples", "risky-app")
    for name in ("Cargo.toml", "Cargo.lock", "pyproject.toml"):
        text = open(os.path.join(root, name)).read()
        assert MiniToml(text).parse() == tomllib.loads(text), name
