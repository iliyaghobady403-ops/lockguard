"""TOML loader: stdlib tomllib on 3.11+, a small compatible fallback parser on 3.10."""
from __future__ import annotations

import re

try:  # pragma: no cover - depends on interpreter
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover
    _tomllib = None


def loads(text: str) -> dict:
    if _tomllib is not None:
        try:
            return _tomllib.loads(text)
        except Exception:  # noqa: BLE001 - fall back to the lenient parser
            pass
    return MiniToml(text).parse()


class MiniToml:
    """Lenient subset parser: tables, arrays of tables, dotted keys, strings, arrays, inline tables, scalars."""

    def __init__(self, s: str):
        self.s = s
        self.i = 0

    def parse(self) -> dict:
        root: dict = {}
        cur = root
        n = len(self.s)
        while True:
            self._ws_nl()
            if self.i >= n:
                return root
            if self.s[self.i] == "[":
                arr = self.s.startswith("[[", self.i)
                self.i += 2 if arr else 1
                end = self.s.index("]]" if arr else "]", self.i)
                keys = self._split_key(self.s[self.i:end])
                self.i = end + (2 if arr else 1)
                tgt = root
                for k in keys[:-1]:
                    tgt = tgt.setdefault(k, {})
                    if isinstance(tgt, list):
                        tgt = tgt[-1]
                if arr:
                    cur = {}
                    tgt.setdefault(keys[-1], []).append(cur)
                else:
                    cur = tgt.setdefault(keys[-1], {})
                    if isinstance(cur, list):
                        cur = cur[-1]
            else:
                self._keyval(cur)

    def _keyval(self, tbl: dict) -> None:
        eq = self.s.index("=", self.i)
        keys = self._split_key(self.s[self.i:eq])
        self.i = eq + 1
        v = self._value()
        for k in keys[:-1]:
            tbl = tbl.setdefault(k, {})
        tbl[keys[-1]] = v

    @staticmethod
    def _split_key(raw: str) -> list:
        parts = re.findall(r'"([^"]*)"|\'([^\']*)\'|([^.\s]+)', raw.strip())
        return [a or b or c for a, b, c in parts]

    def _ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def _ws_nl(self) -> None:
        while self.i < len(self.s):
            c = self.s[self.i]
            if c in " \t\r\n,":
                self.i += 1
            elif c == "#":
                j = self.s.find("\n", self.i)
                self.i = len(self.s) if j < 0 else j
            else:
                return

    def _value(self):
        self._ws()
        s, i = self.s, self.i
        for q in ('"""', "'''"):
            if s.startswith(q, i):
                end = s.index(q, i + 3)
                self.i = end + 3
                return s[i + 3:end].lstrip("\n")
        c = s[i]
        if c == '"':
            j = i + 1
            out = []
            while s[j] != '"':
                if s[j] == "\\":
                    nxt = s[j + 1]
                    out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, nxt))
                    j += 2
                else:
                    out.append(s[j])
                    j += 1
            self.i = j + 1
            return "".join(out)
        if c == "'":
            j = s.index("'", i + 1)
            self.i = j + 1
            return s[i + 1:j]
        if c == "[":
            self.i += 1
            arr = []
            while True:
                self._ws_nl()
                if s[self.i] == "]":
                    self.i += 1
                    return arr
                arr.append(self._value())
        if c == "{":
            self.i += 1
            tbl: dict = {}
            while True:
                self._ws()
                while self.i < len(s) and s[self.i] in ", \t":
                    self.i += 1
                if s[self.i] == "}":
                    self.i += 1
                    return tbl
                self._keyval(tbl)
        m = re.compile(r"[^,\]\}\n#]+").match(s, i)
        tok = m.group(0).strip() if m else ""
        self.i = m.end() if m else i + 1
        if tok == "true":
            return True
        if tok == "false":
            return False
        try:
            return int(tok.replace("_", ""))
        except ValueError:
            try:
                return float(tok.replace("_", ""))
            except ValueError:
                return tok
