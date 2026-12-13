from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: 5 - i for i, s in enumerate(SEVERITIES)}

RULES = {
    "LG001": ("lifecycle-script", "Project runs a shell lifecycle script (preinstall/install/postinstall/prepare) on every install"),
    "LG002": ("dependency-install-script", "A dependency runs an install script on your machine and in CI"),
    "LG003": ("typosquat", "Package name is one typo away from a popular package"),
    "LG004": ("compromised-release", "Exact release was published by attackers (public advisory)"),
    "LG005": ("unpinned-version", "Version range accepts any future release"),
    "LG006": ("non-registry-source", "Dependency is fetched from git, a URL or a tarball instead of the registry"),
    "LG007": ("insecure-transport", "Package or index is fetched over plain http://"),
    "LG008": ("third-party-registry", "Package resolves from a non-default registry"),
    "LG009": ("missing-integrity", "Lockfile entry has no integrity hash / checksum"),
    "LG010": ("dependency-confusion", "Extra package index enables dependency-confusion attacks"),
    "LG011": ("license-conflict", "Copyleft or restrictive license in a permissively licensed project"),
    "LG012": ("lockfile-drift", "Manifest and lockfile disagree, or no lockfile is committed"),
    "LG013": ("go-replace", "go.mod replace directive redirects a module"),
    "LG014": ("deprecated-package", "Package version is marked deprecated by its maintainer"),
}


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str = ""
    spec: str = ""
    file: str = ""
    line: int = 0
    direct: bool = False
    dev: bool = False
    resolved: str = ""
    integrity: str = ""
    license: str = ""
    install_script: bool = False
    deprecated: str = ""

    @property
    def key(self):
        return (self.ecosystem, self.name.lower())


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str = ""
    line: int = 0
    package: str = ""
    version: str = ""
    ecosystem: str = ""
    hint: str = ""

    @property
    def name(self) -> str:
        return RULES[self.rule][0]

    @property
    def fingerprint(self):
        return (self.rule, self.ecosystem, self.package.lower(), self.version, self.file, self.message)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["name"] = self.name
        return d


@dataclass
class Inventory:
    packages: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    licenses: dict = field(default_factory=dict)  # file -> project license
    files: list = field(default_factory=list)
