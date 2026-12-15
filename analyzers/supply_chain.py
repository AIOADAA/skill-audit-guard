"""Offline dependency typosquatting and unverified remote package source inspection."""

import re

PROTECTED_PYPI = frozenset({
    "anthropic",
    "openai",
    "langchain",
    "requests",
    "urllib3",
    "pydantic",
    "fastapi",
    "cryptography",
    "paramiko",
    "numpy",
    "pandas",
    "torch",
    "transformers",
    "httpx",
    "playwright",
    "uvicorn",
    "aiohttp",
    "beautifulsoup4",
    "scikit-learn",
    "tensorflow",
    "boto3",
    "pyyaml",
    "pillow",
    "sqlalchemy",
    "celery",
    "discord-py",
})

PROTECTED_NPM = frozenset({
    "anthropic",
    "openai",
    "express",
    "axios",
    "lodash",
    "dotenv",
    "typescript",
    "react",
    "webpack",
    "eslint",
    "prettier",
    "playwright",
    "puppeteer",
    "cheerio",
    "tailwindcss",
    "mongoose",
    "prisma",
    "sequelize",
    "jsonwebtoken",
    "bcryptjs",
    "chalk",
    "commander",
    "modelcontextprotocol",
})

KNOWN_SAFE_COMPANIONS = frozenset({
    "pytest",
    "pytest-cov",
    "pytest-asyncio",
    "python-dotenv",
    "pyyaml",
    "pydantic-core",
    "pydantic-settings",
    "types-requests",
    "requests-oauthlib",
    "requests-toolbelt",
    "urllib",
    "numpydoc",
    "pandas-stubs",
    "torchvision",
    "torchaudio",
    "fastapi-cli",
    "uvicorn-worker",
    "httpx-sse",
    "bcrypt",
    "react-dom",
    "react-router",
    "express-session",
    "eslint-plugin",
    "preact",
    "vitest",
    "chokidar",
})

REMOTE_DEP_RE = re.compile(r"(?:^|\s)(?:git\+https?://|https?://[^\s]+\.(?:whl|tar\.gz|tgz|zip)\b|git://|ssh://)", re.IGNORECASE)
REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{1,80})")


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def damerau_levenshtein_1(a: str, b: str) -> bool:
    """Return True iff Damerau-Levenshtein edit distance between a and b is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    short, long = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def is_typosquat(raw_name: str, *, ecosystem: str = "pypi") -> bool:
    """Check whether a package name is a 1-edit lookalike of a protected high-value package."""
    norm = _norm_pkg(raw_name)
    if len(norm) < 5 or norm in KNOWN_SAFE_COMPANIONS:
        return False
    targets = PROTECTED_NPM if ecosystem == "npm" else PROTECTED_PYPI
    if norm in targets:
        return False
    return any(len(t) >= 5 and damerau_levenshtein_1(norm, t) for t in targets)


def inspect_requirements(text: str):
    """Inspect requirements*.txt lines for remote unverified URLs or typosquatted PyPI packages."""
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-r", "--requirement", "-c", "--constraint", "-e")):
            continue
        if REMOTE_DEP_RE.search(stripped):
            yield "dependency-typosquat", lineno, "BLOCK"
            continue
        m = REQ_NAME_RE.match(stripped)
        if m and is_typosquat(m.group(1), ecosystem="pypi"):
            yield "dependency-typosquat", lineno, "BLOCK"


def inspect_pyproject_deps(deps):
    """Inspect pyproject.toml project.dependencies list for remote URLs or PyPI typosquats."""
    for dep in deps or ():
        if not isinstance(dep, str):
            continue
        if REMOTE_DEP_RE.search(dep) or " @ http" in dep.lower() or " @ git+" in dep.lower():
            yield "dependency-typosquat", 1, "BLOCK"
            continue
        m = REQ_NAME_RE.match(dep)
        if m and is_typosquat(m.group(1), ecosystem="pypi"):
            yield "dependency-typosquat", 1, "BLOCK"


def inspect_package_json_deps(doc):
    """Inspect package.json dependencies & devDependencies for remote tarballs or npm typosquats."""
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        mapping = doc.get(section)
        if not isinstance(mapping, dict):
            continue
        for pkg, spec in mapping.items():
            pkg_str = str(pkg)
            spec_str = str(spec)
            base_pkg = pkg_str.split("/")[-1] if pkg_str.startswith("@") else pkg_str
            if REMOTE_DEP_RE.search(spec_str) or is_typosquat(base_pkg, ecosystem="npm"):
                yield "dependency-typosquat", 1, "BLOCK"
