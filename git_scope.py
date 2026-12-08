"""Select changed paths and complete affected bundles using local Git."""

import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from analyzers.mcp_scanner import CONFIG_NAMES

FILTER_KEYS = r"^filter\..*\.(clean|process|smudge|required)$"
COMMIT = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")


@dataclass
class Scope:
    root: Path
    commit: str
    bundles: list[Path]
    loose: list[Path]


def git_program():
    name = "git.exe" if os.name == "nt" else "git"
    for entry in os.get_exec_path():
        directory = Path(entry)
        candidate = directory / name
        if directory.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise ValueError("Git was not found on an absolute PATH entry")


def git(program, directory, *args, missing_ok=False):
    try:
        completed = subprocess.run(
            [program, "-c", "core.fsmonitor=false", "--literal-pathspecs", *args],
            cwd=directory,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            shell=False,
            timeout=20,
            check=False,
            env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0"),
        )
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise ValueError("unable to query Git in the selected worktree") from exc
    if completed.returncode != 0 and not (missing_ok and completed.returncode == 1):
        raise ValueError("Git query failed (check the worktree and base ref)")
    return completed.stdout


def path_info(path):
    try:
        return path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None


def linked(path):
    info = path_info(path)
    return info is not None and (
        stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 1024)
    )


def path_chain(base, leaf):
    relative = leaf.relative_to(base)
    for part in relative.parts:
        base = base / part
        yield base


def bundle_at(path, markers):
    if not path.is_dir():
        return False
    return any(path_info(path / marker) is not None for marker in markers)


def diff_scope(target, ref, mode):
    root = Path(os.path.abspath(target))
    if any(linked(path) for path in reversed((root, *root.parents))):
        raise ValueError("scan target may not traverse a linked path")
    anchor = root if root.is_dir() else root.parent
    program = git_program()
    repository = Path(os.fsdecode(git(program, anchor, "rev-parse", "--show-toplevel").rstrip(b"\r\n")))
    if not root.is_relative_to(repository):
        raise ValueError("scan target is outside the Git worktree")

    commit = git(program, repository, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    if not COMMIT.fullmatch(commit):
        raise ValueError("base ref did not resolve to a Git commit")
    commit = commit.decode("ascii")

    # A worktree comparison must not launch registered Git filters or diff helpers.
    filter_args = []
    keys = git(program, repository, "config", "--null", "--name-only", "--get-regexp", FILTER_KEYS, missing_ok=True)
    for raw_key in filter(None, keys.split(b"\0")):
        key = os.fsdecode(raw_key)
        value = "false" if key.endswith(".required") else ""
        filter_args.extend(("-c", f"{key}={value}"))
    relative = root.relative_to(repository).as_posix()
    names = git(
        program, repository, *filter_args, "diff", "--name-only", "-z", "--no-ext-diff",
        "--no-textconv", "--no-renames", "--ignore-submodules=dirty", commit, "--", relative,
    )

    markers = set() if mode == "skill" else set(CONFIG_NAMES)
    if mode != "mcp":
        markers.add("SKILL.md")
    bundles, loose = set(), set()
    for raw_name in filter(None, names.split(b"\0")):
        posix = PurePosixPath(os.fsdecode(raw_name))
        if posix.is_absolute() or ".." in posix.parts or (os.name == "nt" and "\\" in str(posix)):
            raise ValueError("Git returned an unsafe path")
        changed = repository.joinpath(*posix.parts)
        if not changed.is_relative_to(root) or ".." in changed.parts:
            raise ValueError("Git returned a path outside the selected scope")
        if changed == root:
            if path_info(root) is not None:
                bundles.add(root)
            continue
        path = next((item for item in path_chain(root, changed) if linked(item)), changed)
        ancestors = (ancestor for ancestor in path.parents if ancestor.is_relative_to(root))
        changed_marker = path == changed and changed.name in markers and path.parent.is_dir()
        bundle = path.parent if changed_marker else next(
            (ancestor for ancestor in ancestors if bundle_at(ancestor, markers)), None,
        )
        if bundle is not None:
            bundles.add(bundle)
        elif path_info(path) is not None:
            loose.add(path)

    selected = []
    for bundle in sorted(bundles, key=lambda path: (len(path.parts), path)):
        if not any(bundle.is_relative_to(parent) for parent in selected):
            selected.append(bundle)
    return Scope(root, commit, selected, sorted(
        path for path in loose if not any(path.is_relative_to(bundle) for bundle in selected)
    ))
