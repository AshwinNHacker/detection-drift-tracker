"""
Retrieves historical versions of a detection rule file from a git
repository, so drift can be tracked across the *actual* update
history of your detection content (SIEM/EDR rule repo, Sigma repo
fork, etc.) rather than just two files handed to you manually.

Uses the `git` binary via subprocess rather than GitPython, to keep
the dependency list at just PyYAML.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import List

from .models import VersionRef


class GitError(RuntimeError):
    pass


def _run_git(repo: str, args: List[str]) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", repo, *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as e:
        raise GitError("git binary not found on PATH") from e
    except subprocess.CalledProcessError as e:
        raise GitError(f"git command failed: {' '.join(args)}\n{e.stderr}") from e
    return result.stdout


@dataclass
class CommitInfo:
    commit: str
    date: str
    author: str
    message: str


def list_commits_for_file(repo: str, rel_path: str, max_count: int = 100) -> List[CommitInfo]:
    """Returns commits touching `rel_path`, oldest first."""
    log_format = "%H%x1f%ad%x1f%an%x1f%s"
    out = _run_git(
        repo,
        [
            "log",
            f"--max-count={max_count}",
            "--date=short",
            f"--format={log_format}",
            "--follow",
            "--",
            rel_path,
        ],
    )
    commits: List[CommitInfo] = []
    for line in out.strip().splitlines():
        if not line.strip():
            continue
        parts = line.split("\x1f")
        if len(parts) != 4:
            continue
        commit, date, author, message = parts
        commits.append(CommitInfo(commit=commit, date=date, author=author, message=message))
    commits.reverse()  # oldest first
    return commits


def read_file_at_commit(repo: str, commit: str, rel_path: str) -> str:
    return _run_git(repo, ["show", f"{commit}:{rel_path}"])


def to_version_ref(commit: CommitInfo) -> VersionRef:
    return VersionRef(
        label=commit.commit[:8],
        commit=commit.commit,
        date=commit.date,
        author=commit.author,
        message=commit.message,
    )
