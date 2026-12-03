"""Fetch a GitHub repository for scanning."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Optional

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO = r"[A-Za-z0-9._-]{1,100}"
_REF = r"[A-Za-z0-9][A-Za-z0-9._/-]{0,200}"

_URL_RE = re.compile(
    rf"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>{_NAME})/(?P<repo>{_REPO}?)(?:\.git)?"
    rf"(?:/tree/(?P<ref>{_REF}))?/?$"
)
_SHORT_RE = re.compile(rf"^(?:gh:|github:)(?P<owner>{_NAME})/(?P<repo>{_REPO}?)(?:@(?P<ref>{_REF}))?$")


class GitHubError(RuntimeError):
    pass


@dataclass(frozen=True)
class GitHubTarget:
    owner: str
    repo: str
    ref: Optional[str] = None

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"

    @property
    def clone_url(self) -> str:
        return f"{self.url}.git"


def parse_github_target(value: str) -> Optional[GitHubTarget]:
    """Return a GitHubTarget for a GitHub URL or ``gh:owner/repo[@ref]``, else None."""
    value = value.strip()
    match = _URL_RE.match(value) or _SHORT_RE.match(value)
    if not match:
        return None
    repo = match.group("repo")
    if repo.endswith(".git"):
        repo = repo[:-4]
    if repo in ("", ".", ".."):
        return None
    ref = match.group("ref")
    if ref and (".." in ref or ref.endswith("/")):
        raise GitHubError(f"Invalid git ref: {ref!r}")
    return GitHubTarget(match.group("owner"), repo, ref)


def clone(target: GitHubTarget, destination: str, timeout: int = 300) -> str:
    """Shallow-clone ``target`` into ``destination`` and return the checked-out commit SHA."""
    if shutil.which("git") is None:
        raise GitHubError("git is required to scan GitHub repositories")
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    cmd = ["git", "-c", "core.symlinks=false", "clone", "--depth", "1", "--no-tags", "--single-branch"]
    if target.ref:
        cmd += ["--branch", target.ref]
    cmd += ["--", target.clone_url, destination]
    try:
        subprocess.run(cmd, check=True, env=env, timeout=timeout, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        message = (exc.stderr or "").strip().splitlines()
        raise GitHubError(f"git clone failed for {target.url}: {message[-1] if message else exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitHubError(f"git clone timed out for {target.url}") from exc
    head = subprocess.run(["git", "-C", destination, "rev-parse", "HEAD"], capture_output=True, text=True,
                          env=env, timeout=30)
    return head.stdout.strip()
