"""Thin wrapper around the git CLI (diff + file contents at a given commit)."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional


class GitError(RuntimeError):
    pass


class FileTooLarge(ValueError):
    pass


class GitRepo:
    def __init__(self, path: str) -> None:
        self.path = str(Path(path))
        if self._run("rev-parse", "--git-dir", check=False).returncode != 0:
            raise GitError(f"not a git repository: {path}")

    def _run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "-C", self.path, *args],
            capture_output=True,
        )
        if check and proc.returncode != 0:
            raise GitError(f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
        return proc

    def resolve(self, rev: str) -> str:
        return self._run("rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").stdout.decode().strip()

    def merge_base(self, a: str, b: str) -> Optional[str]:
        proc = self._run("merge-base", a, b, check=False)
        return proc.stdout.decode().strip() or None if proc.returncode == 0 else None

    def diff(self, old_rev: str, new_rev: str) -> str:
        proc = self._run(
            "diff", "--no-color", "--no-ext-diff", "--no-textconv", "-M", "--unified=3",
            "--src-prefix=a/", "--dst-prefix=b/", old_rev, new_rev,
        )
        return proc.stdout.decode("utf-8", "replace")

    def read_file(self, rev: str, path: str, max_bytes: Optional[int] = None) -> Optional[str]:
        if max_bytes is not None:
            size = self._run("cat-file", "-s", f"{rev}:{path}", check=False)
            if size.returncode != 0:
                return None
            if int(size.stdout) > max_bytes:
                raise FileTooLarge(f"file exceeds {max_bytes} bytes")
        proc = self._run("show", f"{rev}:{path}", check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
