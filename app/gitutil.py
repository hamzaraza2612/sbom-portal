"""Git integration: validates repository URLs and clones them safely.

- Only hosts listed in GIT_ALLOWED_HOSTS can be cloned (prevents using the portal to reach arbitrary servers).
- Credentials are never accepted in the URL. The portal's own read-only token (GITLAB_TOKEN) is passed
  through the environment, so it does not appear in process arguments or logs.
- Cloned code is never executed. Hooks are disabled, submodules and LFS are not fetched.
"""
import base64
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

CLONE_TIMEOUT = int(os.environ.get("GIT_TIMEOUT_SEC", "600"))
MAX_REPO_BYTES = int(os.environ.get("MAX_EXTRACT_MB", "4096")) * 1024 * 1024
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,300}$")


class GitError(Exception):
    pass


def allowed_hosts() -> set:
    return {h.strip().lower() for h in os.environ.get("GIT_ALLOWED_HOSTS", "").split(",") if h.strip()}


def enabled() -> bool:
    return bool(allowed_hosts())


def _schemes():
    return ("https", "http") if os.environ.get("GIT_ALLOW_HTTP", "false").lower() == "true" else ("https",)


def validate(url: str, branch: str = ""):
    """Returns (normalized_url, branch). Raises GitError with a user-friendly message."""
    if not enabled():
        raise GitError("Git integration is not configured. Ask your admin to set GIT_ALLOWED_HOSTS.")
    parts = urlsplit((url or "").strip())
    if parts.scheme not in _schemes():
        raise GitError("The repository URL must start with https://")
    if parts.username or parts.password:
        raise GitError("Do not put credentials in the URL. The portal uses its own access token.")
    if parts.query or parts.fragment:
        raise GitError("The repository URL must not contain a query string or fragment.")
    host = parts.netloc.lower()
    if host not in allowed_hosts():
        raise GitError(f"Host '{host}' is not allowed. Allowed hosts: {', '.join(sorted(allowed_hosts()))}")
    path = parts.path.rstrip("/")
    if not PATH_RE.match(path) or ".." in path:
        raise GitError("The repository path is invalid. Use a URL like https://host/group/project.git")
    branch = (branch or "").strip()
    if branch and not BRANCH_RE.match(branch):
        raise GitError("The branch name contains invalid characters.")
    return f"{parts.scheme}://{host}{path}", branch


def repo_label(url: str) -> str:
    return urlsplit(url).path.strip("/").removesuffix(".git")


def _env():
    keep = ("PATH", "LANG", "LC_ALL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
            "no_proxy", "SSL_CERT_FILE", "GIT_SSL_CAINFO")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update({
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https:http",
        "GIT_LFS_SKIP_SMUDGE": "1",
    })
    token = os.environ.get("GITLAB_TOKEN")
    if token:
        user = os.environ.get("GITLAB_TOKEN_USER", "oauth2")
        basic = base64.b64encode(f"{user}:{token}".encode()).decode()
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader",
                    "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"})
    return env


def _clean(text: str) -> str:
    token = os.environ.get("GITLAB_TOKEN")
    if token:
        text = text.replace(token, "***")
    return text.strip()[-800:]


def clone(url: str, branch: str, dest: Path) -> str:
    """Shallow-clones into dest, removes .git, returns the commit SHA."""
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false",
           "clone", "--depth", "1", "--single-branch", "--no-tags"]
    if branch:
        cmd += ["--branch", branch]
    cmd += ["--", url, str(dest)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=CLONE_TIMEOUT, env=_env())
    except subprocess.TimeoutExpired:
        raise GitError("Cloning the repository timed out.")
    except FileNotFoundError:
        raise GitError("git is not installed on the server.")
    if p.returncode != 0:
        err = "\n".join(l for l in _clean(p.stderr).splitlines() if not l.startswith("Cloning into"))
        low = err.lower()
        if "remote branch" in low:
            hint = " The branch does not exist."
        elif "authentication failed" in low or "403" in low or "401" in low or "could not read username" in low:
            hint = " Access was denied: check GITLAB_TOKEN (it needs read_repository access to this project)."
        elif "not found" in low or "does not exist" in low:
            hint = " The repository was not found (check the URL and that the token can see it)."
        elif "ssl" in low or "certificate" in low:
            hint = " TLS problem: if GitLab uses an internal CA, set GIT_SSL_CAINFO to its certificate file."
        else:
            hint = ""
        raise GitError(f"git clone failed.{hint}\n{err}")

    sha = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True,
                         env=_env()).stdout.strip()
    shutil.rmtree(dest / ".git", ignore_errors=True)

    total = 0
    for root, _, files in os.walk(dest):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
        if total > MAX_REPO_BYTES:
            shutil.rmtree(dest, ignore_errors=True)
            raise GitError("The repository is too large to scan.")
    return sha
