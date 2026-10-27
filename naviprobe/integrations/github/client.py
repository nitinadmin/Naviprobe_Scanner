"""GitHub API client — supports both PAT and GitHub App authentication.

PAT flow:
    client = GitHubClient.from_pat("ghp_xxxx")

GitHub App flow:
    client = GitHubClient.from_app(app_id=12345, private_key="-----BEGIN RSA...")
    client.authenticate_installation(installation_id=67890)

Both produce the same interface for repo operations.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)

# GitHub API base
GITHUB_API = "https://api.github.com"

# ── Clone-input validation ───────────────────────────────────────────────────
# owner/repo/branch reach `git clone` argv. git URLs and refs support several
# injection-ish shapes (leading "-" parsed as a flag, "..", "ext::sh -c" style
# helper URLs). We restrict each component to a strict allowlist before it can
# influence the clone URL or the ref argument.
_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._/-]{0,254})$")


def _validate_repo_component(value: str, label: str) -> str:
    """Return `value` if it's a safe owner/repo segment, else raise ValueError."""
    if not _OWNER_REPO_RE.match(value or "") or value in (".", "..") or ".." in value:
        raise ValueError(f"Invalid GitHub {label}: {value!r}")
    return value


def _validate_git_ref(value: str) -> str:
    """Return `value` if it's a safe git branch/ref, else raise ValueError."""
    if not _GIT_REF_RE.match(value or "") or ".." in value or value.startswith("-"):
        raise ValueError(f"Invalid git ref: {value!r}")
    return value


class AuthMode(str, Enum):
    PAT = "pat"
    APP = "app"


@dataclass
class GitHubRepo:
    """Minimal repo metadata."""
    full_name: str        # owner/repo
    name: str
    owner: str
    default_branch: str
    private: bool
    clone_url: str
    html_url: str
    description: str = ""
    language: str = ""


@dataclass
class GitHubBranch:
    """Branch metadata."""
    name: str
    sha: str
    protected: bool = False


@dataclass
class GitHubConnection:
    """Validated connection info for display."""
    auth_mode: AuthMode
    user: str = ""
    scopes: list[str] = field(default_factory=list)
    app_name: str = ""
    installation_id: int = 0
    valid: bool = False
    error: str = ""


class GitHubClient:
    """GitHub API client with dual auth support.

    All API calls use httpx or aiohttp internally. For the MVP we use
    synchronous subprocess calls for git clone (simpler, works everywhere)
    and the requests-compatible approach for the REST API.
    """

    def __init__(self, token: str, auth_mode: AuthMode = AuthMode.PAT):
        self._token = token
        self._auth_mode = auth_mode
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    @classmethod
    def from_pat(cls, token: str) -> GitHubClient:
        """Create a client using a Personal Access Token."""
        return cls(token=token, auth_mode=AuthMode.PAT)

    @classmethod
    def from_app(cls, app_id: int, private_key: str) -> GitHubClient:
        """Create a client using a GitHub App.

        Generates a JWT from the app credentials and exchanges it
        for an installation access token.
        """
        jwt_token = cls._generate_app_jwt(app_id, private_key)
        client = cls(token=jwt_token, auth_mode=AuthMode.APP)
        client._app_id = app_id
        client._private_key = private_key
        return client

    @staticmethod
    def _generate_app_jwt(app_id: int, private_key: str) -> str:
        """Generate a JWT for GitHub App authentication.

        Uses PyJWT if available, falls back to manual JWT construction.
        """
        try:
            import jwt as pyjwt
            now = int(time.time())
            payload = {
                "iat": now - 60,
                "exp": now + (10 * 60),
                "iss": app_id,
            }
            return pyjwt.encode(payload, private_key, algorithm="RS256")
        except ImportError:
            raise RuntimeError(
                "PyJWT is required for GitHub App auth. "
                "Install with: pip install PyJWT cryptography"
            )

    async def authenticate_installation(self, installation_id: int) -> None:
        """Exchange the App JWT for an installation access token."""
        import aiohttp
        url = f"{GITHUB_API}/app/installations/{installation_id}/access_tokens"
        async with aiohttp.ClientSession() as session:
            async with session.post(url, headers=self._headers) as resp:
                if resp.status != 201:
                    body = await resp.text()
                    raise RuntimeError(f"Failed to get installation token: {resp.status} {body}")
                data = await resp.json()
                self._token = data["token"]
                self._headers["Authorization"] = f"Bearer {self._token}"
                logger.info(f"GitHub App: authenticated installation {installation_id}")

    async def validate_connection(self) -> GitHubConnection:
        """Validate the token and return connection info."""
        import aiohttp
        conn = GitHubConnection(auth_mode=self._auth_mode)
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{GITHUB_API}/user", headers=self._headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        conn.user = data.get("login", "")
                        conn.valid = True
                        # Check scopes from response header
                        scopes = resp.headers.get("X-OAuth-Scopes", "")
                        conn.scopes = [s.strip() for s in scopes.split(",") if s.strip()]
                    else:
                        conn.error = f"Auth failed: HTTP {resp.status}"
        except Exception as e:
            conn.error = str(e)
        return conn

    async def list_repos(self, page: int = 1, per_page: int = 30) -> list[GitHubRepo]:
        """List repositories accessible to the authenticated user."""
        import aiohttp
        repos = []
        url = f"{GITHUB_API}/user/repos?page={page}&per_page={per_page}&sort=updated"
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=self._headers) as resp:
                if resp.status != 200:
                    logger.error(f"GitHub list repos failed: {resp.status}")
                    return repos
                data = await resp.json()
                for r in data:
                    repos.append(GitHubRepo(
                        full_name=r["full_name"],
                        name=r["name"],
                        owner=r["owner"]["login"],
                        default_branch=r.get("default_branch", "main"),
                        private=r.get("private", False),
                        clone_url=r["clone_url"],
                        html_url=r["html_url"],
                        description=r.get("description") or "",
                        language=r.get("language") or "",
                    ))
        return repos

    async def list_branches(self, owner: str, repo: str) -> list[GitHubBranch]:
        """List branches for a repository."""
        import aiohttp
        branches = []
        url = f"{GITHUB_API}/repos/{owner}/{repo}/branches?per_page=100"
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=self._headers) as resp:
                if resp.status != 200:
                    logger.error(f"GitHub list branches failed: {resp.status}")
                    return branches
                data = await resp.json()
                for b in data:
                    branches.append(GitHubBranch(
                        name=b["name"],
                        sha=b["commit"]["sha"],
                        protected=b.get("protected", False),
                    ))
        return branches

    async def clone_repo(
        self,
        owner: str,
        repo: str,
        branch: str = "",
        target_dir: str = "",
        depth: int = 1,
    ) -> str:
        """Clone a repository to a local directory.

        Returns the path to the cloned repo.
        Uses shallow clone (depth=1) by default for speed.
        """
        # Validate every component that reaches argv / the clone URL.
        owner = _validate_repo_component(owner, "owner")
        repo = _validate_repo_component(repo, "repo")
        if branch:
            branch = _validate_git_ref(branch)

        if not target_dir:
            target_dir = tempfile.mkdtemp(prefix=f"naviprobe_{repo}_")

        # Keep the token OUT of argv (and thus out of world-readable
        # /proc/<pid>/cmdline). We inject an HTTP Authorization header via
        # git's environment-based config (GIT_CONFIG_*), scoped to github.com so
        # it is never sent to a redirect target on another host. The env is only
        # readable by the process owner, unlike the command line.
        clone_url = f"https://github.com/{owner}/{repo}.git"
        basic = base64.b64encode(f"x-access-token:{self._token}".encode()).decode()

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"   # never block on an interactive prompt
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Basic {basic}"

        cmd = ["git", "clone", "--depth", str(depth)]
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend(["--", clone_url, target_dir])

        logger.info(f"Cloning {owner}/{repo} (branch={branch or 'default'}) to {target_dir}")

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout, stderr = await proc.communicate()

        if proc.returncode != 0:
            error = stderr.decode().strip()
            # Belt-and-suspenders: never surface the token even if it appears.
            error = error.replace(self._token, "***").replace(basic, "***")
            raise RuntimeError(f"Git clone failed: {error}")

        logger.info(f"Cloned {owner}/{repo} to {target_dir}")
        return target_dir

    async def get_repo_info(self, owner: str, repo: str) -> GitHubRepo:
        """Get metadata for a single repository."""
        import aiohttp
        url = f"{GITHUB_API}/repos/{owner}/{repo}"
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=self._headers) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Repo not found: {owner}/{repo} (HTTP {resp.status})")
                r = await resp.json()
                return GitHubRepo(
                    full_name=r["full_name"],
                    name=r["name"],
                    owner=r["owner"]["login"],
                    default_branch=r.get("default_branch", "main"),
                    private=r.get("private", False),
                    clone_url=r["clone_url"],
                    html_url=r["html_url"],
                    description=r.get("description") or "",
                    language=r.get("language") or "",
                )

    @staticmethod
    def cleanup_clone(clone_dir: str) -> None:
        """Remove a cloned repo directory."""
        if clone_dir and os.path.isdir(clone_dir):
            shutil.rmtree(clone_dir, ignore_errors=True)
            logger.info(f"Cleaned up clone dir: {clone_dir}")
