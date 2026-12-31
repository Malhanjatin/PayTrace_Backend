"""The scanner that keeps secrets out of git, tried in a new repository each time."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
# Made-up values in the shape of real ones. They are put together here, so that no scanner takes
# this file for a leak.
STRIPE = "sk_" + "live_" + "a1B2" * 6
RAZORPAY = "rzp_" + "live_" + "a1B2" * 4
OWN_VALUE = "correct-horse-battery"


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """A new git repository with one harmless commit and an ignored .env."""
    git(tmp_path, "init", "--quiet", "--initial-branch=main")
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text(f"EMPTY=\nDATABASE_PASSWORD={OWN_VALUE}\n")
    commit(tmp_path, ".gitignore")
    return tmp_path


def git(folder: Path, *arguments: str) -> str:
    """Runs git with a made-up author and without hooks, and returns its output."""
    options = ("user.name=Test", "user.email=test@example.test", "core.hooksPath=/dev/null")
    flags = [part for option in options for part in ("-c", option)]
    command = ["git", *flags, *arguments]
    result = subprocess.run(  # noqa: S603
        command, cwd=folder, check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def commit(folder: Path, name: str) -> str:
    """Commits one file, even an ignored one, and returns the id of the commit."""
    git(folder, "add", "--force", "--all", "--", name)
    git(folder, "commit", "--quiet", "--message", "test")
    return git(folder, "rev-parse", "HEAD")


def check(folder: Path, *options: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    """Runs the scanner inside the repository."""
    command = [sys.executable, str(ROOT / "scripts" / "check_secrets.py"), *options]
    return subprocess.run(  # noqa: S603
        command, cwd=folder, input=stdin, capture_output=True, text=True
    )


@pytest.mark.parametrize(
    "line",
    [
        f"key = {STRIPE}",
        f"# {RAZORPAY}",
        "-----BEGIN " + "PRIVATE KEY-----",
        'api_key = "' + "q7Wz" * 3 + '"',
        "export APP_SECRET=" + "q7Wz" * 3,
        "postgresql://ana:" + "q7Wz" + "@db.example.test/x",
        f"a copy of {OWN_VALUE} from .env",
    ],
)
def test_secret_is_found_and_not_shown(repository: Path, line: str) -> None:
    """Before the commit, with the file and line, but without the secret itself."""
    (repository / "notes.txt").write_text(f"first line\n{line}\n")
    git(repository, "add", "notes.txt")
    for result in (check(repository, "--staged"), check(repository)):
        assert result.returncode == 1
        assert "notes.txt:2" in result.stderr
        assert line not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "line",
    [
        "password = read_password()",
        'token = "<your token>"',
        "APP_SECRET=$OTHER_SECRET",
        "postgresql://paytrace_app:APP_PASSWORD@localhost/paytrace",
        f"key = {STRIPE}  # gitleaks:allow",
    ],
)
def test_harmless_line_passes(repository: Path, line: str) -> None:
    """Otherwise people would get used to skipping the check."""
    (repository / "notes.txt").write_text(line)
    git(repository, "add", "notes.txt")
    result = check(repository, "--staged")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("name", [".env", ".env.production", "server.pem", "backup.dump"])
def test_forbidden_file(repository: Path, name: str) -> None:
    """Some files never belong in git, whatever is in them."""
    (repository / name).write_text("harmless")
    git(repository, "add", "--force", name)
    assert check(repository, "--staged").returncode == 1


def test_deleted_secret_is_still_found(repository: Path) -> None:
    """It can be read in the history, so neither a push nor the check on GitHub lets it pass."""
    (repository / "notes.txt").write_text(STRIPE)
    commit(repository, "notes.txt")
    (repository / "notes.txt").unlink()
    last = commit(repository, "notes.txt")
    pushed = f"refs/heads/main {last} refs/heads/main {'0' * 40}\n"
    for result in (check(repository, "--push", stdin=pushed), check(repository)):
        assert result.returncode == 1
        assert "Stripe key" in result.stderr


def test_harmless_push_and_deleted_branch(repository: Path) -> None:
    """Deleting a branch on GitHub sends no commits, so there is nothing to check."""
    head = git(repository, "rev-parse", "HEAD")
    zeros = "0" * 40
    lines = f"refs/heads/a {head} refs/heads/a {zeros}\n(delete) {zeros} refs/heads/b {head}\n"
    assert check(repository, "--push", stdin=lines).returncode == 0


def test_unknown_option_does_not_pass(repository: Path) -> None:
    """A typing mistake in a hook must not switch the check off."""
    assert check(repository, "--stagged").returncode == 1
