"""Stops passwords, API keys and tokens from reaching git.

    uv run python -m scripts.check_secrets --staged   what is about to be committed (pre-commit)
    uv run python -m scripts.check_secrets --push     every commit about to be pushed (pre-push)
    uv run python -m scripts.check_secrets            all files and the whole history

It prints where a secret is, never the secret itself. If something is safe, such as a made-up
password in a test, put "gitleaks:allow" in a comment on that line. Gitleaks, the second scanner on
GitHub, uses the same mark.
"""

import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

ALLOW_MARK = "gitleaks:allow"

# Files that must never be committed, whatever is in them.
FORBIDDEN_FILES = [
    (r"\.env(?!\.example$)", "Environment file. Only .env.example belongs in git."),
    (r".*\.(pem|key|p12|pfx|jks|keystore)$", "Private key or certificate store."),
    (r"id_(rsa|dsa|ecdsa|ed25519)$", "SSH private key."),
    (r"(credentials|service[-_]?account.*|client_secret.*)\.json$", "Cloud credentials file."),
    (r"\.(netrc|pgpass|htpasswd)$", "Stored passwords."),
    (r".*\.(dump|sql\.gz)$", "Database export. It can hold private data."),
]

# Keys with a known shape. These are checked in every file.
KNOWN_KEYS = [
    ("Private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    ("GitLab token", r"\bglpat-[\w-]{20,}"),
    ("PyPI token", r"\bpypi-[\w-]{50,}"),
    ("Slack token", r"\bxox[abeoprs]-[\w-]{10,}"),
    ("Slack webhook", r"/services/T\w+/B\w+/\w+"),
    ("Google API key", r"\bAIza[\w-]{35}"),
    ("Stripe key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("Webhook signing secret", r"\bwhsec_[A-Za-z0-9+/=]{16,}"),
    ("Razorpay key", r"\brzp_(?:live|test)_[A-Za-z0-9]{14,}"),
    ("Anthropic or OpenAI key", r"\bsk-(?:ant-|proj-|svcacct-)?[\w-]{20,}"),
    ("SendGrid key", r"\bSG\.[\w-]{16,}\.[\w-]{16,}"),
    ("Login token (JWT)", r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    # A password in capital letters is a placeholder, as in .env.example.
    (
        "Password inside a URL",
        r"(?i:\b[a-z][a-z0-9+.-]*)://[^\s:/@\"'`<>{}$]+:(?![A-Z_]+@)[^\s:/@\"'`<>{}$]{3,}@",
    ),
]

_NAME = r"[\w-]*(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[\w-]*"
# A value written next to a name that sounds secret. The value is captured.
NAMED_SECRETS = [
    # A name, then ":" or "=", then a value in any kind of quotes.
    re.compile(rf"{_NAME}[\"']?\s*[:=]\s*[\"'`]([^\"'`\s]{{8,}})[\"'`]", re.IGNORECASE),
    # NAME=value without quotes, as in environment files and shell scripts.
    re.compile(
        r"^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|KEY)[A-Z0-9_]*=([^\s\"'`$<]{8,})"
    ),
]
# Values that only mark where a real one goes, or that code works out, such as "id-{number}".
PLACEHOLDER = re.compile(
    r"<.*>|.*\{.*|\$\w+|x{6,}|\*{6,}|\.{3,}|your[-_].*|change[-_]?me.*|example.*|placeholder.*"
    r"|(?-i:[A-Z_]+_(?:PASSWORD|SECRET))",
    re.IGNORECASE,
)

# The same diff format whatever the developer's own git settings are.
DIFF_FORMAT = (
    "--unified=0",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)


def run_git(*arguments: str) -> str:
    """Runs git.

    Args:
        *arguments: What to pass to git.

    Returns:
        Its output. Bytes that are not text are replaced, so a binary file does not stop the check.
    """
    command = ["git", "-c", "core.quotePath=false", *arguments]
    result = subprocess.run(command, capture_output=True, check=True)  # noqa: S603 - fixed program
    return result.stdout.decode(errors="replace")


def read_env_values(file: Path) -> set[str]:
    """Reads the values from an environment file.

    Args:
        file: A file with NAME=value lines.

    Returns:
        The values, without quotes around them.
    """
    lines = re.findall(
        r"^[ \t]*(?:export[ \t]+)?\w+[ \t]*=[ \t]*(.*?)[ \t\r]*$", file.read_text(), re.MULTILINE
    )
    return {value.strip("\"'") for value in lines}


def read_local_secrets() -> set[str]:
    """Reads the real values in this computer's own .env files.

    This way a secret of any shape is recognised if it is pasted somewhere else.

    Returns:
        The values. Short ones and those that are also in .env.example are left out, because they
        are not secret.
    """
    example = Path(".env.example")
    shared = read_env_values(example) if example.exists() else set()
    files = [file for file in Path().glob(".env*") if file.is_file() and file != example]
    values = {value for file in files for value in read_env_values(file)}
    return {value for value in values - shared if len(value) >= 8}


def find_secret(line: str, local_secrets: set[str]) -> str | None:
    """Looks for a secret in one line.

    Args:
        line: The text.
        local_secrets: The result of read_local_secrets.

    Returns:
        Why the line looks like it holds a secret, or None when it is fine.
    """
    if ALLOW_MARK in line:
        return None
    if any(value in line for value in local_secrets):
        return "Value from your own .env file"
    for name, pattern in KNOWN_KEYS:
        if re.search(pattern, line):
            return name
    for named in NAMED_SECRETS:
        match = named.search(line)
        if match and not PLACEHOLDER.fullmatch(match[1]):
            return "Password, key or token written in the file"
    return None


def check_names(paths: str) -> list[str]:
    """Checks file names.

    Args:
        paths: The names, separated by NUL characters.

    Returns:
        One text for every file that must not be committed.
    """
    problems = []
    for path in {entry.strip() for entry in paths.split("\0")} - {""}:
        name = path.rsplit("/", 1)[-1]
        for pattern, reason in FORBIDDEN_FILES:
            if re.match(pattern, name, re.IGNORECASE):
                problems.append(f"{path}  {reason}")
                break
    return problems


def check_diff(diff: str, local_secrets: set[str]) -> Iterator[str]:
    """Checks the lines added in a git diff. The output of "git log -p" also works.

    Lines are counted from each "@@" header, so file content that looks like a header cannot hide a
    secret.

    Args:
        diff: The output of git, made with DIFF_FORMAT.
        local_secrets: The result of read_local_secrets.

    Yields:
        One text for every problem, with the commit, file and line.
    """
    commit = file = ""
    line_number = old_left = new_left = 0
    # Not splitlines(), which also splits at characters that git does not count as a new line.
    for line in diff.split("\n"):
        if old_left > 0 or new_left > 0:
            if line.startswith("+"):
                if reason := find_secret(line[1:], local_secrets):
                    yield f"{commit}{file}:{line_number}  {reason}"
                line_number += 1
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
        elif hunk := re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line):
            old_left = int(hunk[1] or 1)
            line_number = int(hunk[2])
            new_left = int(hunk[3] or 1)
        elif line.startswith("+++ "):
            file = line[4:].removeprefix("b/").rstrip()
        elif line.startswith("commit "):
            commit = f"{line[7:15]} "


def check_staged(local_secrets: set[str]) -> list[str]:
    """Checks what is about to be committed.

    Args:
        local_secrets: The result of read_local_secrets.

    Returns:
        One text for every problem.
    """
    names = run_git("diff", "--cached", "--name-only", "--diff-filter=d", "-z")
    diff = run_git("diff", "--cached", *DIFF_FORMAT)
    return [*check_names(names), *check_diff(diff, local_secrets)]


def check_commits(local_secrets: set[str], *commits: str) -> list[str]:
    """Checks every commit in a range, and not only the final files.

    A secret that was added and later deleted can still be read in the history.

    Args:
        local_secrets: The result of read_local_secrets.
        *commits: Which commits, in the form that "git log" takes.

    Returns:
        One text for every problem.
    """
    names = run_git(
        "log", "-m", "--format=", "--name-only", "--diff-filter=d", "-z", *commits, "--"
    )
    diff = run_git("log", "-m", "-p", "--format=commit %H", *DIFF_FORMAT, *commits, "--")
    return [*check_names(names), *check_diff(diff, local_secrets)]


def check_push(local_secrets: set[str]) -> list[str]:
    """Checks the commits git is about to push. Git lists the branches on standard input.

    Args:
        local_secrets: The result of read_local_secrets.

    Returns:
        One text for every problem.
    """
    problems = []
    for line in filter(None, sys.stdin.read().split("\n")):
        commit = line.split(" ")[1]
        # Only zeros means that the branch is being deleted.
        if commit.strip("0"):
            problems += check_commits(local_secrets, commit, "--not", "--remotes")
    return problems


def check_everything(local_secrets: set[str]) -> list[str]:
    """Checks every file that git tracks or could add, and the whole history.

    Args:
        local_secrets: The result of read_local_secrets.

    Returns:
        One text for every problem.
    """
    paths = run_git("ls-files", "--cached", "--others", "--exclude-standard", "-z")
    problems = check_names(paths)
    for path in filter(None, paths.split("\0")):
        # git can still list a file that was deleted. Any other problem stops the check.
        if not Path(path).is_file():
            continue
        lines = Path(path).read_text(errors="replace").split("\n")
        for number, line in enumerate(lines, start=1):
            if reason := find_secret(line, local_secrets):
                problems.append(f"{path}:{number}  {reason}")
    if run_git("rev-list", "--all", "--max-count=1").strip():
        problems += check_commits(local_secrets, "--all")
    return problems


def main() -> None:
    """Runs the check that the option asks for.

    Raises:
        SystemExit: Something looks like a secret, or the option is unknown.
    """
    checks = {(): check_everything, ("--staged",): check_staged, ("--push",): check_push}
    check = checks.get(tuple(sys.argv[1:]))
    if check is None:
        raise SystemExit("Use --staged, --push or no option.")
    problems = list(dict.fromkeys(check(read_local_secrets())))
    if problems:
        listed = "\n  ".join(problems)
        raise SystemExit(
            f"\nStopped: this looks like it contains a secret.\n\n  {listed}\n\n"
            "What to do:\n"
            "  - Move the value to .env, which git ignores, and read it from there.\n"
            "  - If it was already committed, it is leaked. Make a new one and cancel the old.\n"
            f'  - If it is not a real secret, add "{ALLOW_MARK}" in a comment on that line.\n'
        )
    print("Secret check passed.")


if __name__ == "__main__":
    main()
