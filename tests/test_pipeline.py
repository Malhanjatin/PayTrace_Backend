"""Makes sure that a failed or doubtful build cannot reach production."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
CHECKS = (WORKFLOWS / "checks.yml").read_text()
COMMIT = "a" * 40
DIGEST = f"sha256:{'b' * 64}"

# Programs that stand in for the real ones. Each answer comes from a variable, and the text FAIL
# makes the command fail.
FAKE_GH = f"""#!/usr/bin/env bash
case "$*" in
  "api "*deployment-branch-policies*) answer="$BRANCHES" ;;
  "api "*environments*) answer="$ENVIRONMENT" ;;
  "api "*compare*) answer="$POSITION" ;;
  "api "*checks.yml/runs*head_sha={COMMIT}*status=success*) answer="$PASSED" ;;
  "attestation verify $GOOD_IMAGE "*--signer-workflow*--source-digest\\ {COMMIT}*)
    answer="$SIGNATURE" ;;
  *) answer=FAIL ;;
esac
[ "$answer" != FAIL ] && echo "$answer"
"""
FAKE_DOCKER = """#!/usr/bin/env bash
[ "$IMAGE_DIGEST" != FAIL ] && echo "$IMAGE_DIGEST"
"""

PROTECTED = {
    "protection_rules": [{"type": "required_reviewers", "reviewers": [{}]}],
}
GOOD = {
    "COMMIT": COMMIT,
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_REPOSITORY": "Owner/App",
    "ENVIRONMENT": json.dumps(PROTECTED),
    "BRANCHES": "main",
    "POSITION": "ahead",
    "PASSED": "1",
    "IMAGE_DIGEST": DIGEST,
    "SIGNATURE": "verified",
}


def check_release(folder: Path, changes: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Runs check-release.sh with the good answers, except the ones given.

    Args:
        folder: An empty folder for the programs that stand in for gh and docker.
        changes: The answers that differ from GOOD.

    Returns:
        The exit code and output.
    """
    for name, script in (("gh", FAKE_GH), ("docker", FAKE_DOCKER)):
        (folder / name).write_text(script)
        (folder / name).chmod(0o755)
    path = f"{folder}{os.pathsep}{os.environ['PATH']}"
    image = {"GOOD_IMAGE": f"oci://ghcr.io/owner/app@{DIGEST}"}
    return subprocess.run(
        ["bash", "scripts/check-release.sh"],  # noqa: S607
        cwd=ROOT,
        env={**os.environ, **GOOD, **image, **changes, "PATH": path},
        capture_output=True,
        text=True,
    )


def test_release_with_everything_in_order(tmp_path: Path) -> None:
    """It gets the exact image that was checked."""
    result = check_release(tmp_path, {})
    assert (result.returncode, result.stdout) == (0, f"image=ghcr.io/owner/app@{DIGEST}\n")


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"PASSED": "0"}, id="checks failed"),
        pytest.param({"PASSED": "FAIL"}, id="checks cannot be read"),
        pytest.param({"POSITION": "diverged"}, id="commit not on main"),
        pytest.param({"POSITION": "FAIL"}, id="unknown commit"),
        pytest.param({"COMMIT": "abc1234"}, id="short commit id"),
        pytest.param({"COMMIT": "$(touch hacked)"}, id="commit id is a command"),
        pytest.param({"GITHUB_REF": "refs/heads/other"}, id="workflow from another branch"),
        pytest.param({"IMAGE_DIGEST": "FAIL"}, id="no image"),
        pytest.param({"IMAGE_DIGEST": "sha256:123"}, id="invalid digest"),
        pytest.param({"SIGNATURE": "FAIL"}, id="wrong signature"),
        pytest.param({"ENVIRONMENT": "FAIL"}, id="no environment"),
        pytest.param(
            {"ENVIRONMENT": json.dumps({**PROTECTED, "protection_rules": []})}, id="no reviewer"
        ),
        pytest.param({"BRANCHES": "FAIL"}, id="no rule for branches"),
        pytest.param({"BRANCHES": "*"}, id="any branch may deploy"),
        pytest.param({"BRANCHES": "main,test"}, id="another branch may deploy"),
    ],
)
def test_release_is_refused(tmp_path: Path, changes: dict[str, str]) -> None:
    """Any doubt stops the release before anyone is asked to approve."""
    result = check_release(tmp_path, changes)
    assert (result.returncode, result.stdout) == (1, "")
    assert "REFUSED" in result.stderr


@pytest.mark.parametrize(
    ("score", "has_finding", "exit_code"),
    [
        ("7.0", True, 1),
        ("9.8", True, 1),
        # A finding without a score counts as high.
        ("", True, 1),
        # No report at all.
        (None, True, 1),
        ("5.0", True, 0),
        ("9.8", False, 0),
    ],
)
def test_code_scan(tmp_path: Path, score: str | None, has_finding: bool, exit_code: int) -> None:
    """High risk, no score and no report fail the build."""
    if score is not None:
        rules = [{"id": "x", "properties": {"security-severity": score} if score else {}}]
        results = [{"ruleId": "x", "message": {"text": "found"}}] if has_finding else []
        tool = {"driver": {}, "extensions": [{"rules": rules}]}
        report = {"runs": [{"tool": tool, "results": results}]}
        (tmp_path / "a.sarif").write_text(json.dumps(report))
    command = [sys.executable, "-m", "scripts.check_sarif", str(tmp_path)]
    result = subprocess.run(command, cwd=ROOT, capture_output=True)  # noqa: S603
    assert result.returncode == exit_code, result.stderr


def read_job(name: str) -> str:
    """Returns the text of one job in checks.yml."""
    jobs = re.split(r"^(?= {2}[\w-]+:$)", CHECKS, flags=re.MULTILINE)
    return next(job for job in jobs if job.startswith(f"  {name}:"))


def test_publishing_waits_for_every_job() -> None:
    """The gate needs every other job, and publishing needs the gate."""
    names = re.findall(r"^ {2}([\w-]+):$", CHECKS[CHECKS.index("\njobs:") :], re.MULTILINE)
    others = set(names) - {"gate", "publish"}
    assert len(others) >= 5
    needs = re.search(r"needs: \[(.*)\]", read_job("gate"))
    assert needs and set(needs[1].split(", ")) == others
    assert "if: always()" in read_job("gate")
    publish = read_job("publish")
    assert "needs: [gate]" in publish
    assert "if: github.event_name == 'push' && github.ref == 'refs/heads/main'" in publish
    # always() here would publish after a failure.
    assert not re.search(r"always\(\)|!cancelled\(\)|failure\(\)", publish)


@pytest.mark.parametrize("file", sorted(WORKFLOWS.iterdir()), ids=lambda file: file.name)
def test_workflow_is_safe(file: Path) -> None:
    """Pinned actions, no rights by default, no access for strangers and no ignored failure."""
    text = file.read_text()
    # Gives code from strangers access to the repository's rights.
    assert not re.search(r"pull_request_target|workflow_run", text)
    for action in re.findall(r"uses: (\S+)", text):
        assert re.search(r"@[0-9a-f]{40}$", action), action
    assert re.search(r"^permissions:\n {2}contents: read$", text, re.MULTILINE)
    assert not re.search(r"\|\| true$", text, re.MULTILINE)
    if file.name != "release.yml":
        assert not re.search(r"(create|tag|push)\b.*:production", text)
    # Only the scan of a rollback may fail without stopping anything.
    allowed = ["${{ inputs.rollback }}"] if file.name == "release.yml" else []
    assert re.findall(r"continue-on-error: (.*)", text) == allowed


def test_going_live_needs_the_check_and_an_approval() -> None:
    """Without these two lines a release would go live without asking anyone."""
    release = (WORKFLOWS / "release.yml").read_text()
    promote = release[release.index("\n  promote:") :]
    assert re.search(r"^ {4}needs: check$", promote, re.MULTILINE)
    assert re.search(r"^ {4}environment: production$", promote, re.MULTILINE)
    assert "always()" not in release
    # The released version is tested with its own tests, so that a rollback keeps working.
    assert "ref: ${{ inputs.commit }}" in release
    assert "working-directory: released" in release


@pytest.mark.parametrize(
    ("message", "exit_code"),
    [("manifest unknown", 0), ("denied", 1), ("connection refused", 1)],
)
def test_monitor_notices_that_it_could_not_look(
    tmp_path: Path, message: str, exit_code: int
) -> None:
    """Only a missing image is fine. After any other error nothing was scanned."""
    (tmp_path / "docker").write_text(f"#!/usr/bin/env bash\necho '{message}' >&2\nexit 1\n")
    (tmp_path / "docker").chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    command = ["bash", "scripts/scan-production.sh", "ghcr.io/owner/app:production"]
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True)  # noqa: S603
    assert result.returncode == exit_code
