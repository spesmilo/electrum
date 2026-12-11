#!/usr/bin/env python3
"""
GitHub Actions job: Claude Code security review for Electrum pull requests.

Runs Claude Code against the PR diff to detect critical security
vulnerabilities. Optionally posts findings as a GitHub PR comment.

Exit codes:
    0 -- PASS (no critical/high issues)
    1 -- FAIL (critical/high issues found)
    2 -- review could not run (infra error, logged as warning)

Environment variables:
    Required:
        CLAUDE_CODE_OAUTH_TOKEN  -- OAuth token from `claude setup-token` (MAX subscription)
    Optional:
        GITHUB_TOKEN             -- GitHub token for posting PR comments
    Set by the workflow:
        PR_NUMBER                -- PR number (empty if not a PR build)
        BASE_BRANCH              -- target branch of the PR
    Set by GitHub Actions runtime:
        GITHUB_REPOSITORY        -- e.g. "spesmilo/electrum"
        GITHUB_RUN_ID            -- current workflow run ID
        GITHUB_SERVER_URL        -- e.g. "https://github.com"
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(SCRIPT_DIR))
import claude_ci  # noqa: E402

PROMPT_FILE = os.path.join(SCRIPT_DIR, "security_review_prompt.md")
# also read by Anthropic's OSS Scanner
THREAT_MODEL_FILE = os.path.join(SCRIPT_DIR, "..", "threat_model.md")

CLAUDE_TIMEOUT_SECONDS = 60 * 60
CLAUDE_MODEL = "claude-opus-5-5"
CLAUDE_EFFORT = "max"


def read_system_prompt() -> str:
    with open(THREAT_MODEL_FILE) as f:
        threat_model = f.read()
    with open(PROMPT_FILE) as f:
        review_prompt = f.read()
    return f"{threat_model}\n\n{review_prompt}"


def post_github_comment(body: str, *, repo: str, pr: str, downgrades: list[str]) -> None:
    """Post a comment on the PR. Silently skips if credentials are missing."""
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print("GITHUB_TOKEN not set -- skipping PR comment.")
        return

    run_id = os.environ.get("GITHUB_RUN_ID", "")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    log_url = f"{server_url}/{repo}/actions/runs/{run_id}" if run_id else ""

    comment = "## Security Review -- Issues Found\n\n"
    if downgrades:
        comment += (
            f"> [!WARNING]\n"
            f"> Model downgrade detected, the review was not (fully) done by {CLAUDE_MODEL}: "
            f"{'; '.join(downgrades)}\n\n"
        )
    comment += (
        f"{body}\n\n"
        f"---\n"
        f"*Reviewed by Claude Code ({CLAUDE_MODEL}) at {CLAUDE_EFFORT} effort*"
    )
    if log_url:
        comment += f" | [Full CI log]({log_url})"

    url = f"https://api.github.com/repos/{repo}/issues/{pr}/comments"
    data = json.dumps({"body": comment}).encode()
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.v3+json",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req) as resp:
            if resp.status == 201:
                print(f"Posted review comment on PR #{pr}.")
            else:
                print(f"GitHub API responded with status {resp.status}.")
    except urllib.error.HTTPError as exc:
        print(f"Failed to post PR comment: HTTP {exc.code} {exc.reason}")
    except urllib.error.URLError as exc:
        print(f"Failed to post PR comment: {exc.reason}")


def main() -> int:
    print(claude_ci.SEPARATOR)
    print("Claude Code Security Review")
    print(claude_ci.SEPARATOR)

    pr = os.environ.get("PR_NUMBER", "").strip()
    if not pr:
        print("Not a PR build (PR_NUMBER is empty). Skipping.")
        return 0

    if not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "").strip():
        print("ERROR: CLAUDE_CODE_OAUTH_TOKEN is not set.")
        return 2

    base_branch = os.environ.get("BASE_BRANCH", "master").strip()
    print(f"PR #{pr} -> base branch: {base_branch}")

    print("\nFetching base branch and computing diff...")
    try:
        change = claude_ci.load_pull_request_change(base_branch)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: git failed: {exc}")
        return 2

    if not change.diff or change.diff.isspace():
        print("Empty diff -- nothing to review.")
        return 0

    file_count = len(change.changed_files.splitlines())
    print(f"Reviewing changes across {file_count} file(s)...")

    if len(change.diff) > claude_ci.MAX_DIFF_CHARS:
        print(f"ERROR: diff is {len(change.diff)} chars, exceeds maximum of {claude_ci.MAX_DIFF_CHARS}. Skipping review.")
        return 2

    user_prompt = (
        "Review the following PR diff according to the review "
        "guidelines in your system prompt.\n\n"
        + claude_ci.format_pull_request_change(change)
    )

    print(f"\nRunning Claude Code review (model: {CLAUDE_MODEL}) at {CLAUDE_EFFORT} effort...\n")
    result = claude_ci.run_claude(
        user_prompt,
        model=CLAUDE_MODEL,
        effort=CLAUDE_EFFORT,
        timeout=CLAUDE_TIMEOUT_SECONDS,
        args=["--dangerously-skip-permissions", "--append-system-prompt", read_system_prompt()],
    )

    if result is None:
        print("Review failed to produce output.")
        return 2
    review, downgrades = result

    claude_ci.print_review(review)

    if downgrades:
        claude_ci.print_downgrade_warning(downgrades, model=CLAUDE_MODEL, job="Security review")

    verdict = claude_ci.parse_verdict(review)

    if verdict == claude_ci.VERDICT_FAIL:
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        print("\nVERDICT: FAIL -- Critical or high severity issues found.")
        post_github_comment(review, repo=repo, pr=pr, downgrades=downgrades)
        return 1

    if verdict == claude_ci.VERDICT_PASS:
        print("\nVERDICT: PASS -- No critical or high severity issues.")
        return 0

    print("\nWARNING: Could not parse verdict from review output.")
    print("Review logged above for manual inspection.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
