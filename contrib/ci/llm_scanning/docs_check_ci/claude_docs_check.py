#!/usr/bin/env python3
"""
GitHub Actions job: Claude Code documentation check for Electrum pull requests.

Asks Claude whether the PR makes the documentation in
https://github.com/spesmilo/electrum-docs wrong or incomplete. The findings go
to the job log and the run summary, and the job fails until the docs are updated.

Exit codes:
    0 -- PASS (no docs update needed)
    1 -- FAIL (the docs need an update)
    2 -- check could not run

Environment variables:
    Required:
        CLAUDE_CODE_OAUTH_TOKEN  -- OAuth token from `claude setup-token` (MAX subscription)
    Set by the workflow:
        PR_NUMBER                -- PR number
        BASE_BRANCH              -- target branch of the PR
        DOCS_DIR                 -- path of an electrum-docs checkout
    Set by GitHub Actions runtime:
        GITHUB_STEP_SUMMARY      -- file whose content is shown on the workflow run summary page
"""

import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(SCRIPT_DIR))
import claude_ci  # noqa: E402

PROMPT_FILE = os.path.join(SCRIPT_DIR, "docs_check_prompt.md")
DOCS_REPO_URL = "https://github.com/spesmilo/electrum-docs"
HOW_TO_RESOLVE = (
    f"To resolve: get the updates listed above merged into {DOCS_REPO_URL}, "
    "then re-run this job or push to the pull request."
)

CLAUDE_TIMEOUT_SECONDS = 15 * 60
CLAUDE_MODEL = "claude-haiku-5-5"
CLAUDE_EFFORT = "xhigh"


def read_docs(docs_dir: str) -> str:
    pages = []
    for path in claude_ci.git("-C", docs_dir, "ls-files", "*.rst", "*.md").splitlines():
        with open(os.path.join(docs_dir, path), encoding="utf-8") as f:
            pages.append(f'<page path="{path}">\n{f.read()}\n</page>')
    return "\n\n".join(pages)


def read_system_prompt() -> str:
    with open(PROMPT_FILE) as f:
        return f.read()


def build_user_prompt(docs: str, change: claude_ci.PullRequestChange) -> str:
    return (
        f"<docs>\n{docs}\n</docs>\n\n"
        f"<pull_request>\n{claude_ci.format_pull_request_change(change)}\n</pull_request>\n\n"
        "Check this pull request against the documentation, as described in your system prompt."
    )


def write_step_summary(title: str, *paragraphs: str) -> None:
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"## Docs check: {title}\n\n" + "\n\n".join(paragraphs) + "\n")


def main() -> int:
    print(claude_ci.SEPARATOR)
    print("Claude Code Docs Check")
    print(claude_ci.SEPARATOR)

    if not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "").strip():
        print("ERROR: CLAUDE_CODE_OAUTH_TOKEN is not set.")
        return 2

    pr = os.environ["PR_NUMBER"].strip()
    base_branch = os.environ["BASE_BRANCH"].strip()
    docs_dir = os.environ["DOCS_DIR"]
    print(f"PR #{pr} -> base branch: {base_branch}")

    print("\nFetching base branch and computing diff...")
    try:
        change = claude_ci.load_pull_request_change(base_branch)
        docs_revision = claude_ci.git("-C", docs_dir, "rev-parse", "--short", "HEAD").strip()
        docs = read_docs(docs_dir)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: git failed: {exc}")
        return 2

    if not change.diff or change.diff.isspace():
        print("Empty diff -- nothing to check.")
        return 0

    file_count = len(change.changed_files.splitlines())
    print(f"Checking changes across {file_count} file(s) against electrum-docs at {docs_revision}...")

    if len(change.diff) > claude_ci.MAX_DIFF_CHARS:
        print(f"ERROR: diff is {len(change.diff)} chars, exceeds maximum of {claude_ci.MAX_DIFF_CHARS}. Skipping check.")
        return 2

    print(f"\nRunning Claude Code docs check (model: {CLAUDE_MODEL}) at {CLAUDE_EFFORT} effort...\n")
    result = claude_ci.run_claude(
        build_user_prompt(docs, change),
        model=CLAUDE_MODEL,
        effort=CLAUDE_EFFORT,
        timeout=CLAUDE_TIMEOUT_SECONDS,
        # no tools: the docs and the diff are in the prompt
        args=["--tools", "", "--system-prompt", read_system_prompt()],
    )

    if result is None:
        print("Check failed to produce output.")
        return 2
    review, downgrades = result

    claude_ci.print_review(review)

    if downgrades:
        claude_ci.print_downgrade_warning(downgrades, model=CLAUDE_MODEL, job="Docs check")

    verdict = claude_ci.parse_verdict(review)
    compared_with = f"Pull request #{pr}, compared with [electrum-docs]({DOCS_REPO_URL}) at `{docs_revision}`."

    if verdict == claude_ci.VERDICT_FAIL:
        print("\nVERDICT: FAIL -- electrum-docs needs an update for this pull request.")
        print(HOW_TO_RESOLVE)
        write_step_summary("electrum-docs needs an update", compared_with, review, HOW_TO_RESOLVE)
        return 1

    if verdict == claude_ci.VERDICT_PASS:
        print("\nVERDICT: PASS -- no docs update needed.")
        write_step_summary("no docs update needed", compared_with, review)
        return 0

    print("\nWARNING: Could not parse verdict from check output.")
    print("Output logged above for manual inspection.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
