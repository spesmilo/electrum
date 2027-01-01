"""Shared helpers for the CI jobs that run Claude Code on a pull request."""

import json
import re
import subprocess
from typing import NamedTuple

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"

SEPARATOR = "=" * 60

# largest pull request diff the jobs give to Claude Code
MAX_DIFF_CHARS = 800_000

# stream-json system events emitted when Claude Code switches to another model,
# e.g. after a refusal by the cyber safeguards
FALLBACK_EVENT_SUBTYPES = ("model_refusal_fallback", "model_fallback")
# model name of assistant messages generated locally by Claude Code, not by the API
SYNTHETIC_MODEL = "<synthetic>"


class PullRequestChange(NamedTuple):
    diff: str
    changed_files: str
    commit_messages: str


def git(*args: str) -> str:
    result = subprocess.run(
        ["git"] + list(args),
        # a diff can contain bytes that are not valid UTF-8
        capture_output=True, text=True, errors="replace", check=True,
    )
    return result.stdout


def fetch_base_branch(base: str) -> None:
    try:
        git("fetch", "origin", base, "--depth=1")
    except subprocess.CalledProcessError:
        git("fetch", "origin", base)
    # Shallow CI clones may lack the history needed for three-dot diff
    # (merge-base computation). Unshallow if the merge-base is unreachable.
    try:
        git("merge-base", f"origin/{base}", "HEAD")
    except subprocess.CalledProcessError:
        try:
            git("fetch", "--unshallow")
        except subprocess.CalledProcessError:
            pass  # already a full clone


def load_pull_request_change(base: str) -> PullRequestChange:
    """Returns what the checked out PR changes relative to its base branch."""
    fetch_base_branch(base)
    diff = git("diff", f"origin/{base}...HEAD")
    changed_files = "\n".join(
        m.group(1) for m in re.finditer(r"^diff --git a/.+ b/(.+)$", diff, re.MULTILINE)
    )
    commit_messages = git("log", f"origin/{base}..HEAD")
    return PullRequestChange(diff, changed_files, commit_messages)


def format_pull_request_change(change: PullRequestChange) -> str:
    return (
        f"## Changed files\n\n```\n{change.changed_files}\n```\n\n"
        f"## Commit messages\n\n```\n{change.commit_messages}\n```\n\n"
        f"## Diff\n\n```diff\n{change.diff}\n```"
    )


def run_claude(
    user_prompt: str,
    *,
    model: str,
    effort: str,
    timeout: int,
    args: list[str],
) -> tuple[str, list[str]] | None:
    """Invoke Claude Code CLI in print mode. Returns (review text, model downgrades) or None on failure.

    Passes the prompt via stdin to avoid OS argument length limits (MAX_ARG_STRLEN).
    """
    cmd = [
        "claude",
        "-p",
        "--model", model,
        "--effort", effort,
        "--output-format", "stream-json",
        "--verbose",  # required by stream-json in print mode
    ] + args

    try:
        result = subprocess.run(
            cmd,
            input=user_prompt,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        print("ERROR: 'claude' CLI not found. Is @anthropic-ai/claude-code installed?")
        return None
    except subprocess.TimeoutExpired:
        print(f"ERROR: Claude Code timed out after {timeout}s.")
        return None

    # also when Claude Code failed: the stream then says why
    review, downgrades = parse_stream_output(result.stdout, model)

    if result.returncode != 0:
        print(f"ERROR: Claude Code exited with code {result.returncode}")
        if result.stderr:
            print(result.stderr)
        return None

    if review is None:
        return None
    return review, downgrades


def parse_stream_output(output: str, model: str) -> tuple[str | None, list[str]]:
    """Extract the review text and any model downgrades from stream-json output.

    Downgrades are detected from the fallback events Claude Code emits, and as a
    backstop from the model that actually served each main-thread response.
    """
    review = None
    downgrades = []
    fallback_models = set()
    served_models = set()
    for line in output.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg_type = msg.get("type")
        if msg_type == "system" and msg.get("subtype") in FALLBACK_EVENT_SUBTYPES:
            reason = msg.get("api_refusal_category") or msg.get("trigger") or "unknown reason"
            downgrades.append(f"{msg.get('original_model')} -> {msg.get('fallback_model')} ({reason})")
            fallback_models.add(msg.get("fallback_model"))
        elif msg_type == "assistant" and msg.get("parent_tool_use_id") is None:
            served_models.add(msg.get("message", {}).get("model"))
        elif msg_type == "result":
            if msg.get("is_error"):
                print(f"ERROR: Claude Code reported an error: {msg.get('result')}")
            else:
                review = msg.get("result")
    unexpected_models = served_models - fallback_models - {model, SYNTHETIC_MODEL, None}
    for served_model in sorted(unexpected_models):
        downgrades.append(f"{model} -> {served_model} (served without a fallback event)")
    return review, downgrades


def print_review(review: str) -> None:
    print(SEPARATOR)
    print("REVIEW OUTPUT")
    print(SEPARATOR)
    print(review)
    print(SEPARATOR)


def print_downgrade_warning(downgrades: list[str], *, model: str, job: str) -> None:
    print("!" * 60)
    print(f"WARNING: MODEL DOWNGRADE -- the review was not (fully) done by {model}.")
    print("Review quality may be lower than expected:")
    for downgrade in downgrades:
        print(f"  {downgrade}")
    print("!" * 60)
    # GitHub Actions annotation, also shown on the workflow run summary page
    print(f"::warning title={job} model downgraded::{'; '.join(downgrades)}")


def parse_verdict(review: str) -> str | None:
    for line in reversed(review.strip().splitlines()):
        stripped = line.strip()
        if stripped.startswith("VERDICT:"):
            verdict = stripped.split(":", 1)[1].strip().upper()
            if verdict in (VERDICT_PASS, VERDICT_FAIL):
                return verdict
    return None
