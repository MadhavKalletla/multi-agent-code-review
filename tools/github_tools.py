# tools/github_tools.py
from __future__ import annotations

import os
from typing import Optional

from github import Github, GithubException

from agents.patch_proposer.patch_agent import PatchProposal
from agents.vulnerability_intake.models import VulnerabilityContext


class GitHubPRTool:
    """Create security patch PRs and post review comments via PyGithub."""

    def __init__(self, token: Optional[str] = None):
        _token = token or os.environ.get("GITHUB_TOKEN")
        if not _token:
            raise ValueError(
                "GitHub token is required. Pass it directly or set GITHUB_TOKEN env var."
            )
        self._gh = Github(_token)

    def create_patch_pr(
        self,
        repo: str,
        vuln_ctx: VulnerabilityContext,
        patch: PatchProposal,
        target_file: str,
        base_branch: str = "main",
    ) -> str:
        """
        Push the patched file to a new branch and open a PR.
        Returns the PR HTML URL.
        """
        cve_lower = vuln_ctx.cve_id.lower()
        branch_name = f"security/{cve_lower}-auto-patch"

        gh_repo = self._gh.get_repo(repo)

        # Get base branch SHA
        base_ref = gh_repo.get_branch(base_branch)
        base_sha = base_ref.commit.sha

        # Create branch (ignore if already exists)
        try:
            gh_repo.create_git_ref(ref=f"refs/heads/{branch_name}", sha=base_sha)
        except GithubException as exc:
            if exc.status != 422:  # 422 = already exists
                raise

        # Upsert file
        try:
            existing = gh_repo.get_contents(target_file, ref=branch_name)
            file_sha: Optional[str] = existing.sha  # type: ignore[union-attr]
        except GithubException:
            file_sha = None

        cwes = ", ".join(vuln_ctx.cwe_ids) or "unknown"
        commit_msg = f"fix({vuln_ctx.cve_id}): patch {target_file} for {cwes}"

        if file_sha:
            gh_repo.update_file(
                path=target_file,
                message=commit_msg,
                content=patch.patched_code,
                sha=file_sha,
                branch=branch_name,
            )
        else:
            gh_repo.create_file(
                path=target_file,
                message=commit_msg,
                content=patch.patched_code,
                branch=branch_name,
            )

        # Build PR body
        pr_body = (
            f"## Security Patch: {vuln_ctx.cve_id}\n\n"
            f"| Field | Value |\n"
            f"|-------|-------|\n"
            f"| Severity | {vuln_ctx.severity.value} |\n"
            f"| Package | {vuln_ctx.affected_package} |\n"
            f"| Fixed Version | {vuln_ctx.fixed_version or 'N/A'} |\n"
            f"| CWEs | {cwes} |\n\n"
            f"### Description\n{vuln_ctx.description}\n\n"
            f"### Diff Summary\n{patch.diff_summary}\n\n"
            f"### Explanation\n{patch.explanation}\n\n"
            "_This PR was generated automatically by the multi-agent vulnerability "
            "remediation pipeline._"
        )

        pr = gh_repo.create_pull(
            title=f"fix({vuln_ctx.cve_id}): automated security patch",
            body=pr_body,
            head=branch_name,
            base=base_branch,
        )

        # Add labels
        for label_name in ("security", "automated"):
            try:
                label = gh_repo.get_label(label_name)
                pr.add_to_labels(label)
            except GithubException:
                pass  # Label doesn't exist — skip silently

        return pr.html_url

    def post_review_comment(self, repo: str, pr_number: int, comment: str) -> None:
        """Post a comment on an existing PR."""
        gh_repo = self._gh.get_repo(repo)
        pr = gh_repo.get_pull(pr_number)
        pr.create_issue_comment(comment)
