---
name: pull-request
description: Prepare or open a Proxywatch pull request when explicitly requested.
---

1. Check the intended base and branch, then review the complete branch diff and
   commit list against the base. Confirm tests cover the change and identify
   any untested platforms or migration risks.
2. Use a scoped Conventional Commit title, lowercase type and scope, no trailing
   period and at most 72 characters. Write the title and body in Russian unless
   explicitly asked otherwise. Describe the action in the present tense.
3. Make the description self-contained. Translate the headings "Why",
   "What changed", "How to verify", "Risks and compatibility" and "Additional
   notes" into the language of the pull request. Include actual commands, expected
   results and observed outcomes. Distinguish pending checks. Link public
   evidence only. Omit local paths and private infrastructure.
4. Publish the branch only when authorized. Check for an existing pull request
   before creating one. Default to draft. Verify the base, head and URL. Opening
   a pull request does not authorize a merge or a release.
