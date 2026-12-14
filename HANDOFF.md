# HANDOFF: spacejanitor

Updated: 2026-12-14 from `main` at `2b618fd166a260fb5f784c2941f5a8bd7cdb6d3f`. Facts below were read from the repo and GitHub on that date; anything not found is marked unknown.

## Purpose
- Cross-platform workstation janitor (Rust core + Electron UI + AXI CLI + optional local SLM advisor) for storage, orphan work, trash, true memory footprint, and OS-blocker forensics
- Repo: adibirzu/spacejanitor (public); default branch `main`.

## Done
- Latest commit on `main`: 2026-12-07 Merge pull request #32 from adibirzu/docs/handover-2026-12-07
- Recent history:
  - 2b618fd 2026-12-07 Merge pull request #32 from adibirzu/docs/handover-2026-12-07
  - 612fd4f 2026-12-07 docs: add root HANDOVER.md (2026-12-07)
  - 9d38c2e 2026-11-29 fix(linux): bound external audit probes (#31)
  - 06366a7 2026-11-29 fix(linux): bound cache audit traversal (#30)
  - fddbc03 2026-11-27 fix(mcp): validate Windows config handles and bound TOML arrays (#29)

## Next
1. Review and land or close the 1 open PR(s) listed below.

## Branch and PR
- Base: `main` at `2b618fd166a260fb5f784c2941f5a8bd7cdb6d3f`.
- Open PRs:
  - #33 build(deps-dev): bump cross-spawn from 7.0.6 to 7.1.2 in the npm_and_yarn group across 1 directory (`dependabot/npm_and_yarn/npm_and_yarn-678b280d76`) https://github.com/adibirzu/spacejanitor/pull/33
- Open issues (up to 10):
  - none

## Resume
```sh
git clone https://github.com/adibirzu/spacejanitor.git && cd spacejanitor
npm ci
npm run test
cargo test
```
- CI workflows: ci.yml, release.yml.

## Do not repeat
- unknown: no record of failed attempts or already-green checks was found in the repo.

## Model or lane
- Follow fleet policy: the author and the reviewer come from different model families; Adi decides merges and deploys.
- Repo-specific model rules: unknown (no AGENTS.md or CLAUDE.md).

## Pointers
- Status owner: unknown.
- Other state files present: none.
- Re-check with `python3 -I tools/hl-handoff-audit.py --check --repo .` from harness-library.
