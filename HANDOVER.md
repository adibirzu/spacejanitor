# HANDOVER.md — `adibirzu/spacejanitor`

> Verified against `origin/main` commit `9d38c2eb` (`2026-11-29`) on `2026-12-07`.
> **Standing rule:** Keep this file updated on `main` whenever a major slice merges so the next worktree immediately knows what landed and what remains.

## Station & Routing

- **Primary station:** `Adi0` (Mac Pro) — default station for all non-Oracle and general fleet tasks (`local-glm53` / configured family routing).
- Always work in fresh Orca worktrees branched from `origin/main` (`poteto-mode` + cross-family review + `no-mistakes` / secret scan); never push or merge directly to `main` without Adi's OK.

## Authoritative Files (Do Not Duplicate Facts)

| Fact | Authority | Notes |
|---|---|---|
| Exact git commit / branch history | `git log origin/main` | Authoritative code state |
| Open / in-flight PRs | GitHub PRs | Listed below at snapshot time |
| Issue tracking & priorities | Linear (`CYB` / `OCD`) & GitHub Issues | Source of truth for backlog & acceptance |

## Recently Landed on `main`

- `9d38c2eb` (2026-11-29): fix(linux): bound external audit probes (#31)
- `06366a75` (2026-11-29): fix(linux): bound cache audit traversal (#30)
- `fddbc03e` (2026-11-27): fix(mcp): validate Windows config handles and bound TOML arrays (#29)
- `a5522ad6` (2026-11-27): fix(git-proof): fail closed on uncertain LFS attributes (#28)
- `b93430b5` (2026-11-27): fix(git-proof): close issue #12 leftovers (bare repos, config allowlist, ref cap, process tree, temp HOME) (#26)
- `01489b56` (2026-11-26): feat(release): accept -rc.N tags and publish them as prereleases (#25)
- `805ff282` (2026-11-26): fix(release): desktop installer matrix passes in dry run (#24)
- `8ebb97e9` (2026-11-26): feat(linux): Linux audit, systemd/podman blockers, memory, gated remediation (supersedes #18) (#23)

## Currently Open PRs (0)

- None open as of `2026-12-07`.

## What Remains To Be Done (Open GitHub Issues: 0)

- Zero open GitHub issues as of `2026-12-07`; check Linear (`CYB`/`OCD`) and open PRs above for remaining slices/reviews.
