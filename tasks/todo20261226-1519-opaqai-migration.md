# Move net-did from `moisesja` to `OpaqAI`

## Context

`crypto-dotnet`, `net-cid` and `dataproofs-dotnet` already live in the `OpaqAI` organization. `net-did` is the next to
move. The outcome: the same repository (history, issues, PRs, tags) at `OpaqAI/net-did`, with its metadata pointing
there, releases that no longer depend on a stored NuGet key, and the protections you chose.

Your choices: NuGet **Trusted Publishing**, and **CI rule + release approval**, both as in `dataproofs-dotnet`.

## What I checked

| Item | Finding |
|---|---|
| Can it move? | Yes. You are an admin on both sides, and `OpaqAI/net-did` is free |
| Work in progress | No open PRs; CI on `main` passed for `ce4cd70`; 7 open issues move with the repository |
| Old links afterwards | The repository, git, PR, commit, file and raw links redirect. **Old issue links return 404** (seen on all three moved repositories) |
| Published packages | 4.0.0 on NuGet links to the old address, which redirects |
| Access | `joshkrag`, the other organization owner, gets admin rights. This follows from ownership and can't be avoided |
| Today's settings | No branch rules. One secret (`NUGET_API_KEY`, expired). One unused environment, `Nuget`, with no rules |

## Steps

### 1. Transfer (GitHub, takes effect immediately)

1. Record the before state: issue, PR and discussion counts, branches, tags, environment.
2. `gh api repos/moisesja/net-did/transfer -f new_owner=OpaqAI`, then wait until `OpaqAI/net-did` answers.
3. Give the `founders` team admin, as on the other three. Its only members are you and `joshkrag`, so nobody gains access.
4. Compare with the before state. Stop and report if anything is missing.
5. Point the local `origin` at `https://github.com/OpaqAI/net-did.git`. This also covers the local worktrees.

### 2. Protections (GitHub settings)

- Ruleset `main: required CI` on the default branch: requires `build-and-test` from GitHub Actions; repository admins can
  bypass it.
- Environment `Nuget` (reused): `moisesja` is the required reviewer, admins can't bypass it, and self-review is allowed so
  that you can approve your own release.

### 3. Pull request, branch `chore/opaqai-migration`

| File | Change |
|---|---|
| `Directory.Build.props` | `PackageProjectUrl` and `RepositoryUrl` → `OpaqAI/net-did` |
| `.github/workflows/publish.yml` | Add `environment: Nuget`, `permissions` (`contents: read`, `id-token: write`) and a `NuGet/login@v1` step (`user: moisesja`) just before the push; use its short-lived key in place of the secret |
| `CONTRIBUTING.md`, `NetDidPRD.md` | New address. Both say `moisesja/netdid`, which is already a dead link; the `cd` line is fixed too |
| `README.md` | License section: "sponsored by OpaqAI", as in the other three |
| `tests/.../DidWebVhMethodTests.cs` | One issue link in a comment, which would otherwise break |
| `.claude/skills/net-did-release/SKILL.md` | Describe the approval step and Trusted Publishing |
| `CHANGELOG.md` | `[Unreleased]` entry; one old `crypto-dotnet` link |
| `tasks/todo{timestamp}.md` | This plan and its review record |

Left alone: older `tasks/` files (a historical record, though their old issue links will stop working), package IDs,
namespaces, `Authors`, and `NetDidVersion`. No library code changes.

## Verification

- `net-did-verify` gate: 0-warning Release build, all test projects (run concurrently), W3C conformance, five samples,
  diff checks.
- Pack all six packages and confirm that each `.nuspec` names `OpaqAI/net-did` for both the project and the repository.
- Review `publish.yml` for security, since it can publish packages: minimal permissions, tag-only trigger, login directly
  before the push. **It can't be tested end to end without a real release**, so the first real proof is the next one.
- Read the ruleset and environment back from GitHub, and confirm the PR's CI run satisfies the new rule.
- Confirm the old repository and git addresses redirect.
- Open the PR and stop there.

## What only you can do, before the next release

1. On nuget.org, add the `OpaqAI` organization as an owner of the six `NetDid.*` packages. Today only `moisesja` owns them.
2. From your `moisesja` nuget.org account, create a Trusted Publishing policy: package owner `OpaqAI`, repository owner
   `OpaqAI`, repository `net-did`, workflow `publish.yml`, environment `Nuget`.
3. After merging the PR, delete the expired `NUGET_API_KEY` secret, or ask me to.

Never create a new `moisesja/net-did` repository: it would end every redirect from the old address.

## If something goes wrong

The transfer can be undone by transferring the repository back to `moisesja`. The settings and the PR are separate steps
and can each be reverted on their own.

## Review (2026-12-26)

**Transfer.** Done; the repository kept its id (1173836320). Compared before and after: 91 issues (7 open), 76 pull
requests, 1 discussion, 1 release, 9 labels, 10 milestones, 105 git refs, the `Nuget` environment, the secret, the
advisory and the settings are the same. GitHub now also lists three security options that only organization repositories
have, all disabled. Old repository, git, pull request, file and raw links work; old issue links return 404.

**Protections, read back from GitHub.** Ruleset `main: required CI` (id 30581637) requires `build-and-test`, with a bypass
for repository admins. Environment `Nuget`: reviewer `moisesja`, `can_admins_bypass: false`, `prevent_self_review: false`.
Team `founders`: admin.

**Gate.** Release build 0 warnings, 0 errors. 2,804 tests passed, 0 failed, 7 skipped (opt-in Docker tests, not run), in
all eight projects. Five samples exit 0. Six `.nupkg` and six `.snupkg` packed; every project and repository link names
`OpaqAI/net-did`.

**Security review of `publish.yml`** (done inline, no separate reviewers: the change is one workflow file).

- Trigger is still `v*` tags only. Only `moisesja` and `joshkrag` can push tags.
- The OIDC permission is on the publish job only, and the key is requested right before the push.
- A changed workflow that drops `environment: Nuget` skips the approval, but its token then lacks the environment, so
  nuget.org refuses it. **This holds only if the nuget.org policy names the environment.**
- Tags that point at older commits run the older `publish.yml`, which has no approval and reads `NUGET_API_KEY`. That key
  has expired. **Do not renew it: delete the secret.**
- Organization owners can change the environment and the ruleset, so the approval holds only while those settings do.

**Not proven.** Trusted Publishing itself: it needs the nuget.org policy and a real release.
