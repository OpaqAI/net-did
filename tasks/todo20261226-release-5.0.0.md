# Release 5.0.0

## Context

First release from `OpaqAI/net-did`, and the first on NuGet since 4.0.0: 4.1.0 was tagged, but its push failed on an
expired API key. Ships PR #167 (NetCrypto 2.0, issue #165), PR #168 (DataProofsDotnet 3.0.0, issue #166) and PR #169
(the move to OpaqAI), plus everything in 4.1.0.

**Major**, because NetCrypto 2.0.0 removes public types and NetDid's API exposes NetCrypto types. Resolution also refuses
input that 4.x accepted (non-`z` multibase keys, EC JWK coordinates that are not full width, some did:webvh timestamps).

## Plan

- [x] PR #169 merged; expired `NUGET_API_KEY` secret deleted
- [x] Release approval in place (`moisesja`, admins can't bypass)
- [x] Version and changelog
- [ ] Verify; open the release PR; the maintainer merges it
- [ ] On nuget.org: `OpaqAI` owns the six packages, and the Trusted Publishing policy exists (maintainer)
- [ ] Tag `v5.0.0` on the merge commit; the maintainer approves the run
- [ ] Confirm all six packages at 5.0.0 on NuGet

## Verification (2026-12-26)

- Release build: 0 warnings, 0 errors. Restore: no audit warnings.
- Tests: 2,804 passed, 0 failed, 7 skipped (opt-in Docker tests). Core 844, Key 79, Peer 163, WebVh 822, Ethr 624,
  DI 28, W3C conformance 233, Ethr integration 11 (+7 skipped).
- Five samples exit 0.
- Six `.nupkg` and six `.snupkg` at 5.0.0; the links name `OpaqAI/net-did`, and the packages require each other at 5.0.0.
- The did:webvh and dependency-injection samples, built against the packed files instead of the source, both exit 0.
- Opt-in real-EVM suite (`NETDID_ETHR_INTEGRATION=1`, Anvil v1.7.1) on `623a0e8`: 18 of 18 passed, none skipped. PR #167
  changed did:ethr writes, and no run was recorded for it. The first attempt failed because `ghcr.io` answered `denied` to
  the login saved on this machine. The image is public: pulling it with a Docker config that skips the macOS keychain
  worked.
