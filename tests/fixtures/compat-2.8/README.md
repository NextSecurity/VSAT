# VSAT 2.8.0 compatibility fixture (stage 0 baseline)

Frozen output of the released VSAT 2.8.0. Never regenerate it from newer code: it is the oracle
that `tests/Compat.Tests.ps1` replays to prove a newer reader still accepts a 2.8 package and
reproduces its findings.

## How it was made

- Tag: `v2.8.0`, commit `6a0f7c3990fda1d8ccb6ddef1087c16db63af8fe`
- Command, run from a worktree of the tag:
  `pwsh -NoProfile -File vsat.ps1 -Demo -Cli -NoBrowser -OutputPath /tmp/vsat-demo-2.8.0`
- Runner: macOS, PowerShell 7.5.2. Exit code 1 (the synthetic lab has findings).
- Files copied from the output folder: `assessment.vsat.zip`, `manifest.json` (on-disk copy,
  with the receipt), `results.json`. `receipt.txt` holds the receipt code the run printed.
- assessment.vsat.zip sha256: `4caf1d95e74543e57616058b8a4d89a0a20222032a9a2f5c5fcf07dc7a8ff5cc`
- Receipt: `VSAT-9JQH-V5F7-8N1Y-AXGP`

## Inventory at 2.8.0 (master 9636ea5)

- Rules: 202, of which 201 carry an `attack` block.
- Edge technique mappings (`data/attack/edge-techniques.json`): 15.
- Rule-count pins in tests (`grep -rn "201\|ruleCount" tests/*.ps1 tests/js`): none. The hits
  are unrelated numbers (Attack.Tests.ps1:48 text, Changes.Tests.ps1:199 `vm-201`,
  Progress.Tests.ps1:59,61 item counts). Progress.Tests.ps1:323 reads the rule count from the
  rule pack, so it follows a new rule on its own.

## Version matrix (CI)

Stage 0 CI run: https://github.com/NextSecurity/VSAT/actions/runs/50148615007 (commit 15d3581), all jobs green.

| Job | Runner image | PowerShell | Pester result |
|---|---|---|---|
| Build and test (ubuntu-latest) | ubuntu-26.04 20261129.15.1 | Core 7.6.10 | 750 passed, 1 skipped |
| Build and test (windows-latest) | windows-2025-vs2026 20261213.340.1 | Core 7.6.11 | 750 passed, 1 skipped |
| Test on Windows PowerShell 5.1 | windows-2025-vs2026 20261213.340.1 | Desktop 5.1.26100.34029, .NET Framework 4.8.9366.0 | 745 passed, 6 skipped |
| Integration (vcsim API default, 8.0.3.0, 9.0.0.0) | ubuntu-latest | Core | passed |

## Signer probe (tests/SignerProbe.Tests.ps1)

Every sub-command passed on every job, through the Process-class pattern (hand-quoted
Arguments string, message on StandardInput.BaseStream), with the ssh-keygen found on PATH.
No fallback path was needed.

| Job | ssh-keygen | sign | verify | tamper rejected | wrong namespace rejected | find-principals | check-novalidate | -Overify-time vs valid-before | P-256 sign + verify |
|---|---|---|---|---|---|---|---|---|---|
| ubuntu-latest | /usr/bin/ssh-keygen, OpenSSH_10.2p1 | pass | pass | pass | pass | pass | pass | pass | pass |
| windows-latest (pwsh) | C:\Windows\System32\OpenSSH\ssh-keygen.exe, OpenSSH_9.5p2 for Windows | pass | pass | pass | pass | pass | pass | pass | pass |
| Windows PowerShell 5.1 | C:\Windows\System32\OpenSSH\ssh-keygen.exe, OpenSSH_9.5p2 for Windows | pass | pass | pass | pass | pass | pass | pass | pass |
| local macOS (pwsh 7.5.2) | /usr/bin/ssh-keygen, OpenSSH_10.5p1 | pass | pass | pass | pass | pass | pass | pass | pass |

Note for Task 13: `valid-before`/`valid-after` dates in allowed_signers without a `Z` suffix are
local time, while `-Overify-time=...Z` is UTC (seen on macOS: verify time 23:59:59Z was compared
as 01:59:59 local against a local-midnight `valid-before`). Write allowed_signers dates with `Z`.

## Signing this record (optional owner step)

This record can be signed by the owner with his own SSH key. It is not a release gate.

    ssh-keygen -Y sign -n vsat-baseline -f <owner key> tests/fixtures/compat-2.8/README.md

That writes `README.md.sig` next to this file. Anyone can check it with
`ssh-keygen -Y verify -n vsat-baseline -f <allowed_signers> -I <owner principal> -s README.md.sig < README.md`.
No signature is committed by the build or the tests.
