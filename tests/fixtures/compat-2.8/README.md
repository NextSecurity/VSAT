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

Filled in from the stage 0 CI run, see below.

## Signer probe (tests/SignerProbe.Tests.ps1)

Filled in from the stage 0 CI run, see below.

## Signing this record (optional owner step)

This record can be signed by the owner with his own SSH key. It is not a release gate.

    ssh-keygen -Y sign -n vsat-baseline -f <owner key> tests/fixtures/compat-2.8/README.md

That writes `README.md.sig` next to this file. Anyone can check it with
`ssh-keygen -Y verify -n vsat-baseline -f <allowed_signers> -I <owner principal> -s README.md.sig < README.md`.
No signature is committed by the build or the tests.
