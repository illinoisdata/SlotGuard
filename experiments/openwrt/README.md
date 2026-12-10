# OpenWrt diagnostic redaction

This experiment tests how SlotGuard masks explicitly declared private identifiers in router diagnostics. It compares opaque exact-token placeholders, placeholders that carry format metadata, and format-preserving SlotGuard replacements. The Rust examples are research adapters built on the public SlotGuard core. The core is unchanged.

## Replay the captured evaluation

From the repository root, use Rust/Cargo and Python 3:

```sh
bash experiments/openwrt/verify.sh
```

The verifier builds the examples with the checked-in Cargo lockfile, replays the two capture files, compares the output with the recorded tables, and totals the two blind-scored agent runs. The replay requires no OpenWrt VM, network service, provider key, or model endpoint after Cargo dependencies are available.

- `fixtures/` contains text captured from OpenWrt 24.10.5 ARM64 under QEMU with networking disabled. It combines native OpenWrt diagnostic output with seeded application messages and synthetic test identifiers. The example access key ID is a test value.
- `results/` contains the deterministic comparison tables. The initial extended capture counts raw occurrences. The follow-up counts distinct private values absent as complete tokens, public controls retained, and diagnostic clues retained.
- `agents/` contains the initial pilot and two subsequent sets of three responses per method, with prompts, outputs, assignment keys, scoring packets, and scores as applicable. The verifier aggregates recorded grades. Running new agents would be a separate experiment.

The corrected adapter reads the declared UCI fields, matches entire ASCII tokens, and keeps device identifiers out of the core substring registry. The format-metadata baseline uses the same token boundaries. It encodes character classes and separators and can include a public format prefix. The deterministic scorer decodes those classes for comparison. Both methods retained all four measured cues. The explicitly prompted, blind-scored run yielded 12/12 per method on the one shared capture.

## Capture a new local fixture

Install QEMU with ARM64 system emulation, Python 3, curl, and shasum. From the repository root:

```sh
cd experiments/openwrt/capture
curl -fL https://downloads.openwrt.org/releases/24.10.5/targets/armsr/armv8/openwrt-24.10.5-armsr-armv8-generic-initramfs-kernel.bin -o openwrt.bin
printf '%s  %s\n' 5341ec97679dde0a1e512affaf439f31a3a5f58758b50ec7e5ee006190f75c98 openwrt.bin | shasum -a 256 -c
python3 run_vm_extended.py
python3 run_vm_troubleshooting.py
```

New captures and serial logs stay in the capture directory and are ignored by Git. To extend the evaluation, define a capture command list, declare the sensitive fields and public controls, and specify the troubleshooting checks before scoring. Fixture-specific assertions in the Rust examples must match the new cases.

This is a controlled diagnostic-export test. It provides evidence about the labeled fixture and does not establish a vulnerability in stock OpenWrt, production detection rates, or comparative performance across incidents. The bundled artifacts follow the repository's Apache-2.0 license.
