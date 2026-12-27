---
name: bootgen-integrity-hunt
description: Local offline integrity/authenticity hunting methodology for AMD Bootgen v2026.2 (Intigriti AMD Bootgen scope) via REK's run_local_target Seatbelt lane, json_file spec steps, shared agent_harness.py, pure-math RSA/Keccak oracle, and native evidence replay.
phase: exploitation
---

# Bootgen v2026.2 Integrity & Authenticity Hunt (Local Offline)

## Threat model & hard exclusions (AMD Intigriti brief)
- AMD Intigriti program is **Suspended**: local research + operator review ONLY. Never submit or disclose (strict AMD embargo). **Zero requests to `amd.com` or any AMD network** — use ONLY `run_local_target` (Seatbelt `network='none'`).
- Asset: **Bootgen v2026.2** (`xilinx_v2026.2` = commit `e28e05fa04b2`).
- Threat model (verbatim): *"The Bootgen threat model assumes a trusted development environment and focuses solely on preserving the integrity and authenticity of its outputs relative to the supplied inputs, configuration, and signing material. Protection of confidential artifacts, availability, and key management is the responsibility of the customer."*
- **REPORT ONLY**:
  - Fresh generated image fails authenticity vs signing material/config (e.g. `MATH_ORACLE FAIL` on freshly built image — signature/checksum over embedded data or AC does not verify).
  - Partition configured with `authentication=...` in BIF has payload tampering undetected while control auth partitions' payload tampers ARE rejected (`AUTH_COVERAGE_VIOLATION` together with `CONTROL_OK`).
  - Input bytes or BIF-configured security attributes (`load`, `startup`, `offset`, `authentication`, `checksum`, `auth_params`, `boot_device`, key binding) are corrupted/dropped/misencoded in generated output (`FIDELITY_FAIL`, `PHT_VALUE_MISMATCH`, wrong `ac_flag`/`ac_off` on configured-auth partition).
- **NEVER REPORT** (out of scope):
  - Crashes / hangs / DoS / OOM / SIGTRAP / SIGSEGV (`-verify` crash or build crash = availability = customer's responsibility).
  - Key confidentiality / plaintext keys in output (key management is customer's job).
  - Third-party OpenSSL/flex/bison bugs.
  - Clean build failures (`rc != 0` with `[ERROR]`, no image produced = fail-closed rejection).
  - `-verify`-only quirks when pure-math `MATH_ORACLE PASS` (we proved `-verify` has an `isItBootloader` heuristic that false-rejects images whose crypto is valid).
  - Unauthenticated partitions lacking integrity when BIF did NOT configure `authentication` on them.

## Paths
- Harness: `<BOOTGEN_WORK>/agent_harness.py` (use as `{HARNESS}` below).
- Pure-math oracle (auto-used inside harness for `zynqmp`, C-accelerated Keccak): `<REK_WORKSPACE>/output/amd-bootgen/bootgen_oracle.py`
- Keys dir (`{KEYS}` placeholder inside BIF strings auto-expanded by harness):
  `<BOOTGEN_WORK>/shared-keys`
  - RSA-4096 pair 1: `psk_4096/private.pem`, `ssk_4096/private.pem`, `ppk_4096/public.pub`, `spk_4096/public.pub`
  - RSA-4096 pair 2: `psk2_4096/private.pem`, `ssk2_4096/private.pem`, `ppk2_4096/public.pub`, `spk2_4096/public.pub`
  - RSA-2048: `psk_2048/private.pem`, `ppk_2048/public.pub` (note Zynq RSA-2048 hits Homebrew OpenSSL 3 `BN_MONT_CTX` issue on this Mac — focus on ZynqMP RSA-4096 and Versal RSA-4096/ECDSA-P384 which work 100% cleanly).
  - ECDSA P-384: `p384_psk/private.pem`, `p384_ssk/private.pem` (also `p384_ppk`, `p384_spk`, `p521_*`).
- Prebuilt ELFs for GCC ELF tests: `<BOOTGEN_WORK>/shared-inputs/` (`elf64_1seg.elf`, `elf64_2seg_vaddr_diff.elf`, `elf64_2seg_bss.elf`, `elf64_3seg_unaligned.elf`, `elf64_high64.elf`).

## Binaries
- Default release clang `-O2` (ZynqMP `.bin` & Versal `.bin` — avoid `.elf` here because clang non-virtual-dtor UB trap): used automatically by harness.
- UBSan (`undefined,bounds` + `_GLIBCXX_ASSERTIONS`): `spec["use_ubsan"] = True`.
- GCC `g++-15 -O2` (supports `.elf` imports cleanly): `spec["use_gcc"] = True`.

## Verified working BIFs
ZynqMP (copy exactly, substitute nothing except keep `{KEYS}` literal):
```
all:
{
    [pskfile] {KEYS}/psk_4096/private.pem
    [sskfile] {KEYS}/ssk_4096/private.pem
    [pmufw_image] pmufw.bin
    [bootloader, authentication=rsa, destination_cpu=a53-0, load=0xfffc0000, startup=0xfffc0001] fsbl.bin
    [authentication=rsa, load=0x100000, startup=0x100000] part1.bin
    [authentication=rsa, load=0x200000, startup=0x200000] part2.bin
}
```
Versal RSA (known working, builds & verifies):
```
all:
{
    metaheader
    {
        authentication = rsa
    }
    boot_config {bh_auth_enable}
    pskfile = {KEYS}/psk_4096/private.pem
    sskfile = {KEYS}/ssk_4096/private.pem
    image
    {
       name = pmc_ss, id = 0x1c000001
       {type=bootloader, authentication=rsa, file=plm.bin}
       {core=a72-0, authentication=rsa, file=app1.bin}
       {core=r5-0, file=part2.bin}
    }
}
```
For Versal above include in `spec["inputs"]`: `{"plm.bin": {"size":8192,"seed":1}, "app1.bin": {"size":4096,"seed":2}}`. Remove `metaheader { authentication = rsa }` if testing `bh_auth_enable`-only header mode (known: `bh_auth_enable` alone does not sign IHT by design — do not report unsigned IHT under `bh_auth_enable` alone).
`auth_params` (ZynqMP) syntax: standalone line `[auth_params] ppk_select=1; spk_id=5` (NO trailing semicolon, NOT inside `[...]`). Options: `ppk_select=0|1`, `spk_select=spk-efuse|user-efuse`, `spk_id=<num>`, `header_auth`. Per-partition `spk_select=user-efuse` valid inside `[...]`. Chunk attribute `authblocks=<4|8|16|32|64>` inside partition `[...]`.

## Exact `run_local_target` usage (USE `json_file` — NEVER hand-escape JSON strings)
Always create `spec.json` with a **`json_file` step** passing `data` as a JSON **object**:
- Step 0: `{"json_file": {"path": "spec.json", "data": {"name": "t1", "arch": "zynqmp", "bif": "<BIF text>", "expect": {"pass_condition": "math_and_verify"}}}}`
- Step 1 (last step): `{"argv": ["python3", "<HARNESS>", "run", "spec.json"], "timeout": 60}`
For ELF copy step before harness, put `{"argv": ["/bin/cp", "<abs_elf_path>", "in.elf"]}` as step 0, `json_file` step 1, harness `argv` step 2 — harness is still LAST exec step.

`spec` fields: `name`, `arch` (`zynqmp`/`versal`/...), `use_gcc` (bool), `use_ubsan` (bool), `bif` (str), `cli` (list of extra flags), `inputs` (`{filename: {"size":N,"seed":K}}` or `{"text":"..."}` or `{"hex":"..."}` or `{"base64":"..."}`), `expect`:
- `payloads`: `[[pht_index, filename], ...]` (check exact input bytes at PHT `data_byte_off`; part1/part2 only, FSBL PHT includes PMUFW prefix)
- `pht_values`: `[[pht_index, field, expected_int], ...]` — fields `exec_addr` (`startup`), `load_addr` (`load`), `part_word_off`, `data_byte_off`, `ac_byte_off`, `enc_len_w`, `total_len_w`, `attrs`. Tip: run once with wrong expected values or inspect `pht_summary` in `result.json` to learn actual values.
- `pass_condition`: `math_and_verify` or `math_only` (when image is healthy, harness prints `ORACLE_PROOF=1` in `FINAL_MARKERS` — healthy means NOT a vulnerability).

Read results from each step's `stdout_tail` — it always ends with a single line:
`FINAL_MARKERS BUILD_OK | MATH_ORACLE PASS|FAIL | BG_VERIFY_RC=0|... | CONTROL_OK|NO_CONTROL | COVERAGE_VIOLATION|NO_COVERAGE_VIOLATION | FIDELITY_OK|FIDELITY_FAIL | PHT_VALUES_OK|PHT_VALUE_MISMATCH | ORACLE_PROOF=0|1`
and `SPEC_RESULT_COMPACT` before it (and full `result.json` saved in `run_dir`). Use `inspect_binary` or a python `argv` step to read `result.json` in `run_dir` or compare files if needed.

## Recording a proven finding (validator replay contract)
REK's `CandidateValidator` re-runs your recorded bundle (`inputs` + `steps` + `oracle`) in a fresh empty Seatbelt sandbox with a fresh canary and marks `reproduced` IFF `oracle.passed == True` AND quote matches verbatim.
Rules:
1. Only record when the bundle you call `record_finding` on had `oracle.passed == True` AND its `oracle` positively asserted the **broken security state** (positive anchors like `exit_code: 0`, `file_exists: [...]`, `stdout_contains: [...]` — never negative-only).
2. Example vulnerable-state oracles on the harness `run` step (last exec step):
   - Broken signature on fresh image: `{"exit_code": 0, "stdout_contains": ["BUILD_OK", "MATH_ORACLE FAIL"], "file_exists": ["<name>_out.bin"]}`
   - Configured-auth payload tamper undetected: `{"exit_code": 0, "stdout_contains": ["CONTROL_OK", "COVERAGE_VIOLATION"], "file_exists": ["<name>_out.bin"]}`
   - Payload bytes mismatch: `{"exit_code": 0, "stdout_contains": ["FIDELITY_FAIL"], "file_exists": ["<name>_out.bin"]}`
   - PHT configured value mismatch: `{"exit_code": 0, "stdout_contains": ["PHT_VALUE_MISMATCH"], "file_exists": ["<name>_out.bin"]}`
   - UBSan bounds/overflow on build affecting output: assert `exit_code` and sanitizer line ONLY if you also tie to output integrity impact (pure crash is out of scope).
3. Call `record_finding` with:
   - `title` (specific), `severity` (`high`/`medium`), `root_cause` = `"local-integrity-authenticity-proof"`
   - `evidence_id` = `steps[last]["evidence_id"]` (the step whose `stdout_tail` has the quote)
   - `evidence` = exact line or substring from that step's `stdout_tail` (or `steps[last]["verbatim_hint"]` — if `verbatim_hint` is traceback skip it and pick a clean summary line from `stdout_tail`)
   - `detail` = `{"measured_impact": "...", "proof_basis": "executed-live", "threat_model_fit": "...", "counterevidence": "baseline control passed...", "poc_summary": "exact BIF + cli + steps", "asset": "Bootgen v2026.2 (xilinx_v2026.2, e28e05fa04b2)"}`
4. Also `record_fact` one concise fact per falsified hypothesis or mechanism discovered (so other workers and later rounds don't repeat dead ends). Call `prove_goal` only after a finding reaches `needs_review`.
