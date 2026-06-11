# gpl-license-guard

An **independent**, general-purpose license-boundary inspection gate that emits a receipt — not a legal
opinion. It scans a repo (and, later, the distribution artifact) for the practical GPL/LGPL boundary surfaces
and classifies them with typed verdicts, so any project can *prove* its license posture continuously instead
of arguing it by hand. Independence is the point: the tool depends on nothing GNU and nothing from the
projects it audits — the auditor is not part of the audited.

The claim is deliberately narrow:

> At this commit, under this policy, this package contains no detected GPL/LGPL boundary violation according
> to declared machine-checkable rules.

Never "legally safe forever." Every receipt carries an explicit **non-claims** list.

## What it classifies (the buckets must NOT collapse)
- **`GnuBoundary`**: `NoGnuMaterialDetected` · `ExternalOracleOnly` (spawns `cobc` as a process) ·
  `GnuLibraryLinked` (depends on the LGPL gnucobol-rs crate / links libcob) · `GnuBinaryBundled` ·
  `GnuSourceVendored`.
- **`GateVerdict`**: `Pass` · `Warn` · `ManualReviewRequired` · `Fail` · `NotApplicable`.

"Uses cobc as an external oracle" and "vendors GnuCOBOL source into a commercial crate" must never land in the
same bucket — this tool keeps them apart.

## What it inspects (v0.1)
- the crate's declared license (deny GPL/AGPL; LGPL → manual review; permissive → allow);
- whether it declares a `gnucobol-rs` dependency or a `build.rs` native link to `cob`/`gnucobol`;
- vendored GnuCOBOL/libcob **source** in the tree;
- bundled GnuCOBOL **binaries/archives**;
- a real external `cobc` process invocation (the clean oracle posture).

## CLI
```
gpl-license-guard check   --root <repo>            # fail-closed gate (exit 1 on Fail)
gpl-license-guard receipt --root <repo> --out reports/license/receipt.json
```

Doctrine: **no commercial KOBOLD release without a gpl-license-guard receipt.**

## Verified on the real ecosystem
```
kobold-fuzz / kobold-courts   -> NoGnuMaterialDetected   Pass            (pure data-boundary forensic tools)
gpl-license-guard          -> NoGnuMaterialDetected   Pass            (no self-flag)
kobold-data-shim              -> GnuLibraryLinked         ManualReview    (links LGPL gnucobol-rs)
gnucobol-rs (commercial pol.) -> GnuSourceVendored        Fail            (vendors the oracle; correctly NOT a commercial crate)
```

Roadmap: wrap `cargo-deny` / `cargo-about` / REUSE / SPDX for the full dependency-tree license SBOM; scan the
actual `cargo package` / Docker / Lambda artifact (not just the repo); TOML policy files; workspace manifests.

## License
Apache-2.0 (see LICENSE).
