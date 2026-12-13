# Changelog

## 0.5.5 — manuscript split alignment

- Removed repository-disjointness requirements from the manuscript-aligned
  research pipeline.
- Added canonical repository URL normalization and commit-identity grouping.
- Recorded repository counts and pairwise repository overlap without treating
  repository overlap as leakage.
- Added strict checks that a canonical repository/commit identity remains in
  one partition.
- Required PrimeVul canonicalizable repository URLs and full 40-character
  hexadecimal commit SHAs.
- Added optional PrimeVul chronological-boundary verification when commit-date
  metadata is supplied.
- Kept the training partition as the exclusive PVR reference pool and added a
  separate commit-SHA guard that excludes training references found in
  validation/test and rejects validation/test SHA duplication.
- Applied the same split audit and exact split-key verification to component
  ablations.
- Updated preflight, split-inspection tools, experiment launchers, configs,
  README, source fingerprints, and package checksums.
- Preserved the V4.6.1 compatibility implementation but documented it as a
  legacy path rather than the manuscript-aligned experiment entry point.

Validation: Python compilation, shell syntax checks, and the full unit-test
suite are run as part of this release.
