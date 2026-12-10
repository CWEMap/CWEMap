# Taxonomy inputs

Supply a frozen MITRE CWE CSV export containing `CWE-ID` and `Related Weaknesses`, or a validated JSON hierarchy. Keep the original source file immutable and record its SHA-256, retrieval date, release/version, license, and any preprocessing in `provenance.json`.

The code also supports a training-path proxy when no external taxonomy is supplied; this is explicitly marked `training_path_proxy` and must not be described as an independent official taxonomy.

## Production Option B

V4.6.1 augments the external hierarchy with missing parent-child transitions observed in training paths. It can create missing node entries and root transitions, records each addition as `training_path_augmentation`, and rejects additions that introduce cycles. This is the production behavior preserved in this package. It is not the restricted internal-edge-only policy from the earlier v0.2 package.

## Strict CWEMap pipeline profile

`cwemap_pipeline.py` uses the official frozen View-1000 CSV with an empty training-path input to the shared parser, so no training-derived taxonomy edges/nodes are added. Selected train/validation labels are checked before tuning; test labels are checked only after predictions are frozen. This strict policy is separate from production Option B above.
