# Dataset and split protocol

The CWEMap pipeline reads `train_set.json`, `validation_set.json` and `test_set.json` from `--data-dir`. Inputs must use the canonical commit-level schema (`repo`, `commit_id`, changed-file data such as `REM_DIFF`/`ADD_DIFF`, optional `method_context`, and a valid `path_list`).

The CWEMap pipeline runner checks project-disjointness on the complete raw split files and selected commits. It removes validation/test commit SHAs from the training retrieval corpus and fails if validation/test SHAs overlap or one SHA maps to multiple repositories within a split. Selected ordered keys, raw input checksums, sizes and filtering audits are saved in the run directory.

Default TreeVul commit counts are 5,233 train / 654 validation / 654 test. For PrimeVul, use 5,574 / 699 / 695 vulnerable commits with valid CWE paths. PrimeVul benign records are not CWE-path prediction targets. The model receives label-stripped test query objects; test labels are attached only after test predictions have been produced for evaluation.

The preserved V4.6.1 production engine has its own sampling and manifest behavior. Do not mix production-engine and CWEMap-pipeline samples, caches or outputs.

Keep private or redistribution-restricted dataset files outside the repository. Preserve split-file SHA-256 values, ordered selected keys, seed, sizes, preprocessing version, project audit, commit-SHA audit and any exclusions for every run.
