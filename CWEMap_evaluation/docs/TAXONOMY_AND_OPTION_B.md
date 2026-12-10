# Taxonomy policies and production Option B

This package intentionally maintains two separate taxonomy policies.

## CWEMap pipeline: frozen official View-1000 hierarchy

`cwemap_pipeline.py` instantiates the preserved CSV parser with an empty training-path list. It therefore uses only the supplied official MITRE CWE View-1000 hierarchy and performs **no training-path augmentation**. The selected train, validation and test labels are checked against this hierarchy. Invalid paths fail closed; the engine does not silently add missing edges or nodes.

Run artifacts include:

- `taxonomy_frozen_children.json`
- `taxonomy_provenance.json`
- `taxonomy_path_validation.json`

The taxonomy CSV checksum and frozen hierarchy checksum are recorded in the run configuration and manifest.

## Preserved production engine: V4.6.1 Option B

The original `cwemap_approach.py` retains V4.6.1 Option B. When supplied a CSV and training patches, it can add missing parent-child transitions from training paths, including root transitions and missing nodes, while rejecting cycle-forming additions. It records augmentation provenance.

This behavior is preserved for the production engine only. It is not used by the strict CWEMap pipeline profile. Never combine results produced under these two policies.
