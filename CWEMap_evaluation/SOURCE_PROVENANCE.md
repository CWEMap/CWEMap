# Source provenance

## Authoritative production source

The authoritative engine was materialized from the user's supplied production file `cwemap_deepseek_v46.py` (290,062 bytes). Its SHA-256 is:

```text
a7470ef74603238b815e9fb33476086cdb731c89ce2f72cf3af051f0d25f5ebd
```

The engine identifies itself with `RUN_VERSION = cwemap-deepseek-v4.6.1-option-b-integrated`. Version 0.4.0 retains this engine and adds an OpenAI provider specifically for source-grounded functional-role annotation.

## Superseded input

The prior v0.2 reproducibility archive contained a 285,274-byte V4.5-derived engine and documented restricted Option B (internal edges only between pre-existing taxonomy nodes). It is not the authoritative algorithm source for this release.

## Production Option B preserved

The package retains V4.6.1's training-path augmentation: missing transitions can add nodes and root edges, and each insertion is checked for cycles. This behavior is intentionally not replaced by the older restricted policy.

## Change boundary

The provider integration changes annotation API calls, provider/model cache namespacing, provenance, token accounting, command-line configuration, and experiment scripts. PVR, PGC graph construction, TCPEA, NERP, HTR, taxonomy parsing/augmentation, and metric calculations remain the V4.6.1 research engine. OpenAI-generated annotations are a separate experimental condition and must not be mixed with DeepSeek annotations.

## Research-pipeline experimental profile (v0.5.1)

The original `cwemap_approach.py` remains byte-for-byte preserved from the v0.5.0
archive (SHA-256 `eeedbf94903badad699fc255aea627eb7f000b8bcb58e4a720fb1009e842cba3`).
The separate `cwemap_pipeline.py` implements the uploaded paper's full PVR →
PGC → SEA (TCPEA + NERP) → HTR → confidence workflow. The standalone
`cwemap_component_ablation.py` executes W/O PVR, W/O SEA and W/O HTR as separate
runs, with PGC fixed across variants. The CWEMap pipeline uses the frozen
official View-1000 taxonomy without training-path augmentation; the preserved
production engine retains Option B. These profiles and their outputs must not be
combined. The release includes synthetic integration tests but does not claim
that the paper's reported numerical results have been regenerated.
