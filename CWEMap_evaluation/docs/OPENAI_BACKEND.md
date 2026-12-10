# OpenAI annotation backend

CWEMap V4.6.1 retains its original research pipeline and the DeepSeek backend. The OpenAI backend is an additional provider for the source-grounded functional-role annotation step in PGC; it does not generate graph edges or change PVR, TCPEA, NERP, HTR, taxonomy construction, or evaluation.

## Model priority and availability

By default, `--backend openai --model auto` checks the models visible to the supplied API key through `GET /v1/models` and selects the first active model in `OPENAI_MODEL_PRIORITY`. The default priority is:

1. `o4-mini`
2. `gpt-5-mini`

The list endpoint is an account-scoped availability signal, not a guarantee that billing/project permissions or every API feature are enabled. The first real diagnostic request remains the definitive integration check. The selection is recorded in run metadata. An explicit `--model MODEL_ID` fails closed if the ID is not listed as active.

```bash
export OPENAI_API_KEY='...'
python tools/check_openai_models.py
```

For a cache-only replay, use the exact selected model ID:

```bash
export OPENAI_RESOLVED_MODEL=gpt-5-mini  # replace with the actual checker output
```

## API behavior

- Uses the OpenAI Responses API.
- Uses strict JSON Schema Structured Outputs for the `annotations` object.
- Uses bounded retries and reports incomplete/refusal/empty outputs as failures; it never silently substitutes mock annotations.
- Records input/output/total API tokens in `metrics.json`.
- Uses `store=False` on Responses API requests.
- Requires `--allow-paid-api` for live annotation generation. `--cache-only` never calls the API.

## Cache isolation

OpenAI annotations are written beneath `<annotation-cache-root>/openai/<resolved-model>/`. Their cache signatures include a distinct OpenAI cache schema, provider, model ID, and exact prompt input. DeepSeek cache signatures and the historical DeepSeek directory layout are preserved. Do not copy or relabel DeepSeek cache entries as OpenAI annotations.

## Diagnostic

Configure `DATA_DIR`, `ENCODER`, and exactly one taxonomy path (`TAXONOMY_CSV` or `TAXONOMY_JSON`), then run:

```bash
export OPENAI_API_KEY='...'
bash scripts/run_openai_diagnostic.sh
```

The default diagnostic uses 8/4/4 samples. It performs live calls and therefore requires explicit API-key setup and is billable. Review annotation validity, token use, cache hits, graph outputs, and metric recomputation before scaling up.

## Full experiment

The full script defaults to the requested 5,226/642/653 split sizes and cache-only mode:

```bash
export OPENAI_RESOLVED_MODEL='<model selected by check_openai_models.py>'
bash scripts/run_full_experiment.sh
```

For live cache completion, explicitly authorize billing:

```bash
export OPENAI_API_KEY='...'
ALLOW_PAID_API=1 bash scripts/run_full_experiment.sh
```

Use a new output directory for each provider/model/experimental configuration. Keep the frozen taxonomy, dataset partitions, CodeBERT checkpoint, seed, PVR settings, and all other research parameters unchanged when comparing providers.

## Interpretation

Provider changes alter generated role annotations and may change downstream evidence matching and predictions. Treat OpenAI and DeepSeek runs as distinct experimental conditions. Report provider/model, model availability check date, prompt/schema version, token usage, cache fingerprint, and annotation quality audit. Do not claim metric improvement until the full test split has been evaluated under the frozen protocol.

## Separate CWEMap-pipeline provider path

The sections above describe the preserved V4.6.1 production backend. The strict CWEMap pipeline uses its own `TripleExtractor` provider path for the PGC phase-aware triple-extraction prompt. It accepts exact model IDs through `cwemap_pipeline.py` with `--backend openai|deepseek|gemini`; it does not use the production engine's automatic OpenAI model selection or role-annotation cache. Its cache is isolated under `<cache-root>/<provider>/<model>/`, and live generation is authorized with `--allow-api` (or `ALLOW_API=1` in the paper run script). Do not interchange the two cache formats.
