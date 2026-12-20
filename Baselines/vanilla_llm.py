import argparse, csv, hashlib, json, math, os, random, re, sys, time
from collections import Counter, defaultdict, deque
from pathlib import Path
from benchmark_protocol import _CWE_RE, _load_protocol, _path_for_leaf, _make_prediction, _metrics, _save_split, _save_run_metadata, _extract_json, _client, _llm_request, _usage_summary, _add_protocol_args, _add_llm_args, _llm_cost

def main():
    ap=argparse.ArgumentParser(description="Vanilla LLM direct commit-patch CWE baseline")
    _add_protocol_args(ap);_add_llm_args(ap)
    ap.add_argument("--shots",type=int,default=0);ap.add_argument("--max-input-chars",type=int,default=None)
    ap.add_argument("--max-demo-chars",type=int,default=1800)
    a=ap.parse_args()
    if a.shots<0: ap.error("shots must be non-negative")
    if a.max_input_chars is not None and a.max_input_chars < 1: ap.error("input character limit must be positive")
    if min(a.max_demo_chars, a.max_output_tokens) < 1: ap.error("demonstration and output limits must be positive")
    tr,va,te,children,path_by_leaf,split_stats=_load_protocol(a.data_dir,a.dataset,a.taxonomy_csv,a.run_config,a.benchmark_manifest)
    client=_client(a.base_url,a.api_key_env)
    demos=[]
    if a.shots:
        rng=random.Random(a.seed);pool=list(tr);rng.shuffle(pool);seen=set()
        for ex in pool:
            if ex["true_cwe"] in seen: continue
            seen.add(ex["true_cwe"])
            demos.append({"commit_key":ex["commit_key"],"patch":ex["input_patch"][:a.max_demo_chars],"cwe":ex["true_cwe"]})
            if len(demos)>=a.shots: break
        if len(demos)<a.shots: print(f"Warning: requested {a.shots} shots but only {len(demos)} distinct training CWE classes were available",flush=True)
    def infer(rows,split):
        outputs=[]
        for ex in rows:
            patch_started = time.perf_counter()
            demo_text="\n\n".join(f"TRAINING EXAMPLE {i+1}\nPATCH INPUT:\n{d['patch']}\nGOLD TERMINAL CWE: {d['cwe']}" for i,d in enumerate(demos))
            prompt=("Predict the terminal CWE category of this already-identified security-fixing commit. "
                "This is direct classification only: do not retrieve examples, build a knowledge graph, or perform hierarchical reasoning. "
                "The patch input contains the changed file name, removed code, added code, unified diff, and available method context. "
                "Do not use explicit CVE/CWE identifiers from the patch. Return JSON only: {\"cwe_id\":\"CWE-123\"}. "
                "If the evidence is insufficient, return {\"cwe_id\":\"NO_PREDICTION\"}.\n\n"
                +("TRAINING-ONLY FEW-SHOT DEMONSTRATIONS:\n"+demo_text+"\n\n" if demo_text else "")
                +"TARGET PATCH INPUT:\n"+(ex["input_patch"] if a.max_input_chars is None else ex["input_patch"][:a.max_input_chars]))
            messages=[{"role":"system","content":"You are a software security analyst. Classify the CWE type of a security-fixing commit directly from its patch."},{"role":"user","content":prompt}]
            raw,usage,elapsed,cache_hit,original_generation=_llm_request(client,a.model,messages,a.temperature,a.max_output_tokens,a.out,split,"VanillaLLM",ex,{"shots":a.shots,"seed":a.seed,"demo_commit_keys":[d["commit_key"] for d in demos],"input_sanitization":"CWEMap core.scrub equivalent"},a.refresh_cache)
            obj=_extract_json(raw);leaf=str(obj.get("cwe_id","")).upper().strip()
            if not _CWE_RE.fullmatch(leaf): leaf=""
            path=_path_for_leaf(leaf,path_by_leaf) if leaf else []
            extra={"method":"Vanilla LLM direct terminal-CWE classification","shots":a.shots,
                "few_shot_source":"training partition only" if a.shots else "zero-shot",
                "few_shot_classes":[d["cwe"] for d in demos],"raw_response":raw,"llm_model":a.model,
                "inference_seconds":elapsed,"original_generation_seconds":original_generation,"cache_hit":cache_hit,**usage,
                "estimated_live_api_cost_usd":0.0 if cache_hit else _llm_cost(usage,a.input_price_per_million,a.output_price_per_million),
                "estimated_replayed_request_cost_usd":_llm_cost(usage,a.input_price_per_million,a.output_price_per_million)}
            if not path: extra["abstention_reason"]="malformed/unknown CWE or no unique training/frozen-taxonomy path"
            prediction = _make_prediction(ex,path,children,extra)
            prediction["api_request_seconds"] = elapsed
            prediction["inference_seconds"] = time.perf_counter() - patch_started
            prediction["timing_scope"] = "prompt preparation, API/cache request, and response parsing; excludes client initialization"
            outputs.append(prediction)
        return outputs
    cfg={"method":"Vanilla LLM direct commit-patch classification","arguments":vars(a),
        "input":"same bounded file-level before/after/patch_diff/method_context fields and identifier sanitization as CWEMap; serialized per-commit file records",
        "graph_retrieval_hierarchical_reasoning":False,"few_shot_source":"training partition only" if a.shots else "none",
        "path_mapping":"terminal CWE mapped using unique training-observed path; otherwise unique frozen-taxonomy path; ambiguous paths abstain",
        "uses_cwemap_components":False,"test_labels_in_prompt":False}
    _save_run_metadata(a.out,"vanilla_llm.py",cfg,split_stats)
    vp=infer(va,"validation");tp=infer(te,"test")
    vm=_save_split(a.out,"validation",vp);tm=_save_split(a.out,"test",tp)
    (Path(a.out)/"resource_usage.json").write_text(json.dumps({"validation":_usage_summary(vp),"test":_usage_summary(tp),
        "input_price_per_million":a.input_price_per_million,"output_price_per_million":a.output_price_per_million},indent=2),encoding="utf-8")
    print("validation",vm,"test",tm,"test_usage",_usage_summary(tp))

if __name__=="__main__": main()
