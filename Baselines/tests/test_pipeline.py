from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_baselines import ROOT, write_fixture
import benchmark_protocol as protocol
import treevul
import vanilla_llm
import vulread


def fixture_manifest(data, taxonomy, output):
    train, validation, test, _, _, _ = protocol._load_protocol(data, "treevul", taxonomy)
    sets = {"train": train, "validation": validation, "test": test}
    manifest = {"dataset": "treevul", "depth": 3,
        "input_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in data.glob("*_set.json")},
        "taxonomy_csv_sha256": hashlib.sha256(taxonomy.read_bytes()).hexdigest(),
        "splits": {name: [{"key": x["commit_key"], "ground_truth": x["true_path"]} for x in rows] for name, rows in sets.items()}}
    output.write_text(json.dumps(manifest))
    return manifest


def tiny_encoder(path):
    import torch
    from transformers import BertConfig, BertModel, BertTokenizerFast
    torch.manual_seed(42)
    path.mkdir()
    vocab = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]", "file", "input", "validate", "old", "value", "removed", "added", "def", "update", "pass", "(", ")", "=", "_", "."]
    vocab_path = path / "vocab.txt"
    vocab_path.write_text("\n".join(vocab))
    tokenizer = BertTokenizerFast(vocab_file=str(vocab_path))
    tokenizer.save_pretrained(path)
    BertModel(BertConfig(vocab_size=len(tokenizer), hidden_size=16, num_hidden_layers=1,
        num_attention_heads=2, intermediate_size=32, max_position_embeddings=128)).save_pretrained(path)
    return tokenizer


class PipelineTests(unittest.TestCase):
    def test_manifest_ground_truth_order_and_checksums(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            data, taxonomy = write_fixture(base)
            manifest_path = base / "benchmark_manifest.json"
            manifest = fixture_manifest(data, taxonomy, manifest_path)
            manifest["splits"]["train"].reverse()
            manifest_path.write_text(json.dumps(manifest))
            train, _, _, _, _, stats = protocol._load_protocol(data, "treevul", taxonomy, benchmark_manifest=manifest_path)
            self.assertEqual([x["commit_key"] for x in train], [x["key"] for x in manifest["splits"]["train"]])
            self.assertEqual(stats["eligible_commits_before_run_manifest"]["train"], 3)
            file = json.loads(train[0]["input_patch"])[0]
            self.assertIn("patch_diff", file)
            self.assertIn("-old_value", file["patch_diff"])
            manifest["splits"]["test"][0]["ground_truth"] = ["CWE-1", "CWE-2", "CWE-3"]
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "ground truth mismatch"):
                protocol._load_protocol(data, "treevul", taxonomy, benchmark_manifest=manifest_path)
            manifest["input_sha256"]["test_set.json"] = "bad"
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                protocol._load_protocol(data, "treevul", taxonomy, benchmark_manifest=manifest_path)

    def test_excluded_target_sha_still_removed_from_training(self):
        with tempfile.TemporaryDirectory() as td:
            data, taxonomy = write_fixture(Path(td))
            files = {name: data / f"{name}_set.json" for name in ("train", "validation", "test")}
            rows = {name: json.loads(p.read_text()) for name,p in files.items()}
            x = dict(rows["train"][0], repo="https://github.com/example/fork", commit_id="collision")
            rows["train"].append(x)
            collision = dict(x, repo="https://github.com/example/other")
            rows["validation"].append(collision)
            rows["test"].append(collision)
            for name,p in files.items():
                p.write_text(json.dumps(rows[name]))
            train, validation, test, _, _, _ = protocol._load_protocol(data,"treevul",taxonomy)
            self.assertEqual((len(train),len(validation),len(test)),(3,1,1))
            self.assertNotIn("collision", [x["commit_sha"] for x in train])

    def test_treevul_best_beam_path(self):
        self.assertEqual(treevul._decode_best_path([(-0.1,[0,1,0])], [["CWE-1"],["CWE-2","CWE-5"],["CWE-6"]]),
                         ["CWE-1","CWE-5","CWE-6"])
        self.assertEqual(treevul._decode_best_path([], [["CWE-1"]]), [])

    def test_neural_training_and_heldout_unseen_labels(self):
        import torch
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            data,taxonomy = write_fixture(base)
            train_file = data/"train_set.json"
            train = json.loads(train_file.read_text())
            unseen = dict(train.pop(), commit_id="heldout-unseen")
            train_file.write_text(json.dumps(train))
            test_file = data/"test_set.json"
            test_file.write_text(json.dumps(json.loads(test_file.read_text())+[unseen]))
            manifest_path = base/"benchmark_manifest.json"
            fixture_manifest(data,taxonomy,manifest_path)
            encoder = base/"tiny_encoder"
            tiny_encoder(encoder)
            for method, options in (("treevul",["--codebert",str(encoder),"--max-length","32"]),
                                    ("vpfinder",["--text-model",str(encoder),"--code-model",str(encoder),"--text-max-length","24","--code-max-length","32"])):
                out = base/method
                env = dict(os.environ, OMP_NUM_THREADS="1", MKL_NUM_THREADS="1", HF_HUB_OFFLINE="1")
                result = subprocess.run([sys.executable, str(ROOT/f"{method}.py"), "--dataset","treevul",
                    "--data-dir",str(data),"--taxonomy-csv",str(taxonomy),"--benchmark-manifest",str(manifest_path),
                    "--out",str(out),"--epochs","1","--batch-size","2","--device","cpu",*options],
                    capture_output=True,text=True,env=env,timeout=120)
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                self.assertEqual(len(json.loads((out/"test_predictions.json").read_text())),2)
                self.assertTrue((out/f"{method}_best_model.pt").is_file())

    def test_vanilla_end_to_end_with_api_fixture_and_cache(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            data,taxonomy=write_fixture(base)
            target=base/"benchmark_manifest.json"
            fixture_manifest(data,taxonomy,target)
            requests=[]
            def request(**kwargs):
                requests.append(kwargs)
                return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content='{"cwe_id":"CWE-3"}'))],
                    usage=SimpleNamespace(prompt_tokens=100,completion_tokens=10,total_tokens=110))
            client=SimpleNamespace(base_url="fixture",chat=SimpleNamespace(completions=SimpleNamespace(create=request)))
            argv=["vanilla_llm.py","--dataset","treevul","--data-dir",str(data),"--taxonomy-csv",str(taxonomy),
                  "--benchmark-manifest",str(target),"--out",str(base/"vanilla"),"--shots","2"]
            with patch.object(vanilla_llm,"_client",return_value=client), patch.object(sys,"argv",argv):
                vanilla_llm.main()
                vanilla_llm.main()
            self.assertEqual(len(requests),2)
            for r in requests:
                self.assertIn("patch_diff",r["messages"][1]["content"])
            usage=json.loads((base/"vanilla"/"resource_usage.json").read_text())
            self.assertEqual(usage["test"]["cache_hits"],1)

    def test_vulread_prepare_distill_train_infer_evaluate(self):
        import numpy as np
        import torch
        from transformers import GPT2Config, GPT2LMHeadModel
        import sentence_transformers
        torch.set_num_threads(1)
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            data,taxonomy=write_fixture(base)
            manifest=base/"benchmark_manifest.json"
            fixture_manifest(data,taxonomy,manifest)
            schema=base/"classes.json"
            schema.write_text(json.dumps({"classes":[{"name":f"fixture class {i}","description":f"fixture concept {i}","keywords":[f"fixture{i}"]} for i in range(13)]}))
            class FixtureEncoder:
                def __init__(self,*args,**kwargs): pass
                def encode(self,texts,**kwargs): return np.ones((len(texts),4),dtype=np.float32)/2
            out=base/"vulread"
            parser=vulread.build_parser()
            def stage(command,*args):
                a=parser.parse_args([command,"--out",str(out),*args])
                a.func(a)
            with patch.object(sentence_transformers,"SentenceTransformer",FixtureEncoder):
                stage("prepare","--dataset","treevul","--data-dir",str(data),"--taxonomy-csv",str(taxonomy),
                      "--benchmark-manifest",str(manifest),"--abstraction-classes-json",str(schema))
            requests=[]
            def teacher_request(**kwargs):
                request=json.loads(kwargs["messages"][1]["content"])
                requests.append(request)
                if "ground_truth_cwe_for_teacher_supervision" in request:
                    cwe=request["ground_truth_cwe_for_teacher_supervision"]["id"]
                    cls=request["allowed_abstraction_classes"][0]["name"]
                    body={"reference_cwe_id":cwe,"preferred_rationale":"The patch validates an untrusted input before using its value.",
                          "summary":"input validation","entities":[{"name":"input","evidence":"input()","abstraction_classes":[cls]}]}
                else:
                    body={"alternative_cwe_id":request["alternative_target_cwe"]["id"],
                          "alternative_rationale":"The alternative rationale considers a distinct interpretation of input validation."}
                return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(body)))],
                    model="fixture",usage=SimpleNamespace(prompt_tokens=10,completion_tokens=5,total_tokens=15))
            client=SimpleNamespace(base_url="fixture",chat=SimpleNamespace(completions=SimpleNamespace(create=teacher_request)))
            with patch.object(vulread,"_deepseek_client",return_value=client):
                stage("distill","--prepared-dir",str(out/"prepared"))
            self.assertEqual(len(requests),8)
            rows=vulread._read_jsonl(out/"preference_train.jsonl")
            self.assertEqual(json.loads(rows[0]["chosen"])["cwe_id"],rows[0]["true_cwe"])
            kg=json.loads((out/"vulread_kg_augmented.json").read_text())
            self.assertEqual(kg["augmentation"]["train_commit_count"],3)
            tokenizer=tiny_encoder(base/"tokenizer")
            tokenizer.eos_token=tokenizer.sep_token
            model=GPT2LMHeadModel(GPT2Config(vocab_size=len(tokenizer),n_positions=128,n_embd=16,n_layer=1,n_head=2,pad_token_id=tokenizer.pad_token_id,eos_token_id=tokenizer.eos_token_id))
            with patch.object(vulread,"_load_qlora_model",return_value=(model,tokenizer,["fixture"])):
                stage("train","--epochs","1","--effective-batch-size","2","--max-length","128","--per-device-batch-size","1")
            self.assertTrue((out/"student_adapter").is_dir())
            with patch.object(vulread,"_load_student_for_inference",return_value=(model.eval(),tokenizer)):
                for split in ("validation","test"):
                    stage("infer","--prepared-dir",str(out/"prepared"),"--split",split,"--max-input-tokens","96","--max-new-tokens","4")
                    stage("evaluate","--split",split)
            self.assertEqual(len(json.loads((out/"test_predictions.json").read_text())),1)
            resource=json.loads((out/"resource_usage.json").read_text())
            self.assertGreater(resource["test"]["local_prompt_tokens"],0)


if __name__ == "__main__":
    unittest.main()
