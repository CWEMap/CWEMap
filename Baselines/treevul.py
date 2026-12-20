import argparse, csv, hashlib, json, math, os, random, re, sys, time
from collections import Counter, defaultdict, deque
from pathlib import Path
from benchmark_protocol import _load_protocol, _make_prediction, _metrics, _save_split, _save_run_metadata, _add_protocol_args

def _decode_best_path(beam, levels):
    return [levels[d][idx] for d, idx in enumerate(beam[0][1])] if beam and len(beam[0][1]) == 3 else []

def main():
    ap=argparse.ArgumentParser(description="TreeVul hierarchical commit-level CWE baseline")
    _add_protocol_args(ap)
    ap.add_argument("--codebert", default="microsoft/codebert-base")
    ap.add_argument("--epochs", type=int, default=10)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--max-length", type=int, default=512)
    ap.add_argument("--learning-rate", type=float, default=2e-5)
    ap.add_argument("--weight-decay", type=float, default=0.01)
    ap.add_argument("--patience", type=int, default=3)
    ap.add_argument("--beam-size", type=int, default=5)
    ap.add_argument("--device", default="auto")
    a=ap.parse_args()
    if a.epochs<1 or a.batch_size<1 or a.beam_size<1 or a.patience<1: ap.error("epochs, batch-size, beam-size and patience must be positive")
    import numpy as np
    import torch
    from torch import nn
    from torch.utils.data import DataLoader
    from transformers import AutoTokenizer, AutoModel, get_linear_schedule_with_warmup
    random.seed(a.seed); np.random.seed(a.seed); torch.manual_seed(a.seed)
    if torch.cuda.is_available(): torch.cuda.manual_seed_all(a.seed)
    tr,va,te,children,path_by_leaf,split_stats=_load_protocol(a.data_dir,a.dataset,a.taxonomy_csv,a.run_config,a.benchmark_manifest)
    levels=[sorted({x["true_path"][d] for x in tr}) for d in range(3)]
    if any(not labels for labels in levels): raise ValueError("Training partition has an empty CWE hierarchy level")
    maps=[{label:i for i,label in enumerate(level)} for level in levels]
    targets={x["commit_key"]:[maps[d][x["true_path"][d]] for d in range(3)] for x in tr}
    train_children=defaultdict(list)
    for x in tr:
        p=x["true_path"]
        for d in range(1,3):
            if p[d] not in train_children[(d,p[d-1])]: train_children[(d,p[d-1])].append(p[d])
    for key in train_children: train_children[key].sort()
    tokenizer=AutoTokenizer.from_pretrained(a.codebert)
    def collate(batch, training=False):
        enc=tokenizer([x["treevul_input"] for x in batch],truncation=True,max_length=a.max_length,padding=True,return_tensors="pt")
        y=torch.tensor([targets[x["commit_key"]] for x in batch],dtype=torch.long) if training else None
        return enc["input_ids"],enc["attention_mask"],y,batch
    def loader(rows,shuffle): return DataLoader(rows,batch_size=a.batch_size,shuffle=shuffle,collate_fn=lambda batch: collate(batch, training=shuffle))
    class TreeVulNet(nn.Module):
        def __init__(self):
            super().__init__(); self.encoder=AutoModel.from_pretrained(a.codebert)
            h=self.encoder.config.hidden_size; self.dropout=nn.Dropout(.1)
            self.parent_embeddings=nn.ModuleList([nn.Embedding(len(levels[d]),h) for d in range(2)])
            self.conditioners=nn.ModuleList([nn.Sequential(nn.Linear(2*h,h),nn.Tanh(),nn.Dropout(.1)) for _ in range(2)])
            self.heads=nn.ModuleList([nn.Linear(h,len(levels[d])) for d in range(3)])
        def encode(self,ids,mask):
            z=self.encoder(input_ids=ids,attention_mask=mask).last_hidden_state
            return self.dropout((z*mask.unsqueeze(-1)).sum(1)/mask.sum(1,keepdim=True).clamp_min(1))
        def forward(self,ids,mask,parent_ids):
            x=self.encode(ids,mask); logits=[self.heads[0](x)]
            for d in range(1,3):
                p=self.parent_embeddings[d-1](parent_ids[:,d-1])
                logits.append(self.heads[d](self.conditioners[d-1](torch.cat([x,p],dim=-1))))
            return logits,x
        def child_logits(self,x,depth,parent_idx):
            p=self.parent_embeddings[depth-1](torch.tensor([parent_idx],device=x.device))
            return self.heads[depth](self.conditioners[depth-1](torch.cat([x,p],dim=-1)))[0]
    device=torch.device(("cuda" if torch.cuda.is_available() else "cpu") if a.device=="auto" else a.device)
    model=TreeVulNet().to(device); optimizer=torch.optim.AdamW(model.parameters(),lr=a.learning_rate,weight_decay=a.weight_decay)
    train_loader=loader(tr,True); total=max(1,len(train_loader)*a.epochs)
    scheduler=get_linear_schedule_with_warmup(optimizer,int(.1*total),total)
    def predict(rows):
        model.eval(); out=[]
        prediction_started = time.perf_counter()
        with torch.no_grad():
            for ids,mask,_,batch in loader(rows,False):
                ids,mask=ids.to(device),mask.to(device); started=time.perf_counter(); enc=model.encode(ids,mask); enc_elapsed=(time.perf_counter()-started)/max(1,len(batch))
                for i,ex in enumerate(batch):
                    x=enc[i:i+1]; decode_started=time.perf_counter(); logp=torch.log_softmax(model.heads[0](x)[0],dim=-1)
                    k=min(a.beam_size,logp.numel()); vals,inds=torch.topk(logp,k)
                    beam=[(float(v.item()),[int(j.item())]) for v,j in zip(vals,inds)]
                    for depth in range(1,3):
                        expanded=[]
                        for score,idxs in beam:
                            parent=levels[depth-1][idxs[-1]]
                            allowed=[maps[depth][c] for c in train_children.get((depth,parent),[]) if c in maps[depth]]
                            if not allowed: continue
                            lp=torch.log_softmax(model.child_logits(x,depth,idxs[-1]),dim=-1)
                            for child_idx in sorted(allowed,key=lambda j:(-float(lp[j].item()),j))[:a.beam_size]:
                                expanded.append((score+float(lp[child_idx].item()),idxs+[child_idx]))
                        expanded.sort(key=lambda z:(-z[0],z[1])); beam=expanded[:a.beam_size]
                        if not beam: break
                    path=_decode_best_path(beam, levels)
                    decode_seconds=time.perf_counter()-decode_started
                    out.append(_make_prediction(ex,path,children,{"method":"TreeVul-style chained hierarchical classifier",
                        "beam_log_probability":beam[0][0] if beam else None,"model_inference_seconds":enc_elapsed+decode_seconds}))
        total_elapsed = time.perf_counter() - prediction_started
        if out:
            average_elapsed = total_elapsed / len(out)
            for row in out:
                row["inference_seconds"] = average_elapsed
                row["timing_scope"] = "batch tokenization, model forward pass, and hierarchical decoding; excludes model loading"
        return out
    out_dir=Path(a.out);out_dir.mkdir(parents=True,exist_ok=True); best_path=out_dir/"treevul_best_model.pt"
    best=-1.0; bad=0; history=[]
    for epoch in range(1,a.epochs+1):
        model.train(); losses=[]
        for ids,mask,y,_ in train_loader:
            ids,mask,y=ids.to(device),mask.to(device),y.to(device)
            optimizer.zero_grad(set_to_none=True); logits,_=model(ids,mask,y[:,:2])
            loss=sum(nn.functional.cross_entropy(logits[d],y[:,d]) for d in range(3))/3
            loss.backward(); nn.utils.clip_grad_norm_(model.parameters(),1.0); optimizer.step(); scheduler.step(); losses.append(float(loss.item()))
        vp=predict(va); vm=_metrics(vp); history.append({"epoch":epoch,"train_loss":float(np.mean(losses)),"validation_macro_f1":vm["macro_f1"],"validation_weighted_f1":vm["weighted_f1"]})
        print(f"epoch={epoch} loss={history[-1]['train_loss']:.6f} val_macro_f1={vm['macro_f1']:.6f}",flush=True)
        if vm["macro_f1"]>best:
            best=vm["macro_f1"]; bad=0; torch.save({"state_dict":model.state_dict(),"levels":levels,"arguments":vars(a)},best_path)
        else:
            bad+=1
            if bad>=a.patience: break
    checkpoint=torch.load(best_path,map_location=device,weights_only=False); model.load_state_dict(checkpoint["state_dict"])
    vp=predict(va); tp=predict(te)
    cfg={"method":"TreeVul-style chained hierarchical classification + taxonomy-constrained beam search",
         "fidelity_note":"Commit-level adaptation; retains the defining hierarchical/chained and tree-aware beam-search design. Not claimed as a bit-for-bit reproduction of the original implementation.",
         "arguments":vars(a),"level_vocabularies":levels,"training_only_label_vocabulary":True,
         "taxonomy":"frozen MITRE CWE View 1000","uses_cwemap_components":False,
         "selected_by":"validation Macro F1 at depth 3"}
    _save_run_metadata(a.out,"treevul.py",cfg,split_stats); _save_split(a.out,"validation",vp); _save_split(a.out,"test",tp)
    (out_dir/"training_history.json").write_text(json.dumps(history,indent=2),encoding="utf-8")
    times = [float(row["inference_seconds"]) for row in tp]
    (out_dir/"resource_usage.json").write_text(json.dumps({"mean_end_to_end_seconds_per_patch":sum(times)/len(times),
        "median_end_to_end_seconds_per_patch":sorted(times)[len(times)//2],
        "timing_scope":"batch tokenization, model forward pass, and hierarchical decoding; excludes model loading"},indent=2),encoding="utf-8")
    print("Saved TreeVul validation/test predictions, metrics, history, and checkpoint to",out_dir)

if __name__=="__main__": main()
