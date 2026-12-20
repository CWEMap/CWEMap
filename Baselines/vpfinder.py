import argparse, csv, hashlib, json, math, os, random, re, sys, time
from collections import Counter, defaultdict, deque
from pathlib import Path
from benchmark_protocol import _load_protocol, _path_for_leaf, _make_prediction, _metrics, _save_split, _save_run_metadata, _add_protocol_args

def main():
    ap=argparse.ArgumentParser(description="VPFinder multi-source commit-level CWE baseline")
    _add_protocol_args(ap)
    ap.add_argument("--text-model",default="bert-base-uncased")
    ap.add_argument("--code-model",default="microsoft/codebert-base")
    ap.add_argument("--epochs",type=int,default=10); ap.add_argument("--batch-size",type=int,default=8)
    ap.add_argument("--text-max-length",type=int,default=256); ap.add_argument("--code-max-length",type=int,default=512)
    ap.add_argument("--learning-rate",type=float,default=2e-5); ap.add_argument("--weight-decay",type=float,default=.01)
    ap.add_argument("--patience",type=int,default=3); ap.add_argument("--device",default="auto")
    a=ap.parse_args()
    if min(a.epochs, a.batch_size, a.patience, a.text_max_length, a.code_max_length) < 1: ap.error("training and sequence limits must be positive")
    import numpy as np, torch
    from torch import nn
    from torch.utils.data import DataLoader
    from transformers import AutoTokenizer,AutoModel,get_linear_schedule_with_warmup
    random.seed(a.seed); np.random.seed(a.seed); torch.manual_seed(a.seed)
    if torch.cuda.is_available(): torch.cuda.manual_seed_all(a.seed)
    tr,va,te,children,path_by_leaf,split_stats=_load_protocol(a.data_dir,a.dataset,a.taxonomy_csv,a.run_config,a.benchmark_manifest)
    labels=sorted({x["true_cwe"] for x in tr})
    if len(labels)<2: raise ValueError("VPFinder requires at least two terminal CWE classes in training")
    label_to_idx={x:i for i,x in enumerate(labels)}
    text_tok=AutoTokenizer.from_pretrained(a.text_model); code_tok=AutoTokenizer.from_pretrained(a.code_model)
    def sources(x):
        return (x["vulnerability_description"] or "[MISSING_DESCRIPTION]",
                x["commit_message"] or "[MISSING_COMMIT_MESSAGE]",
                x["removed_code"] or "[MISSING_REMOVED_CODE]",
                x["added_code"] or "[MISSING_ADDED_CODE]")
    def collate(batch, training=False):
        s=[sources(x) for x in batch]
        desc=text_tok([z[0] for z in s],truncation=True,max_length=a.text_max_length,padding=True,return_tensors="pt")
        msg=text_tok([z[1] for z in s],truncation=True,max_length=a.text_max_length,padding=True,return_tensors="pt")
        rem=code_tok([z[2] for z in s],truncation=True,max_length=a.code_max_length,padding=True,return_tensors="pt")
        add=code_tok([z[3] for z in s],truncation=True,max_length=a.code_max_length,padding=True,return_tensors="pt")
        y=torch.tensor([label_to_idx[x["true_cwe"]] for x in batch],dtype=torch.long) if training else None
        return desc,msg,rem,add,y,batch
    def loader(rows,shuffle): return DataLoader(rows,batch_size=a.batch_size,shuffle=shuffle,collate_fn=lambda batch: collate(batch, training=shuffle))
    class VPFinderNet(nn.Module):
        def __init__(self):
            super().__init__(); self.text_encoder=AutoModel.from_pretrained(a.text_model); self.code_encoder=AutoModel.from_pretrained(a.code_model)
            h=self.code_encoder.config.hidden_size; ht=self.text_encoder.config.hidden_size
            self.text_proj=nn.Identity() if ht==h else nn.Linear(ht,h)
            self.code_proj=nn.Identity()
            heads=8 if h%8==0 else (4 if h%4==0 else 1)
            self.text_to_code=nn.MultiheadAttention(h,heads,dropout=.1,batch_first=True)
            self.code_to_text=nn.MultiheadAttention(h,heads,dropout=.1,batch_first=True)
            self.text_norm=nn.LayerNorm(h); self.code_norm=nn.LayerNorm(h)
            self.classifier=nn.Sequential(nn.Linear(4*h,h),nn.GELU(),nn.Dropout(.2),nn.Linear(h,256),nn.GELU(),nn.Dropout(.2),nn.Linear(256,len(labels)))
        @staticmethod
        def masked_mean(x,mask):
            m=mask.unsqueeze(-1).to(x.dtype); return (x*m).sum(1)/m.sum(1).clamp_min(1)
        def forward(self,desc,msg,rem,add):
            d=self.text_proj(self.text_encoder(input_ids=desc["input_ids"],attention_mask=desc["attention_mask"]).last_hidden_state)
            m=self.text_proj(self.text_encoder(input_ids=msg["input_ids"],attention_mask=msg["attention_mask"]).last_hidden_state)
            r=self.code_proj(self.code_encoder(input_ids=rem["input_ids"],attention_mask=rem["attention_mask"]).last_hidden_state)
            a=self.code_proj(self.code_encoder(input_ids=add["input_ids"],attention_mask=add["attention_mask"]).last_hidden_state)
            text=torch.cat([d,m],dim=1); tm=torch.cat([desc["attention_mask"],msg["attention_mask"]],dim=1)
            code=torch.cat([r,a],dim=1); cm=torch.cat([rem["attention_mask"],add["attention_mask"]],dim=1)
            t_cross,_=self.text_to_code(text,code,code,key_padding_mask=(cm==0),need_weights=False)
            c_cross,_=self.code_to_text(code,text,text,key_padding_mask=(tm==0),need_weights=False)
            tp=self.masked_mean(self.text_norm(text+t_cross),tm); cp=self.masked_mean(self.code_norm(code+c_cross),cm)
            fused=torch.cat([tp,cp,torch.abs(tp-cp),tp*cp],dim=-1)
            return self.classifier(fused)
    device=torch.device(("cuda" if torch.cuda.is_available() else "cpu") if a.device=="auto" else a.device)
    model=VPFinderNet().to(device); optimizer=torch.optim.AdamW(model.parameters(),lr=a.learning_rate,weight_decay=a.weight_decay)
    train_loader=loader(tr,True); scheduler=get_linear_schedule_with_warmup(optimizer,int(.1*max(1,len(train_loader)*a.epochs)),max(1,len(train_loader)*a.epochs))
    def predict(rows):
        model.eval(); out=[]
        prediction_started = time.perf_counter()
        with torch.no_grad():
            for desc,msg,rem,add,_,batch in loader(rows,False):
                moved=[]
                for pack in (desc,msg,rem,add): moved.append({k:v.to(device) for k,v in pack.items()})
                started=time.perf_counter(); logits=model(*moved); elapsed=(time.perf_counter()-started)/max(1,len(batch))
                for ex,idx in zip(batch,logits.argmax(-1).tolist()):
                    leaf=labels[int(idx)]; path=_path_for_leaf(leaf,path_by_leaf)
                    out.append(_make_prediction(ex,path,children,{"method":"VPFinder-style four-source multi-head attention fusion",
                        "predicted_leaf":leaf,"model_inference_seconds":elapsed,
                        "source_presence":{"vulnerability_description":bool(ex["vulnerability_description"]),
                            "commit_message":bool(ex["commit_message"]),"removed_code":bool(ex["removed_code"]),"added_code":bool(ex["added_code"])}}))
        total_elapsed = time.perf_counter() - prediction_started
        if out:
            average_elapsed = total_elapsed / len(out)
            for row in out:
                row["inference_seconds"] = average_elapsed
                row["timing_scope"] = "batch tokenization, multi-source encoder forward pass, and classification; excludes model loading"
        return out
    out_dir=Path(a.out);out_dir.mkdir(parents=True,exist_ok=True); best_path=out_dir/"vpfinder_best_model.pt"
    best=-1.0;bad=0;history=[]
    for epoch in range(1,a.epochs+1):
        model.train(); losses=[]
        for desc,msg,rem,add,y,_ in train_loader:
            packs=[{k:v.to(device) for k,v in p.items()} for p in (desc,msg,rem,add)]; y=y.to(device)
            optimizer.zero_grad(set_to_none=True); logits=model(*packs); loss=nn.functional.cross_entropy(logits,y)
            loss.backward();nn.utils.clip_grad_norm_(model.parameters(),1.0);optimizer.step();scheduler.step();losses.append(float(loss.item()))
        vp=predict(va); vm=_metrics(vp); history.append({"epoch":epoch,"train_loss":float(np.mean(losses)),"validation_macro_f1":vm["macro_f1"],"validation_weighted_f1":vm["weighted_f1"]})
        print(f"epoch={epoch} loss={history[-1]['train_loss']:.6f} val_macro_f1={vm['macro_f1']:.6f}",flush=True)
        if vm["macro_f1"]>best: best=vm["macro_f1"];bad=0;torch.save({"state_dict":model.state_dict(),"labels":labels},best_path)
        else:
            bad+=1
            if bad>=a.patience: break
    model.load_state_dict(torch.load(best_path,map_location=device,weights_only=False)["state_dict"])
    vp=predict(va);tp=predict(te)
    coverage={key:sum(bool(x[key]) for x in tr)/len(tr) for key in ("vulnerability_description","commit_message","removed_code","added_code")}
    cfg={"method":"VPFinder-style multi-source vulnerability-type classification",
         "fidelity_note":"Commit-level adaptation of VPFinder's text/code multi-source fusion and multi-head attention. The binary vulnerability-identification gate is omitted because the CWEMap benchmark evaluates already-identified security-fix targets.",
         "arguments":vars(a),"text_encoder":a.text_model,"code_encoder":a.code_model,
         "source_coverage_training":coverage,"class_vocabulary_source":"training partition only",
         "taxonomy":"frozen MITRE CWE View 1000","uses_cwemap_components":False,
         "selected_by":"validation Macro F1 at depth 3"}
    _save_run_metadata(a.out,"vpfinder.py",cfg,split_stats);_save_split(a.out,"validation",vp);_save_split(a.out,"test",tp)
    (out_dir/"training_history.json").write_text(json.dumps(history,indent=2),encoding="utf-8")
    times = [float(row["inference_seconds"]) for row in tp]
    (out_dir/"resource_usage.json").write_text(json.dumps({"mean_end_to_end_seconds_per_patch":sum(times)/len(times),
        "median_end_to_end_seconds_per_patch":sorted(times)[len(times)//2],
        "timing_scope":"batch tokenization, multi-source encoder forward pass, and classification; excludes model loading"},indent=2),encoding="utf-8")
    print("Saved VPFinder validation/test predictions, metrics, history, and checkpoint to",out_dir)

if __name__=="__main__": main()
