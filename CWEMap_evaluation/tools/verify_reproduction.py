#!/usr/bin/env python3
"""Compare two CWEMap runs at prediction and metric level."""
from __future__ import annotations
import argparse, json, math
from pathlib import Path

def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'))

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('reference_run',type=Path)
    ap.add_argument('replica_run',type=Path)
    ap.add_argument('--tolerance',type=float,default=1e-10)
    ap.add_argument('--predictions',default='test_predictions.json')
    ap.add_argument('--metrics',default='metrics.json')
    args=ap.parse_args()
    errors=[]
    for name in (args.predictions,args.metrics):
        a=args.reference_run/name; b=args.replica_run/name
        if not a.is_file() or not b.is_file():
            errors.append(f'Missing comparison artifact: {a if not a.is_file() else b}')
            continue
        left,right=load_json(a),load_json(b)
        if name==args.predictions:
            if len(left)!=len(right): errors.append(f'Prediction count differs: {len(left)} vs {len(right)}'); continue
            for i,(x,y) in enumerate(zip(left,right)):
                for key in ('key','path','status'):
                    if x.get(key)!=y.get(key): errors.append(f'Prediction row {i} differs at {key}: {x.get(key)!r} vs {y.get(key)!r}')
        else:
            left=left.get('test_metrics',left); right=right.get('test_metrics',right)
            for key in sorted(set(left)|set(right)):
                if key not in left or key not in right: errors.append(f'Metric key mismatch: {key}'); continue
                x,y=left[key],right[key]
                if isinstance(x,(int,float)) and isinstance(y,(int,float)):
                    if not math.isclose(float(x),float(y),rel_tol=0,abs_tol=args.tolerance): errors.append(f'{key}: {x} vs {y}')
                elif x!=y: errors.append(f'{key}: {x!r} vs {y!r}')
    if errors:
        print('REPRODUCTION COMPARISON FAILED')
        print('\n'.join(errors[:100]))
        return 2
    print('REPRODUCTION COMPARISON PASSED for selected prediction and metric artifacts.')
    return 0
if __name__=='__main__': raise SystemExit(main())
