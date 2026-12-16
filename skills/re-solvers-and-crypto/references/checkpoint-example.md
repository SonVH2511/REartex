# 4B. Auto-Promoted Solver Runs & Atomic Checkpoints

```python
import json, os, random, sys
from pathlib import Path

def sample_sum(path, stop, seed=11):
    """Sum the first stop draws, saving after each batch and at completion."""
    spec = ["sum-v1", sys.implementation.cache_tag, seed, 100]
    rng = random.Random(seed)
    cursor, total = 0, 0
    if path.exists():
        state = json.loads(path.read_text(encoding="utf-8"))
        if state["spec"] != spec:
            raise ValueError("Incompatible checkpoint")
        cursor, total = state["cursor"], state["total"]
        version, words, spare = state["rng"]
        rng.setstate((version, tuple(words), spare))
    if not 0 <= cursor <= stop:
        raise ValueError("Cursor outside the requested range")
    while cursor < stop:
        end = min(cursor + 10, stop)
        total += sum(rng.randrange(100) for _ in range(cursor, end))
        cursor = end
        state = dict(spec=spec, cursor=cursor, total=total, rng=rng.getstate())
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        tmp.replace(path)
    return total

print(sample_sum(Path(os.environ["ARTEX_CHECKPOINT_FILE"]), 30))
```
