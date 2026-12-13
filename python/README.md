# Corrupted Oracle Python Challenge kit

This dependency-free kit mirrors the browser’s continuous Dual_EC-style Predict game. It is a classroom model, not a conforming DRBG and not production cryptography.

Run the worked solution:

```bash
python3 run_game.py solutions/enumerate_prefixes.py --trials 10
```

Then copy `starters/predict.py` and implement `def predict(scenario) -> bytes:`. Each trial offers:

- `scenario.info(None)` once, returning two consecutive 30-byte outputs, P, the demonstration Q, the declared inverse trapdoor and the 16-bit completion count;
- `scenario.scan_prefixes(prefixes)` sixteen times, accepting consecutive 4,096-prefix chunks that cover `range(1 << 16)` and executing the independent native P-256 lift, trapdoor multiplication and second-output check.

Return exactly 30 bytes. The worked program succeeds in every eligible scenario; a uniformly random blind 30-byte return has probability 2^-240. To keep the unoptimized browser arithmetic inside the shared external deadline, both kits sample from 64 checked states whose matching high prefix lies among the first sixteen candidates. The complete 65,536-prefix enumeration is still required in sixteen chunks. This timing condition is part of the teaching distribution, not a claim about the historical DRBG.

Run the kit tests with:

```bash
python3 -m unittest discover -s tests -v
```
