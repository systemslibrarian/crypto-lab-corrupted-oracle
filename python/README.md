# Corrupted Oracle Python Challenge kit

This kit runs the page's Challenge on your own computer, with the same rules, limits and messages.
It needs Python 3.10 or newer and nothing else. It is a classroom model, not a conforming DRBG and not
production cryptography.

## Start here

```bash
python3 run_game.py starters/predict.py
python3 run_game.py solutions/trapdoor_prediction.py --trials 20
```

Copy `starters/predict.py`, fill in the `# TODO` part, and run your copy the same way.

## The generator

This lab's Dual_EC-style generator works on the P-256 curve with two points: P (the curve's usual
generator) and the demo point Q = e·P. One round, from the state s:

1. the new state is s = x(s·P), the x-coordinate of the point s·P;
2. the block is x(s·Q) as 32 bytes, without its first 2 bytes (16 bits): 30 bytes.

The trapdoor is d = e⁻¹ mod n (n is the number of points that P generates), so d·Q = P. If you know a point R = s·Q, then d·R = s·(d·Q) = s·P,
and x(s·P) is the generator's next state. Without d, the only known way to do this step is to compute
an elliptic-curve discrete logarithm.

## The game

Write `def predict(scenario) -> bytes:`. Every game starts the generator from a fresh random state and
gives out blocks 1 and 2. Block 3 stays hidden.

- `scenario.info()` takes no arguments and returns a dict with
  - `output_1`, `output_2`: blocks 1 and 2 (30 bytes each);
  - `p_x`, `p_y`, `q_x`, `q_y`: the points P and Q (32 bytes each, big-endian);
  - `d`: the trapdoor (32 bytes, big-endian), with d·Q = P;
  - `missing_bits`: 16, the bits cut off each block;
  - `prefix_below`: 16. To keep each game short, the 16 missing bits of block 1 are always a number
    below 16. A real attacker tries all 65,536 values; the idea is the same.
- You may call `scenario.info()` at most 8 times in one game. It always returns the same values.
  There is no other method.
- Return exactly 30 bytes. You win when they are equal to block 3.
- Each game may take at most 4 seconds.

A broken rule ends the game and the whole batch as an error, never as a win or a loss: an argument to
`info`, a ninth `info` call, an answer that is not bytes (for example a list or a hex text), an answer
that is not 30 bytes long, an exception, or more than 4 seconds.

How often should the worked solution win? How often does a random 30-byte answer win? Decide before
you run. (Without d, a random answer is right with probability 2^-240.)

The starter gives you P-256 helpers: `lift_x(x)` (a point with this x-coordinate, or None), `add(A, B)`,
`mul(k, A)` (k·A) and `block(A)` (the 30 bytes for the point A). The helpers `hex`, `xor`, `blocks`,
`concat`, `equal`, `complement` and `fill` are in scope as on the page.

## What is in the kit

- `run_game.py`: plays fresh games and prints each result and the success rate with its Wilson 95%
  interval. As on the page, your program runs in a separate Python process and sees only `scenario.info()`.
- `oracle.py`: the game, an independent Python copy of the page's game.
- `starters/predict.py`: the starter (it returns 30 zero bytes and loses).
- `solutions/trapdoor_prediction.py`: the worked solution.
- `fixtures/prediction-game.json`: one pinned game that the page's tests and this kit's tests both reproduce.
- `tests/test_kit.py`: the kit's tests. Run them with

```bash
python3 -m unittest discover -s tests -v
```
