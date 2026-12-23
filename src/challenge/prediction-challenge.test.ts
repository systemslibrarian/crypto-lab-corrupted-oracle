import { describe, expect, it, vi } from 'vitest';

import fixture from '../../python/fixtures/prediction-game.json';
import starterFile from '../../python/starters/predict.py?raw';
import solutionFile from '../../python/solutions/trapdoor_prediction.py?raw';
import {
  BLOCK_BYTES,
  INFO_LIMIT,
  MISSING_BITS,
  PREFIX_BELOW,
  WIN_DETAIL,
  createPredictionChallenge,
  drawOutputPoint,
  explainLoss,
  scenarioFromOutputPoint,
  type PredictionPlatform,
} from './prediction-challenge';
import { PYTHON_SOLUTION, PYTHON_STARTER } from '../student-challenge';
import {
  DEMO_BACKDOOR_D,
  DEMO_Q,
  NIST_P,
  bigintToBytes,
  bytesToBigint,
  dualEcGenerate,
  recoverY,
  scalarMult,
  scalarMultQ,
} from '../algorithms/dual-ec-drbg';

type Info = Record<string, Uint8Array | number>;
const asHex = (value: Uint8Array): string => Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');
const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const fixturePoint = () => dualEcGenerate(BigInt(fixture.seed), NIST_P, DEMO_Q).rPoint;
const block = (x: bigint): Uint8Array => bigintToBytes(x, 32).slice(2);

/** The worked solution's steps in TypeScript, with the lab's own curve functions. */
function trapdoorPrediction(info: Info, useTrapdoor = true): Uint8Array | null {
  const seen = bytesToBigint(info.output_1 as Uint8Array);
  const d = bytesToBigint(info.d as Uint8Array);
  for (let top = 0; top < (info.prefix_below as number); top += 1) {
    const x = (BigInt(top) << 240n) | seen;
    const ys = recoverY(x);
    if (!ys) continue;
    const state = useTrapdoor ? scalarMult(d, { x, y: ys[0] }).x : x;
    if (asHex(block(scalarMultQ(state, DEMO_Q).x)) !== asHex(info.output_2 as Uint8Array)) continue;
    return dualEcGenerate(state, NIST_P, DEMO_Q).output;
  }
  return null;
}

/** 33 fixed bytes whose x-coordinate (after the game's mask) is on the curve. */
function liftingBytes(): number[] {
  for (let shift = 0; ; shift += 1) {
    const bytes = Array.from({ length: 33 }, (_value, index) => (index * 37 + 11 + shift) & 0xff);
    bytes[0] = 0;
    bytes[1]! &= 0x0f;
    if (recoverY(bytesToBigint(Uint8Array.from(bytes.slice(0, 32))))) return bytes;
  }
}

/** A curve point whose x-coordinate has this number in its top 16 bits. */
function pointWithPrefix(prefix: number): { x: bigint; y: bigint } {
  for (let low = 1n; ; low += 1n) {
    const x = (BigInt(prefix) << 240n) | low;
    const ys = recoverY(x);
    if (ys) return { x, y: ys[0] };
  }
}

/** Fixed random bytes for one draw, for tests that need to know them. */
const fixedPlatform = (bytes: number[]): PredictionPlatform => ({ randomBytes: () => Uint8Array.from(bytes) });

describe('Corrupted Oracle next-block Predict game', () => {
  it('keeps the browser starter and solution identical to the Python kit', () => {
    expect(PYTHON_STARTER).toBe(starterFile);
    expect(PYTHON_SOLUTION).toBe(solutionFile);
    expect(PYTHON_STARTER).toMatch(/^def predict\(scenario\) -> bytes:/);
    expect(PYTHON_STARTER).toContain('# TODO');
    expect(PYTHON_STARTER).not.toContain('mul(d,');
  });

  it('reproduces the pinned fixture and the real generator from its first output point', async () => {
    const scenario = scenarioFromOutputPoint(fixturePoint());
    expect(asHex(scenario.output1)).toBe(fixture.output_1_hex);
    expect(asHex(scenario.output2)).toBe(fixture.output_2_hex);
    expect(asHex(scenario.next)).toBe(fixture.next_output_hex);
    expect(scenario.hiddenPrefix).toBe(fixture.hidden_prefix);
    // The same holds for any state: the trapdoor construction gives exactly the generator's blocks.
    for (const seed of [7n, 123456789n, 2n ** 200n + 12345n]) {
      const first = dualEcGenerate(seed, NIST_P, DEMO_Q);
      const second = dualEcGenerate(first.nextState, NIST_P, DEMO_Q);
      const third = dualEcGenerate(second.nextState, NIST_P, DEMO_Q);
      const fourth = dualEcGenerate(third.nextState, NIST_P, DEMO_Q);
      const built = scenarioFromOutputPoint(first.rPoint);
      expect([built.output1, built.output2, built.next, built.after].map(asHex))
        .toEqual([first.output, second.output, third.output, fourth.output].map(asHex));
    }
    const game = createPredictionChallenge({ outputPoint: fixturePoint() });
    const info = await game.oracles.info([]) as Info;
    expect(asHex(info.p_x as Uint8Array)).toBe(fixture.p_x_hex);
    expect(asHex(info.p_y as Uint8Array)).toBe(fixture.p_y_hex);
    expect(asHex(info.q_x as Uint8Array)).toBe(fixture.q_x_hex);
    expect(asHex(info.q_y as Uint8Array)).toBe(fixture.q_y_hex);
    expect(asHex(info.d as Uint8Array)).toBe(fixture.inverse_trapdoor_d_hex);
  });

  it('info discloses exactly the public values: two blocks, P, Q, d and the two sizes', async () => {
    const game = createPredictionChallenge({ outputPoint: fixturePoint() });
    const info = await game.oracles.info([]) as Info;
    expect(Object.keys(info).sort()).toEqual(['d', 'missing_bits', 'output_1', 'output_2', 'p_x', 'p_y', 'prefix_below', 'q_x', 'q_y']);
    expect([info.missing_bits, info.prefix_below]).toEqual([MISSING_BITS, PREFIX_BELOW]);
    expect([MISSING_BITS, PREFIX_BELOW, BLOCK_BYTES, INFO_LIMIT]).toEqual([16, 16, 30, 8]);
    expect((info.output_1 as Uint8Array).length).toBe(30);
    expect((info.output_2 as Uint8Array).length).toBe(30);
    const Q = { x: bytesToBigint(info.q_x as Uint8Array), y: bytesToBigint(info.q_y as Uint8Array) };
    expect(Q).toEqual(DEMO_Q);
    expect({ x: bytesToBigint(info.p_x as Uint8Array), y: bytesToBigint(info.p_y as Uint8Array) }).toEqual(NIST_P);
    // d is the trapdoor of the demo Q: d·Q = P.
    expect(scalarMult(bytesToBigint(info.d as Uint8Array), Q)).toEqual(NIST_P);
    expect(bytesToBigint(info.d as Uint8Array)).toBe(DEMO_BACKDOOR_D);
  });

  it('judges the third block as the only win', async () => {
    const won = createPredictionChallenge({ outputPoint: fixturePoint() });
    const outcome = await won.finish(won.parseResult(fromHex(fixture.next_output_hex)));
    expect(outcome).toMatchObject({ won: true, title: 'Third block predicted', detail: WIN_DETAIL, record: { hidden_prefix: 0, matched: true } });

    const scenario = scenarioFromOutputPoint(fixturePoint());
    for (const wrong of [scenario.output1, scenario.output2, scenario.after, new Uint8Array(30)]) {
      const game = createPredictionChallenge({ outputPoint: fixturePoint() });
      await expect(game.finish(game.parseResult(wrong.slice())))
        .resolves.toMatchObject({ won: false, title: 'Prediction did not match', record: { hidden_prefix: 0, matched: false } });
    }
  });

  it('explains every losing answer in plain words', () => {
    const scenario = scenarioFromOutputPoint(fixturePoint());
    expect(explainLoss(scenario.output2, scenario)).toBe('You returned block 2, which the game showed you. Return the block that comes after it.');
    expect(explainLoss(scenario.output1, scenario)).toBe('You returned block 1, which the game showed you. Return the third block.');
    expect(explainLoss(scenario.after, scenario)).toBe('You returned the block after the third one: your program ran the generator one round too many.');
    expect(explainLoss(new Uint8Array(30), scenario)).toBe('Your 30 bytes are not the third block. Check each step: the 16 missing bits, the point on the curve, d·R, the check against block 2, and one more round.');
    expect(WIN_DETAIL).toBe('Your 30 bytes are the hidden third block. You used d to turn block 1 into the generator’s next state.');
  });

  it('refuses answers that are not bytes', () => {
    const game = createPredictionChallenge({ outputPoint: fixturePoint() });
    for (const raw of [Array.from(new Uint8Array(30)), fixture.next_output_hex, 30, null, true, { block: new Uint8Array(30) }]) {
      expect(() => game.parseResult(raw)).toThrow(/^predict\(scenario\) must return bytes \(30 of them\), not a list, text or number\.$/);
    }
  });

  it('refuses answers that are not exactly 30 bytes', () => {
    const game = createPredictionChallenge({ outputPoint: fixturePoint() });
    const right = fromHex(fixture.next_output_hex);
    expect(() => game.parseResult(right.slice(0, 29))).toThrow('predict(scenario) must return exactly 30 bytes, but it returned 29.');
    expect(() => game.parseResult(new Uint8Array([...right, 0]))).toThrow('predict(scenario) must return exactly 30 bytes, but it returned 31.');
    expect(() => game.parseResult(new Uint8Array(0))).toThrow(/returned 0\./);
    expect(game.parseResult(right)).toEqual(right);
  });

  it('info takes no arguments, and a refused call ends the game', async () => {
    for (const argument of [null, 1, [0], 'info', new Uint8Array(0)]) {
      const game = createPredictionChallenge({ outputPoint: fixturePoint() });
      await expect(game.oracles.info(argument)).rejects.toThrow('Call scenario.info() with no arguments.');
      await expect(game.oracles.info([])).rejects.toThrow(/game has ended/);
      await expect(game.finish(game.parseResult(fromHex(fixture.next_output_hex)))).rejects.toThrow(/game has ended/);
    }
  });

  it('allows at most 8 info calls in one game', async () => {
    const game = createPredictionChallenge({ outputPoint: fixturePoint() });
    for (let call = 0; call < INFO_LIMIT; call += 1) await game.oracles.info([]);
    await expect(game.oracles.info([])).rejects.toThrow('This game allows at most 8 calls to its public helper oracles.');
    await expect(game.finish(game.parseResult(fromHex(fixture.next_output_hex)))).rejects.toThrow(/game has ended/);
  });

  it('has no oracle method other than info', () => {
    const game = createPredictionChallenge({ outputPoint: fixturePoint() });
    expect(Object.keys(game.oracles)).toEqual(['info']);
  });

  it('draws a fresh output point for every game from the platform randomness', async () => {
    const firsts = new Set<string>();
    const prefixes = new Set<number>();
    for (let game = 0; game < 24; game += 1) {
      const point = drawOutputPoint();
      expect(point.x >> 240n).toBeLessThan(16n);
      expect(recoverY(point.x)).toContain(point.y);
      firsts.add(asHex(block(point.x)));
      prefixes.add(Number(point.x >> 240n));
    }
    expect(firsts.size).toBe(24);
    expect(prefixes.size).toBeGreaterThanOrEqual(4);
    // Both y values occur: the sign bit comes from the random bytes too.
    const bytes = liftingBytes();
    const even = drawOutputPoint(fixedPlatform(bytes.map((value, index) => (index === 32 ? 0 : value))));
    const odd = drawOutputPoint(fixedPlatform(bytes.map((value, index) => (index === 32 ? 1 : value))));
    expect(even.x).toBe(odd.x);
    expect(even.y).not.toBe(odd.y);
    // Two games in a row show different blocks, and the page draws them with crypto.getRandomValues.
    const spy = vi.spyOn(crypto, 'getRandomValues');
    try {
      const one = await createPredictionChallenge().oracles.info([]) as Info;
      const two = await createPredictionChallenge().oracles.info([]) as Info;
      expect(asHex(one.output_1 as Uint8Array)).not.toBe(asHex(two.output_1 as Uint8Array));
      expect(spy.mock.calls.length).toBeGreaterThanOrEqual(2);
      expect(spy.mock.calls.every(([array]) => (array as Uint8Array).length === 33)).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });

  it('keeps the hidden bits of block 1 below 16 in every game', () => {
    // The top 16 bits become a number below 16 whatever the platform gives.
    const high: PredictionPlatform = {
      randomBytes: (length) => {
        const data = crypto.getRandomValues(new Uint8Array(length));
        data[0] = 0xff;
        data[1] = 0xff;
        return data;
      },
    };
    for (let game = 0; game < 12; game += 1) expect(Number(drawOutputPoint(high).x >> 240n)).toBe(15);
    for (let game = 0; game < 12; game += 1) expect(scenarioFromOutputPoint(drawOutputPoint()).hiddenPrefix).toBeLessThan(PREFIX_BELOW);
    // A game that was handed a point whose hidden bits are 16 or more refuses to start.
    for (const prefix of [16, 255]) {
      expect(() => createPredictionChallenge({ outputPoint: pointWithPrefix(prefix) })).toThrow('The first block’s hidden bits are not below 16.');
    }
    expect(() => createPredictionChallenge({ outputPoint: pointWithPrefix(15) })).not.toThrow();
  });

  it('the trapdoor solution wins fresh games and the control without d does not', async () => {
    for (let round = 0; round < 6; round += 1) {
      const game = createPredictionChallenge();
      const info = await game.oracles.info([]) as Info;
      expect(trapdoorPrediction(info, false)).toBeNull();
      const prediction = trapdoorPrediction(info);
      expect(prediction).not.toBeNull();
      await expect(game.finish(game.parseResult(prediction))).resolves.toMatchObject({ won: true });
    }
  });
});
