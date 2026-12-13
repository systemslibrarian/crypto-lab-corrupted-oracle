import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/prediction-game.json';
import starterFile from '../../python/starters/predict.py?raw';
import solutionFile from '../../python/solutions/enumerate_prefixes.py?raw';
import { createPredictionChallenge, FAST_SCENARIO_SEEDS } from './prediction-challenge';
import { PYTHON_SOLUTION, PYTHON_STARTER } from '../student-challenge';
import { DEMO_Q, NIST_P, bigintToBytes, dualEcGenerate } from '../algorithms/dual-ec-drbg';

const fullPrefixes = (): number[] => Array.from({ length: 65_536 }, (_value, index) => index);
const asHex = (value: Uint8Array): string => Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');

async function scanAll(game: ReturnType<typeof createPredictionChallenge>): Promise<Uint8Array> {
  let prediction: unknown = null;
  for (let start = 0; start < 65_536; start += 4_096) {
    prediction = await game.oracles.scan_prefixes(fullPrefixes().slice(start, start + 4_096));
  }
  return prediction as Uint8Array;
}

describe('Corrupted Oracle next-block Predict challenger', () => {
  const platform = { nextSeed: () => BigInt(fixture.seed) };

  it('keeps browser starter and solution identical to the Python kit', () => {
    expect(PYTHON_STARTER).toBe(starterFile);
    expect(PYTHON_SOLUTION).toBe(solutionFile);
  });

  it('independently reproduces the native fixture with the authoritative TypeScript model', async () => {
    const game = createPredictionChallenge(platform);
    const info = await game.oracles.info(null) as Record<string, Uint8Array | number>;
    expect(asHex(info.output_1 as Uint8Array)).toBe(fixture.output_1_hex);
    expect(asHex(info.output_2 as Uint8Array)).toBe(fixture.output_2_hex);
    expect(asHex(info.p_x as Uint8Array)).toBe(fixture.p_x_hex);
    expect(asHex(info.p_y as Uint8Array)).toBe(fixture.p_y_hex);
    expect(asHex(info.q_x as Uint8Array)).toBe(fixture.q_x_hex);
    expect(asHex(info.q_y as Uint8Array)).toBe(fixture.q_y_hex);
    expect(asHex(bigintToBytes(DEMO_Q.x, 32))).toBe(fixture.q_x_hex);
    expect(asHex(bigintToBytes(NIST_P.x, 32))).toBe(fixture.p_x_hex);
  });

  it('accepts the complete authoritative prediction and rejects a blind block', async () => {
    const accepted = createPredictionChallenge(platform);
    await accepted.oracles.info(null);
    const prediction = await scanAll(accepted);
    expect(asHex(prediction)).toBe(fixture.next_output_hex);
    await expect(accepted.finish(accepted.parseResult(prediction))).resolves.toMatchObject({
      won: true,
      title: 'Next Dual_EC-style block predicted',
      record: { enumerated_prefixes: 65_536, returned_bytes: 30 },
    });

    const blind = createPredictionChallenge(platform);
    await expect(blind.finish(blind.parseResult(new Uint8Array(30))))
      .resolves.toMatchObject({ won: false, title: 'Prediction did not match' });
  });

  it('requires the exact full prefix list and fails closed after a refused call', async () => {
    const game = createPredictionChallenge(platform);
    await expect(game.oracles.info(1)).rejects.toThrow(/info\(None\)/);
    await expect(game.oracles.scan_prefixes(fullPrefixes().slice(0, 4_096))).rejects.toThrow(/game has ended/);

    const partial = createPredictionChallenge(platform);
    await expect(partial.oracles.scan_prefixes([0, 1, 2])).rejects.toThrow(/4,096 prefixes/);
    await expect(partial.finish(partial.parseResult(new Uint8Array(30)))).rejects.toThrow(/game has ended/);

    const outOfOrder = createPredictionChallenge(platform);
    await expect(outOfOrder.oracles.scan_prefixes(fullPrefixes().slice(1, 4_097))).rejects.toThrow(/expects prefix 0/);
  });

  it('fails closed on the wrong result type or width', () => {
    const game = createPredictionChallenge(platform);
    expect(() => game.parseResult([0, 1, 2])).toThrow(/must return bytes/);
    expect(() => game.parseResult(new Uint8Array(29))).toThrow(/exactly 30 bytes/);
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/exactly 30 bytes/);
  });

  it('pins 64 distinct fast states and independently checks their prefix condition', () => {
    expect(new Set(FAST_SCENARIO_SEEDS).size).toBe(64);
    for (const seed of FAST_SCENARIO_SEEDS) {
      const first = dualEcGenerate(seed, NIST_P, DEMO_Q);
      expect(Number(first.rPoint.x >> 240n)).toBeLessThan(16);
    }
  });
});
