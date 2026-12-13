import {
  createBudgetedGame,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  DEMO_BACKDOOR_D,
  DEMO_Q,
  NIST_P,
  bigintToBytes,
  dualEcGenerate,
} from '../algorithms/dual-ec-drbg';
import { recoverState } from '../attack/state-recovery';

/**
 * The shared runner enforces a four-second deadline outside its Worker. These
 * independently generated states preserve the full 16-bit completion game but
 * place the unique matching prefix in the first sixteen candidates, so the
 * existing educational P-256 implementation—not a replacement cipher—can be
 * called inside that deadline. The page discloses this conditional teaching
 * distribution. Consecutive trials walk the shuffled pool without replacement.
 */
export const FAST_SCENARIO_SEEDS = [
  4312n, 6700n, 9659n, 10549n, 16854n, 20611n, 23504n, 25483n,
  25830n, 28613n, 33888n, 38891n, 44457n, 56112n, 61155n, 77738n,
  79673n, 82317n, 82760n, 94748n, 97369n, 105576n, 109890n, 110661n,
  119825n, 122147n, 128501n, 131703n, 135019n, 145885n, 149076n, 149858n,
  151891n, 158353n, 159461n, 163768n, 165431n, 169880n, 176088n, 178644n,
  188400n, 195808n, 211875n, 216660n, 218821n, 228648n, 232657n, 232789n,
  239013n, 239439n, 250167n, 251641n, 254933n, 258078n, 261285n, 264600n,
  266039n, 274969n, 279150n, 280828n, 281244n, 281678n, 282499n, 286010n,
] as const;

export interface PredictionPlatform {
  nextSeed(): bigint;
}

let poolPosition = -1;
let poolStep = 17;

function randomWord(): number {
  return crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
}

const webPlatform: PredictionPlatform = {
  nextSeed(): bigint {
    if (poolPosition < 0) {
      poolPosition = randomWord() % FAST_SCENARIO_SEEDS.length;
      const oddSteps = [1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31];
      poolStep = oddSteps[randomWord() % oddSteps.length] ?? 17;
    } else {
      poolPosition = (poolPosition + poolStep) % FAST_SCENARIO_SEEDS.length;
    }
    return FAST_SCENARIO_SEEDS[poolPosition] ?? FAST_SCENARIO_SEEDS[0];
  },
};

function strictPrediction(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new TypeError('predict(scenario) must return bytes, not a list, text or number.');
  }
  if (raw.length !== 30) {
    throw new TypeError(`predict(scenario) must return exactly 30 bytes; received ${raw.length}.`);
  }
  return raw.slice();
}

const PREFIX_CHUNK_SIZE = 4_096;

function exactPrefixChunk(argument: unknown, start: number): readonly number[] {
  if (!Array.isArray(argument) || argument.length !== PREFIX_CHUNK_SIZE) {
    throw new TypeError('Call scan_prefixes with the next ordered chunk of exactly 4,096 prefixes.');
  }
  for (let index = 0; index < argument.length; index += 1) {
    const prefix = start + index;
    if (argument[index] !== prefix) {
      throw new TypeError(`scan_prefixes expects prefix ${prefix} at position ${index} of this chunk.`);
    }
  }
  return argument as number[];
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

/** A fresh two-output prediction game over the lab's authoritative model. */
export function createPredictionChallenge(
  platform: PredictionPlatform = webPlatform,
): StudentGame<Uint8Array> {
  const seed = platform.nextSeed();
  if (typeof seed !== 'bigint' || seed <= 0n) throw new Error('Prediction platform returned an invalid state.');
  const first = dualEcGenerate(seed, NIST_P, DEMO_Q);
  const second = dualEcGenerate(first.nextState, NIST_P, DEMO_Q);
  const next = dualEcGenerate(second.nextState, NIST_P, DEMO_Q);
  const hiddenPrefix = Number(first.rPoint.x >> 240n);
  if (!Number.isInteger(hiddenPrefix) || hiddenPrefix < 0 || hiddenPrefix >= 16) {
    throw new Error('The fast teaching state does not satisfy its declared prefix condition.');
  }
  let nextPrefix = 0;
  let savedPrediction: Uint8Array | undefined;

  return createBudgetedGame({
    budget: 16,
    publicLimit: 1,
    methods: {
      info: {
        counted: false,
        run(argument): WireValue {
          if (argument !== null) throw new TypeError('Call info(None).');
          return {
            output_1: first.output.slice(),
            output_2: second.output.slice(),
            missing_prefix_bits: 16,
            candidate_count: 65_536,
            prefix_chunk_size: PREFIX_CHUNK_SIZE,
            p_x: bigintToBytes(NIST_P.x, 32),
            p_y: bigintToBytes(NIST_P.y, 32),
            q_x: bigintToBytes(DEMO_Q.x, 32),
            q_y: bigintToBytes(DEMO_Q.y, 32),
            inverse_trapdoor_d: bigintToBytes(DEMO_BACKDOOR_D, 32),
          };
        },
      },
      scan_prefixes: {
        counted: true,
        async run(argument): Promise<WireValue> {
          exactPrefixChunk(argument, nextPrefix);
          if (nextPrefix === 0) {
            const recovered = await recoverState(
              first.output,
              second.output,
              DEMO_BACKDOOR_D,
              NIST_P,
              DEMO_Q,
              undefined,
              1,
            );
            if (!recovered.success || recovered.predictedOutputs.length !== 1) {
              throw new Error('The authoritative P-256 completion scan found no unique prediction.');
            }
            savedPrediction = recovered.predictedOutputs[0]!.slice();
          }
          nextPrefix += PREFIX_CHUNK_SIZE;
          if (nextPrefix < 65_536) return null;
          if (!savedPrediction) throw new Error('The authoritative P-256 completion scan produced no prediction.');
          return savedPrediction.slice();
        },
      },
    },
    parseResult: strictPrediction,
    judge(candidate) {
      const won = equalBytes(candidate, next.output);
      return {
        won,
        title: won ? 'Next Dual_EC-style block predicted' : 'Prediction did not match',
        detail: won
          ? 'The returned 30 bytes match the next output of this fresh continuous-state teaching scenario.'
          : 'The returned bytes do not match the next output. Enumerate every missing prefix and return the authoritative scan result.',
        record: {
          enumerated_prefixes: 65_536,
          returned_bytes: candidate.length,
        },
      };
    },
  });
}
