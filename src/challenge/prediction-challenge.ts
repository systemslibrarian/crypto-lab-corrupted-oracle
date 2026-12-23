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
  bytesToBigint,
  dualEcGenerate,
  recoverY,
  scalarMult,
  scalarMultQ,
  type ECPoint,
} from '../algorithms/dual-ec-drbg';

/** One block of the model: an x-coordinate without its top 16 bits. */
export const BLOCK_BYTES = 30;
/** The bits that the generator cuts off each x-coordinate. */
export const MISSING_BITS = 16;
/**
 * Every game picks a state whose first block has its 16 missing bits below this
 * number, so a program finds the right value within 16 tries and stays far
 * inside the four-second limit. The page and the kit say so.
 */
export const PREFIX_BELOW = 16;
/** scenario.info() may be called this many times in one game. */
export const INFO_LIMIT = 8;

export interface PredictionPlatform {
  randomBytes(length: number): Uint8Array;
}

const webPlatform: PredictionPlatform = {
  randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
};

/** Three blocks in a row of the model, and the block after them. */
export interface PredictionScenario {
  readonly output1: Uint8Array;
  readonly output2: Uint8Array;
  readonly next: Uint8Array;
  readonly after: Uint8Array;
  readonly hiddenPrefix: number;
}

/** The model's own truncation (see dualEcGenerate): drop the top two bytes. */
const truncated = (x: bigint): Uint8Array => bigintToBytes(x, 32).slice(2);

/**
 * The scenario whose first block comes from the output point R1 = s1·Q.
 * The state after it is s2 = x(s1·P) = x(d·R1), because d·Q = P. Blocks 2 and 3
 * are then exactly what dualEcGenerate gives from that state (a unit test
 * checks this against real generator runs).
 */
export function scenarioFromOutputPoint(r1: ECPoint): PredictionScenario {
  const s2 = scalarMult(DEMO_BACKDOOR_D, r1).x;
  const third = dualEcGenerate(s2, NIST_P, DEMO_Q);
  const fourth = dualEcGenerate(third.nextState, NIST_P, DEMO_Q);
  return {
    output1: truncated(r1.x),
    output2: truncated(scalarMultQ(s2, DEMO_Q).x),
    next: third.output,
    after: fourth.output,
    hiddenPrefix: Number(r1.x >> 240n),
  };
}

/**
 * A fresh random output point R1 whose 16 hidden bits are below 16: an
 * x-coordinate from crypto randomness, kept only when it is on the curve, and a
 * random choice between its two y values. Each try succeeds about half the time.
 */
export function drawOutputPoint(platform: PredictionPlatform = webPlatform): ECPoint {
  for (let attempt = 0; attempt < 256; attempt += 1) {
    const data = platform.randomBytes(33);
    data[0] = 0;
    data[1] &= 0x0f;
    const x = bytesToBigint(data.slice(0, 32));
    const ys = recoverY(x);
    if (ys) return { x, y: ys[data[32]! & 1]! };
  }
  throw new Error('No random x-coordinate was on the curve in 256 tries.');
}

function readPrediction(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new TypeError('predict(scenario) must return bytes (30 of them), not a list, text or number.');
  }
  if (raw.length !== BLOCK_BYTES) {
    throw new TypeError(`predict(scenario) must return exactly 30 bytes, but it returned ${raw.length}.`);
  }
  return Uint8Array.from(raw);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

export const WIN_DETAIL = 'Your 30 bytes are the hidden third block. You used d to turn block 1 into the generator’s next state.';

/** Why an answer of the right shape lost, in plain words. */
export function explainLoss(candidate: Uint8Array, scenario: PredictionScenario): string {
  if (equalBytes(candidate, scenario.output2)) return 'You returned block 2, which the game showed you. Return the block that comes after it.';
  if (equalBytes(candidate, scenario.output1)) return 'You returned block 1, which the game showed you. Return the third block.';
  if (equalBytes(candidate, scenario.after)) return 'You returned the block after the third one: your program ran the generator one round too many.';
  return 'Your 30 bytes are not the third block. Check each step: the 16 missing bits, the point on the curve, d·R, the check against block 2, and one more round.';
}

export interface PredictionOptions {
  readonly platform?: PredictionPlatform;
  /** Tests only: start from this output point instead of a random one. */
  readonly outputPoint?: ECPoint;
}

/** A fresh prediction game over the lab's Dual_EC-style model. */
export function createPredictionChallenge(options: PredictionOptions = {}): StudentGame<Uint8Array> {
  const scenario = scenarioFromOutputPoint(options.outputPoint ?? drawOutputPoint(options.platform));
  if (!Number.isInteger(scenario.hiddenPrefix) || scenario.hiddenPrefix < 0 || scenario.hiddenPrefix >= PREFIX_BELOW) {
    throw new Error('The first block’s hidden bits are not below 16.');
  }

  return createBudgetedGame({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument): WireValue {
          if (!Array.isArray(argument) || argument.length !== 0) {
            throw new TypeError('Call scenario.info() with no arguments.');
          }
          return {
            output_1: scenario.output1.slice(),
            output_2: scenario.output2.slice(),
            p_x: bigintToBytes(NIST_P.x, 32),
            p_y: bigintToBytes(NIST_P.y, 32),
            q_x: bigintToBytes(DEMO_Q.x, 32),
            q_y: bigintToBytes(DEMO_Q.y, 32),
            d: bigintToBytes(DEMO_BACKDOOR_D, 32),
            missing_bits: MISSING_BITS,
            prefix_below: PREFIX_BELOW,
          };
        },
      },
    },
    parseResult: readPrediction,
    judge(candidate) {
      const won = equalBytes(candidate, scenario.next);
      return {
        won,
        title: won ? 'Third block predicted' : 'Prediction did not match',
        detail: won ? WIN_DETAIL : explainLoss(candidate, scenario),
        record: {
          hidden_prefix: scenario.hiddenPrefix,
          matched: won,
        },
      };
    },
  });
}
