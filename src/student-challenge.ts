import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/predict.py?raw';
import solution from '../python/solutions/trapdoor_prediction.py?raw';
import { createPredictionChallenge } from './challenge/prediction-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = starter;
export const PYTHON_SOLUTION = solution;

/** The shared quick reference speaks of oracle.encrypt; this game has scenario.info() only. */
export const QUICK_REFERENCE_CALLS = 'Your function receives <code>scenario</code>. Call <code>info = scenario.info()</code> with no arguments; it returns a dict, for example <code>info["output_1"]</code> is 30 bytes. There are no other oracle methods.';
export const QUICK_REFERENCE_RETURN = 'Return exactly 30 bytes, for example <code>return block(mul(state, Q))</code>. A list of numbers or a hex text is refused.';

const exercise: StudentExercise<Uint8Array> = {
  id: 'dual-ec-next-block',
  label: 'Predict the third block',
  description: 'Rebuild the cut-off x-coordinate of block 1, use d to find the generator’s next state, check it with block 2, and compute block 3.',
  inputHint: 'Return exactly 30 bytes: the third block.',
  apiHint: 'scenario.info() takes no arguments and returns a dict: output_1 and output_2 (30 bytes each), p_x, p_y, q_x, q_y and d (32 bytes each, big-endian), missing_bits (16) and prefix_below (16).',
  metric: {
    kind: 'prediction',
    explanation: 'Each game starts this lab’s Dual_EC-style generator from a fresh random state. Success means your 30 bytes equal the hidden third block. Without d, a random answer is right with probability 2^-240.',
  },
  card: withReading('challenge', {
    construction: 'This lab’s Dual_EC-style generator on the P-256 curve, with the demo point Q = e·P. The game gives you the trapdoor d: the number with d·Q = P.',
    game: 'One round: the state s becomes x(s·P), and the block is x(s·Q) without its top 16 bits. You see blocks 1 and 2. Predict block 3.',
    budget: 'scenario.info() at most 8 times (it always returns the same values). There are no other calls. Each game has 4 seconds.',
    predict: 'How often does a program that uses d win? How often does a random 30-byte answer win? Decide before you run.',
    notes: [
      'To keep each game short, the game picks a state where the 16 missing bits of block 1 are a number below 16 (prefix_below). A real attacker tries all 65,536 values; the idea is the same.',
      'The starter gives you P-256 helpers: lift_x (a point from its x-coordinate), add, mul (k·A) and block (the 30 bytes for a point). The browser has no elliptic-curve library for Python.',
    ],
  }),
  starter: 'function predict() { return new Uint8Array(30); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: 'def predict(scenario) -> bytes: info = scenario.info() (no arguments) is a dict with output_1 and output_2 (blocks 1 and 2, 30 bytes each), p_x, p_y, q_x, q_y and d (32 bytes each, big-endian), missing_bits (16) and prefix_below (16). Return exactly 30 bytes: block 3.',
  },
  worked: {
    source: 'function predict() { return new Uint8Array(30); }',
    pythonSource: PYTHON_SOLUTION,
    title: 'Use d to jump from block 1 to the next state',
    prediction: 'It wins every game. A random answer wins with probability 2^-240.',
    explanation: 'Block 1 is the x-coordinate of a point R = s·Q without its top 16 bits. Each value of those bits that gives a point on the curve is a candidate for R. Because d·Q = P, d·R = s·(d·Q) = s·P, and the x-coordinate of s·P is the generator’s next state. Only the right candidate gives block 2 again, and one more round from that state gives block 3. Without d, the only known way from R to s·P is to compute an elliptic-curve discrete logarithm, and no known method does that on P-256 in a reasonable time. So the defence is a point Q for which nobody knows such a d, or a generator such as the lab’s HMAC-DRBG that has no such point.',
  },
  createGame: () => createPredictionChallenge(),
};

export function mountCorruptedOracleChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Predict',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write Python that uses the trapdoor d to predict the next 30-byte block of the lab’s Dual_EC-style generator.',
    intro: 'The game shows you two blocks that the generator gave out, one after the other. Each block is the x-coordinate of a curve point with its top 16 bits cut off. Whoever knows the trapdoor d can turn such a point into the generator’s next secret state. Your program does this, checks the state with the second block, and runs the generator one more round.',
    rules: 'Every game starts the generator from a fresh random state and shows you blocks 1 and 2. Block 3 stays hidden. Call scenario.info() (at most 8 times) and return exactly 30 bytes. You win when they are equal to block 3. To keep games short, the 16 missing bits of block 1 are always a number below 16. Your program has 4 seconds per game.',
    runtimeHint: 'Python runs in a separate worker on this page. The generator’s state and block 3 stay outside it: your program sees only what scenario.info() returns.',
    traceHint: 'The record of the last game shows each scenario.info() call and its reply. It never shows the generator’s state or block 3.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running: explain why block 1 leaves 65,536 possible x-coordinates, and why only about half of them belong to a point on the curve.',
        'Run the worked solution for 10 games and write down the success rate.',
        'In the worked solution, change mul(d, R)[0] to R[0], so that the program does not use d. Run it and explain the message.',
        'Explain why the generator’s blocks can pass the lab’s statistical tests and still be predictable to whoever knows d.',
      ],
      handIn: 'Your Python program, the exported experiment JSON, and two sentences: why d makes the prediction possible, and how this lab’s model differs from the complete 2012 standard.',
    },
    defaultTrials: 10,
    maxTrials: 50,
    pythonKit: { href: 'corrupted-oracle-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'corrupted-oracle-prediction-experiment.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('oracle.encrypt(m)')) item.innerHTML = QUICK_REFERENCE_CALLS;
        else if (text.includes('Return shapes')) item.innerHTML = QUICK_REFERENCE_RETURN;
      }
    },
  });
}
