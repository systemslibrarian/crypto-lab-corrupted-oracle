import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/predict.py?raw';
import solution from '../python/solutions/enumerate_prefixes.py?raw';
import { createPredictionChallenge } from './challenge/prediction-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = starter;
export const PYTHON_SOLUTION = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'dual-ec-next-block',
  label: 'Predict the next truncated block',
  description: 'Enumerate every missing high-bit prefix and use the real P-256 helper to predict the next block in the continuous teaching model.',
  inputHint: 'Return exactly 30 bytes: the next truncated output block.',
  apiHint: 'The scenario offers info(None) once and scan_prefixes(prefixes) sixteen times. Supply every integer from zero through 65,535 in ordered chunks of 4,096.',
  metric: {
    kind: 'prediction',
    explanation: 'Each trial selects a fresh state from the disclosed fast teaching distribution. Success means the returned 30 bytes equal that scenario’s next continuous-state output.',
  },
  card: withReading('challenge', {
    construction: 'The lab’s simplified Dual_EC-style P-256 output round with a declared demonstration trapdoor',
    game: 'Use two consecutive truncated outputs to identify the missing high prefix and predict the next output block.',
    budget: 'One public info call and sixteen ordered 4,096-prefix scan calls; malformed, missing or repeated chunks fail closed.',
    predict: 'The complete enumeration succeeds in every eligible teaching scenario. A uniformly random blind 30-byte return has probability two to the minus 240.',
    notes: [
      'The browser helper executes the lab’s existing P-256 lift, trapdoor multiplication and verification path; Python supplies the enumeration, not replacement curve arithmetic.',
      'To stay inside the externally enforced Worker deadline, trials sample from 64 independently checked states whose matching prefix is among the first sixteen candidates. The required sixteen chunks still enumerate all 65,536 prefixes.',
    ],
  }),
  starter: 'function predict() { return new Uint8Array(30); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: 'def predict(scenario) -> bytes calls scenario.info(None), sends sixteen ordered 4,096-prefix lists to scenario.scan_prefixes, and returns exactly 30 bytes.',
  },
  worked: {
    source: 'function predict() { return new Uint8Array(30); }',
    pythonSource: PYTHON_SOLUTION,
    title: 'Enumerate all missing prefixes',
    prediction: 'Every eligible continuous-state teaching scenario is predicted exactly.',
    explanation: 'Each observed block omits sixteen high bits of an x-coordinate. The sixteen supplied chunks exhaust those possibilities; the authoritative helper lifts curve points, applies the declared inverse trapdoor and uses the second block to keep the matching state before advancing once more.',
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
    goal: 'Write Python that predicts the next output of the lab’s continuous Dual_EC-style teaching model.',
    intro: 'The first two outputs leave a small, structured uncertainty that a trapdoor holder can resolve. Your program supplies the complete prefix search while the browser performs the same elliptic-curve operations as the main exhibit. A successful prediction shows why output that looks random can still be predictable to whoever chose the constants.',
    rules: 'Each trial selects a fresh eligible teaching state, produces two consecutive 30-byte outputs, and keeps the next output private. Call info(None) once, then call scan_prefixes sixteen times with consecutive 4,096-prefix chunks that cover zero through 65,535 in order. Return the final 30-byte reply. The conditional fast-state distribution affects running time, not the checked P-256 relation or the exact next-block equality.',
    runtimeHint: 'Python runs in an isolated Worker with an external deadline. The P-256 state and next block remain in the browser; only the declared outputs, points, inverse trapdoor and helper reply cross the bridge.',
    traceHint: 'The transcript records the public scenario and a condensed description of the full prefix list. It never stores the hidden state or next block before the submitted answer is committed.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Explain why omitting sixteen high bits leaves 65,536 candidate completions.',
        'Run the complete enumerator on several fresh eligible scenarios.',
        'Replace the answer with 30 zero bytes and compare the measured result.',
        'Explain why the same samples can pass statistical checks while a trapdoor holder predicts them.',
      ],
      handIn: 'Submit the Python source, prediction, completed run identifier, successes and interval, plus one sentence separating this continuous teaching model from the complete historical DRBG lifecycle.',
    },
    defaultTrials: 10,
    maxTrials: 50,
    pythonKit: { href: 'corrupted-oracle-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'corrupted-oracle-prediction-experiment.json',
  });
}
