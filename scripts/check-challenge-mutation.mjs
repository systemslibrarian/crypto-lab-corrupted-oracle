/** Deliberate mistakes in the Challenge game. Each mutant must build, change the
 * production artifact and make its named owner test fail; afterwards the exact
 * clean source and artifact are restored. Everything runs in an isolated copy. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'corrupted-oracle-challenge-mutation-'));
export const sourceFile = 'src/challenge/prediction-challenge.ts';
const testFile = 'src/challenge/prediction-challenge.test.ts';

export const mutations = [
  {
    name: 'win rule inverted',
    owner: 'judges the third block as the only win',
    before: 'const won = equalBytes(candidate, scenario.next);',
    after: 'const won = !equalBytes(candidate, scenario.next);',
  },
  {
    name: 'answers that are not bytes accepted',
    owner: 'refuses answers that are not bytes',
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) {',
  },
  {
    name: 'short answers accepted',
    owner: 'refuses answers that are not exactly 30 bytes',
    before: 'if (raw.length !== BLOCK_BYTES) {',
    after: 'if (raw.length > BLOCK_BYTES) {',
  },
  {
    name: 'info accepts an argument',
    owner: 'info takes no arguments, and a refused call ends the game',
    before: 'if (!Array.isArray(argument) || argument.length !== 0) {',
    after: 'if (!Array.isArray(argument)) {',
  },
  {
    name: 'a ninth info call allowed',
    owner: 'allows at most 8 info calls in one game',
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,',
  },
  {
    name: 'info discloses a wrong d',
    owner: 'info discloses exactly the public values: two blocks, P, Q, d and the two sizes',
    before: 'd: bigintToBytes(DEMO_BACKDOOR_D, 32),',
    after: 'd: bigintToBytes(DEMO_BACKDOOR_D + 1n, 32),',
  },
  {
    name: 'info leaks the third block',
    owner: 'info discloses exactly the public values: two blocks, P, Q, d and the two sizes',
    before: 'missing_bits: MISSING_BITS,',
    after: 'missing_bits: MISSING_BITS, next_block: scenario.next.slice(),',
  },
  {
    name: 'the same output point in every game',
    owner: 'draws a fresh output point for every game from the platform randomness',
    before: 'const data = platform.randomBytes(33);',
    after: 'const data = platform.randomBytes(33).fill(attempt);',
  },
  {
    name: 'Math.random instead of crypto randomness',
    owner: 'draws a fresh output point for every game from the platform randomness',
    before: 'randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),',
    after: 'randomBytes: (length) => Uint8Array.from({ length }, () => Math.floor(Math.random() * 256)),',
  },
  {
    name: 'hidden bits up to 31',
    owner: 'keeps the hidden bits of block 1 below 16 in every game',
    before: 'data[1] &= 0x0f;',
    after: 'data[1] &= 0x1f;',
  },
  {
    name: 'a hidden value of 16 accepted',
    owner: 'keeps the hidden bits of block 1 below 16 in every game',
    before: 'scenario.hiddenPrefix >= PREFIX_BELOW) {',
    after: 'scenario.hiddenPrefix > PREFIX_BELOW) {',
  },
  {
    name: 'block 2 from the wrong state',
    owner: 'reproduces the pinned fixture and the real generator from its first output point',
    before: 'output2: truncated(scalarMultQ(s2, DEMO_Q).x),',
    after: 'output2: truncated(scalarMultQ(s2 + 1n, DEMO_Q).x),',
  },
  {
    name: 'block 1 explained as block 2',
    owner: 'explains every losing answer in plain words',
    before: 'if (equalBytes(candidate, scenario.output2)) return',
    after: 'if (equalBytes(candidate, scenario.output1)) return',
  },
];

function run(command, args) {
  return spawnSync(command, args, { cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 32 * 1024 * 1024 });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const focusedTest = (owner) => run('npx', ['vitest', 'run', testFile, ...(owner ? ['-t', owner] : [])]);

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const original = readFileSync(join(root, sourceFile), 'utf8');
  const restore = () => writeFileSync(join(temporary, sourceFile), original);
  const skipped = new Set(['.git', 'node_modules', 'dist', 'test-results', 'playwright-report', 'mutation-logs']);
  const evidence = {
    recordedAt: new Date().toISOString(),
    baselinePassed: false,
    baselineArtifactSha256: '',
    sourceSha256: createHash('sha256').update(original).digest('hex'),
    mutations: [],
    allKilled: false,
    restored: false,
    restoredArtifactSha256: '',
  };
  try {
    cpSync(root, temporary, { recursive: true, filter: (path) => !skipped.has(relative(root, path).split(/[\\/]/)[0]) });
    symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
    const baselineTest = focusedTest();
    if (baselineTest.status !== 0) throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
    evidence.baselinePassed = true;
    evidence.baselineArtifactSha256 = build();

    for (const mutation of mutations) {
      if (original.split(mutation.before).length !== 2) throw new Error(`the anchor of "${mutation.name}" must occur exactly once`);
      writeFileSync(join(temporary, sourceFile), original.replace(mutation.before, mutation.after));
      const mutantArtifactSha256 = build();
      if (mutantArtifactSha256 === evidence.baselineArtifactSha256) throw new Error(`"${mutation.name}" did not change the production artifact`);
      const mutantTest = focusedTest(mutation.owner);
      const output = (mutantTest.stdout + mutantTest.stderr).replace(/\x1b\[[0-9;]*m/g, '');
      const killed = mutantTest.status !== 0 && output.includes(mutation.owner) && /AssertionError|expected .* to/.test(output) && !/No test found|no tests/i.test(output);
      evidence.mutations.push({ name: mutation.name, owner: mutation.owner, mutantArtifactSha256, killed });
      console.log(`${killed ? 'KILLED' : 'MISSED'}: ${mutation.name} (${mutation.owner})`);
      restore();
    }
    evidence.allKilled = evidence.mutations.length === mutations.length && evidence.mutations.every((entry) => entry.killed);

    restore();
    const restoredTest = focusedTest();
    evidence.restoredArtifactSha256 = build();
    evidence.restored = restoredTest.status === 0
      && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
      && readFileSync(join(temporary, sourceFile), 'utf8') === original
      && readFileSync(join(root, sourceFile), 'utf8') === original;
    if (!evidence.restored) throw new Error('restoration did not return the exact source, artifact and passing tests');
    writeFileSync(join(root, 'mutation-evidence-challenge.json'), JSON.stringify(evidence, null, 2) + '\n');
    if (!evidence.allKilled) throw new Error('at least one deliberate mistake was not caught');
    console.log(`${mutations.length} deliberate mistakes caught; exact artifact restored.`);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}
