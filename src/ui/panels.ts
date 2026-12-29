/**
 * Three-Panel UI Logic
 *
 * Manages the HMAC-DRBG, ChaCha20-DRBG, and Dual_EC_DRBG panels,
 * along with the statistical tests panel, KAT modal, and About modal.
 */

import type { DRBGState, StatTestResult } from '../types/drbg';
import { hmacDrbgInstantiate, hmacDrbgGenerate, hmacDrbgReseed } from '../algorithms/hmac-drbg';
import { chacha20DrbgInstantiate, chacha20DrbgGenerate, chacha20DrbgReseed } from '../algorithms/chacha20-drbg';
import {
  dualEcDrbgInstantiate, dualEcDrbgGenerate, dualEcDrbgReseed,
  NIST_P, NIST_Q, DEMO_Q, DEMO_BACKDOOR_E, DEMO_BACKDOOR_D,
  dualEcGenerate, bytesToBigint, scalarMult
} from '../algorithms/dual-ec-drbg';
import { harvestEntropy, startMovementCollection } from '../entropy/harvester';
import { runAllTests } from '../stats/nist-tests';
import { runKATSummary } from '../kat/runner';
import { renderBitHeatmap } from './visualizer';
import { createAttackTheater } from './attack-theater';
import { recoverState } from '../attack/state-recovery';
import { createExhibitStrip, trackExhibitStrip } from './strip';

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ─── State ───────────────────────────────────────────────────────────
let hmacState: DRBGState | null = null;
let chacha20State: DRBGState | null = null;
let dualEcState: DRBGState | null = null;

// Consecutive Dual_EC output blocks since the last reseed (the attacker's
// "intercepted traffic"). Two consecutive blocks are enough to recover state.
const dualEcOutputs: Uint8Array[] = [];

// After a successful attack, the attacker holds a queue of predicted future
// outputs. Each subsequent Generate click is checked against the next one so the
// learner can confirm the prediction with their own hands.
let pendingPredictions: string[] = [];
let pendingIdx = 0;

export async function initUI(): Promise<void> {
  startMovementCollection();

  const app = document.getElementById('app');
  if (!app) return;

  app.innerHTML = '';

  // Skip link
  const skipLink = document.createElement('a');
  skipLink.href = '#main-content';
  skipLink.className = 'skip-link';
  skipLink.textContent = 'Skip to content';
  app.appendChild(skipLink);

  // Fleet-standard hero (title block left, "why it matters" right)
  const hero = document.createElement('header');
  hero.className = 'cl-hero';
  hero.innerHTML = `
    <div class="cl-hero-main">
      <h1 class="cl-hero-title">Corrupted Oracle</h1>
      <p class="cl-hero-sub">Dual_EC-style model · Historical NIST trapdoor</p>
      <p class="cl-hero-desc">Compare HMAC-DRBG and ChaCha20-DRBG with a simplified Dual_EC-style generator. Trigger its real elliptic-curve trapdoor to recover the model's internal state from its output and predict your next click.</p>
    </div>
    <aside class="cl-hero-why" aria-label="Why it matters">
      <span class="cl-hero-why-label">WHY IT MATTERS</span>
      <p class="cl-hero-why-text">A backdoored generator can pass statistical checks yet remain predictable to the holder of the trapdoor in Q. Passing a sample's tests cannot establish security; the construction and its constants also need review.</p>
    </aside>
  `;
  app.appendChild(hero);

  const challengeCallout = document.createElement('aside');
  challengeCallout.className = 'challenge-callout';
  challengeCallout.innerHTML = '<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>';
  app.appendChild(challengeCallout);

  const strip = createExhibitStrip();
  app.appendChild(strip);

  // Main content
  const main = document.createElement('main');
  main.id = 'main-content';

  // ─── Intro Section ─────────────────────────────────────────────
  const intro = document.createElement('section');
  intro.style.cssText = 'margin-bottom:1.5rem;max-width:900px';
  intro.innerHTML = `
    <p style="font-size:0.95rem;line-height:1.8;color:var(--text-primary);margin-bottom:0.75rem">
      In 2006, NIST published a pseudorandom number generator called <strong style="color:var(--red-corrupt)">Dual_EC_DRBG</strong>.
      It looked like every other standard. Its output could pass statistical checks. But it had a secret:
      whoever chose its internal constants could recover its state from enough consecutive raw output and,
      while that state continued without a successful fresh-entropy reseed, predict subsequent output.
    </p>
    <p style="font-size:0.85rem;line-height:1.7;color:var(--text-secondary);margin-bottom:0.75rem">
      This page compares HMAC-DRBG and ChaCha20-DRBG with a simplified Dual_EC-style model.
      Two are honest. One is compromised. <strong style="color:var(--text-primary)">Click Generate</strong> on each
      to produce random bytes, then <strong style="color:var(--text-primary)">Run Tests</strong> below to compare all three
      against the same statistical tests. Finally, <strong style="color:var(--red-corrupt)">Trigger Attack</strong> on the
      compromised generator: it recovers the state from the output <em>you</em> generated, then predicts your
      <strong style="color:var(--red-corrupt)">next Generate click</strong> before you make it — click Generate again to see it come true.
    </p>
    <p style="font-size:0.8rem;line-height:1.6;color:var(--text-muted)">
      Everything runs in your browser. No server. Real elliptic curve math on the real NIST P-256 curve and its real
      generator <strong style="color:var(--text-secondary)">P</strong> — but with NIST's published
      <strong style="color:var(--text-secondary)">Q</strong> replaced by a demo point
      <strong style="color:var(--text-secondary)">Q = e·P</strong> whose scalar we picked ourselves, because the attack
      needs the trapdoor and nobody outside the NSA is known to hold NIST's. Every Generate on this page and the attack
      below run against that demo Q; the real published Q is shown, unused, under
      <strong style="color:var(--text-secondary)">ABOUT</strong>.
    </p>
  `;
  main.appendChild(intro);

  // KAT and model scope: the limits note, then the two buttons that open the
  // known-answer results and the full account of the model.
  const scopeExhibit = document.createElement('section');
  scopeExhibit.id = 'kat-and-model-scope';
  scopeExhibit.style.marginBottom = '1.5rem';

  const modelScope = document.createElement('aside');
  modelScope.id = 'dual-ec-model-scope';
  modelScope.setAttribute('role', 'note');
  modelScope.setAttribute('aria-label', 'Dual_EC model limits');
  modelScope.style.cssText = 'border:1px solid var(--amber-warn);padding:1rem;margin-bottom:0.75rem;font-size:0.85rem;line-height:1.7;color:var(--text-primary)';
  modelScope.innerHTML = `
    <strong>Dual_EC-style educational model — not the complete NIST DRBG.</strong>
    Real P-256 arithmetic, a demo Q and the trapdoor are implemented. This model omits the
    extra P update at the end of each Generate request, counts requests instead of output blocks,
    simplifies seeding/reseeding, and ignores nonce, personalization and additional input.
    It has no reseed interval and always uses P-256. These limits are explained under ABOUT.
    Its Reseed button updates one scalar and clears this demo's saved predictions. A real generator
    recovers from compromise only if sufficient fresh entropy is incorporated and every
    security-critical part of its state is updated correctly.
    Do not copy this model as a standards-conforming or production generator.
  `;
  scopeExhibit.appendChild(modelScope);

  const controls = document.createElement('div');
  controls.setAttribute('role', 'group');
  controls.setAttribute('aria-label', 'KAT and model scope');
  controls.style.cssText = 'display:flex;flex-wrap:wrap;gap:0.5rem';
  controls.innerHTML = `
    <button class="btn" id="btn-kat" aria-label="KAT: view Known Answer Test results">KAT</button>
    <button class="btn" id="btn-about" aria-label="About this demonstration">ABOUT</button>
  `;
  scopeExhibit.appendChild(controls);
  main.appendChild(scopeExhibit);

  // Three-panel grid
  const panelGrid = document.createElement('div');
  panelGrid.id = 'generator-comparison';
  panelGrid.className = 'three-panel';
  panelGrid.setAttribute('role', 'region');
  panelGrid.setAttribute('aria-label', 'Algorithm comparison panels');
  panelGrid.style.cssText = 'display:grid;grid-template-columns:repeat(auto-fit, minmax(280px, 1fr));gap:1rem;margin-bottom:1.5rem';

  const hmacPanel = createAlgoPanel(
    'HMAC-DRBG', '✅', 'NIST SP 800-90A §10.1.2', 'clean',
    'The workhorse DRBG still in the NIST standard. This lab implements HMAC-SHA-256 in a feedback '
    + 'loop and checks it against five selected NIST CAVS vectors. Those known-answer tests are not '
    + 'a formal verification of this implementation or of its complete state lifecycle.'
  );
  const chachaPanel = createAlgoPanel(
    'ChaCha20-DRBG', '✅', 'Educational design · ChaCha20 primitive', 'clean',
    'An educational generator built from the ChaCha20 stream-cipher primitive. The RFC 8439 §2.3.2 test checks the block function. Operating-system '
    + 'random interfaces use their own evolving designs and state-management rules; this classroom '
    + 'construction is not claimed to reproduce OpenBSD arc4random or Linux getrandom.'
  );
  const dualEcPanel = createAlgoPanel(
    'Dual_EC_DRBG', '⚠️', 'COMPROMISED', 'corrupt',
    'The backdoored educational model. Uses two points P and Q on an elliptic curve. '
    + 'Each output leaks enough of the internal state that anyone who knows '
    + 'the secret relationship between P and Q can recover the full state from consecutive output '
    + 'and predict subsequent output while that state remains continuous. NIST announced its removal in April 2014 and deleted it '
    + 'in SP 800-90A Rev. 1, June 2015.'
  );

  panelGrid.appendChild(hmacPanel.container);
  panelGrid.appendChild(chachaPanel.container);
  panelGrid.appendChild(dualEcPanel.container);
  main.appendChild(panelGrid);

  // Attack theater (below the Dual_EC panel). The heading is always there, so
  // the exhibit strip can reach this exhibit; the container under it stays
  // hidden and empty until an attack is triggered.
  const theaterExhibit = document.createElement('section');
  theaterExhibit.id = 'attack-theater';
  theaterExhibit.setAttribute('aria-label', 'Trapdoor attack theater');
  theaterExhibit.style.marginBottom = '1.5rem';
  theaterExhibit.innerHTML = `
    <div class="panel">
      <h2 class="panel-header" style="font-size:0.85rem">Trapdoor attack theater</h2>
      <p style="font-size:0.8rem;line-height:1.6;color:var(--text-secondary)">
        Press TRIGGER ATTACK on the Dual_EC_DRBG panel above to run it here: intercept two consecutive
        truncated blocks, complete the missing coordinate bits with real P-256 arithmetic and compare
        ten predicted future outputs with the generator's continuation.
      </p>
    </div>
  `;
  main.appendChild(theaterExhibit);
  const attackContainer = document.createElement('div');
  attackContainer.id = 'attack-container';
  attackContainer.style.display = 'none';
  theaterExhibit.appendChild(attackContainer);

  // Statistical tests section
  const statsSection = document.createElement('section');
  statsSection.id = 'statistics-section';
  statsSection.setAttribute('aria-label', 'Statistical test results');
  statsSection.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        Statistical Tests (SP 800-22)
        <button class="btn" id="btn-run-stats" style="margin-left:auto;font-size:0.7rem">Run Tests</button>
      </div>
      <p style="font-size:0.8rem;line-height:1.6;color:var(--text-secondary);margin:0.5rem 0">
        These are four tests from the NIST statistical test suite, designed to detect
        non-randomness in binary sequences. They check for biased bit frequencies,
        unexpected run lengths, and block-level anomalies. This demo labels a sample's test
        PASS when its p-value is above 0.01, and FAIL otherwise.
      </p>
      <p id="stats-scope" style="font-size:0.8rem;line-height:1.6;color:var(--text-secondary);margin-bottom:0.5rem">
        <strong style="color:var(--text-primary)">The critical lesson:</strong> a random sample can fail
        a statistical test; passing does not certify security. The Dual_EC model can pass these
        checks while the trapdoor still predicts its output. Four illustrative tests are not a full
        generator validation. Run Tests samples copies of the current states; repeating it without
        Generate or Reseed repeats the same sample rather than an independent experiment.
      </p>
      <p id="robustness-scope" style="font-size:0.8rem;line-height:1.6;color:var(--text-secondary);margin-bottom:0.5rem">
        <strong style="color:var(--text-primary)">A stronger question is robustness:</strong>
        can a generator recover after compromise, and preserve security when an attacker exposes or
        modifies state? Those models require explicit entropy and query bounds. A 2025 analysis proves
        results for Sponge-DRBG and POSDRBG under ideal-permutation and min-entropy assumptions; it does
        not prove either implementation on this page.
      </p>
      <div id="stats-output" style="font-family:var(--font-mono);font-size:0.75rem;color:var(--text-secondary)">
        Generate output from all three algorithms, then run statistical tests.
      </div>
    </div>
  `;
  main.appendChild(statsSection);

  // Educational notice
  const notice = document.createElement('div');
  notice.style.cssText = 'margin-top:1rem;padding:1rem;border:1px solid var(--amber-warn);background-color:rgba(255,170,0,0.05);font-size:0.85rem;line-height:1.7';
  notice.setAttribute('role', 'alert');
  notice.innerHTML = `
    <div style="color:var(--amber-warn);font-family:var(--font-mono);font-weight:600;margin-bottom:0.5rem">⚠ WHY THIS MATTERS</div>
    <p style="color:var(--text-primary);margin-bottom:0.5rem">
      Passing the displayed statistical tests would only describe that sample's measured results.
      Statistical tests alone do not establish trust in Q or conformance to a standard.
      This lab implements the trapdoor with the simplified model described above;
      a source review must also check the generator's state lifecycle and seeding.
    </p>
    <p style="color:var(--text-secondary)">
      But the entity that chose the point Q — widely believed to be the NSA — could silently
      decrypt TLS sessions, predict authentication tokens, and recover private keys generated
      by any system using this "standard" generator. The backdoor is invisible unless you
      understand the math. That is what this demo shows.
    </p>
  `;
  main.appendChild(notice);

  const challenge = document.createElement('section');
  challenge.id = 'challenge';
  challenge.className = 'challenge-shell';
  challenge.setAttribute('aria-label', 'Challenge');
  challenge.innerHTML = '<p class="challenge-loading">Open this section to load the Python Challenge.</p>';
  main.appendChild(challenge);

  app.appendChild(main);

  let mounting: Promise<void> | undefined;
  const mountChallenge = (): Promise<void> => {
    if (mounting) return mounting;
    mounting = import('../student-challenge').then(({ mountCorruptedOracleChallenge }) => {
      challenge.replaceChildren();
      mountCorruptedOracleChallenge(challenge);
    });
    return mounting;
  };
  const routeChallenge = (): void => {
    if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
      history.replaceState(null, '', '#challenge');
    }
    if (location.hash === '#challenge' || location.hash.startsWith('#share=')) {
      void mountChallenge().then(() => {
        if (location.hash === '#challenge') challenge.scrollIntoView({ block: 'start' });
      });
    }
  };
  window.addEventListener('hashchange', routeChallenge);
  challengeCallout.addEventListener('click', () => void mountChallenge());
  routeChallenge();
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        observer.disconnect();
        void mountChallenge();
      }
    }, { rootMargin: '300px 0px' });
    // An observer reports only changes, so a reader who jumps past the Challenge (find in page, or a reload
    // that keeps the place) never brings it near the screen. Watching what follows it loads the panel for them too.
    for (const block of [challenge, ...document.querySelectorAll('#further-reading, .related-demos, .scripture-footer')]) observer.observe(block);
  }

  trackExhibitStrip(strip);
  // The exhibits are drawn by this script, so a shared link to one of them, or
  // to Further reading below them, may not have landed by itself. (#challenge
  // has its own route above.) #lecture-reading is the address Further reading
  // had before it moved to #further-reading.
  const landOnLinkedSection = (): void => {
    if (location.hash === '#lecture-reading') history.replaceState(null, '', '#further-reading');
    const linked = document.getElementById(location.hash.slice(1));
    if (!linked || linked === challenge) return;
    if (main.contains(linked)) linked.scrollIntoView({ block: 'start' });
    if (linked.id === 'further-reading') {
      linked.scrollIntoView({ block: 'start' });
      // The Challenge loads just above and pushes the list down: land again after it.
      void mountChallenge().then(() => {
        if (location.hash === '#further-reading') linked.scrollIntoView({ block: 'start' });
      });
    }
  };
  window.addEventListener('hashchange', landOnLinkedSection);
  landOnLinkedSection();

  // ─── Initialize DRBGs ────────────────────────────────────────────
  const entropy = await harvestEntropy(48);
  const nonce = await harvestEntropy(16);
  const personalization = new Uint8Array(0);

  hmacState = await hmacDrbgInstantiate(entropy.slice(0, 32), nonce, personalization, 256);
  chacha20State = await chacha20DrbgInstantiate(entropy.slice(0, 32), nonce, personalization, 256);
  dualEcState = await dualEcDrbgInstantiate(entropy.slice(0, 32), nonce, personalization, 256);

  // ─── Wire up buttons ─────────────────────────────────────────────
  hmacPanel.generateBtn.addEventListener('click', async () => {
    if (!hmacState) return;
    const result = await hmacDrbgGenerate(hmacState, 256, new Uint8Array(0));
    hmacState = result.state;
    hmacPanel.output.textContent = toHex(result.result.bytes);
    hmacPanel.stateDisplay.textContent = `reseed_counter: ${result.state.reseedCounter}`;
    renderBitHeatmap(hmacPanel.heatmap, result.result.bytes, 'HMAC-DRBG');
  });

  hmacPanel.reseedBtn.addEventListener('click', async () => {
    if (!hmacState) return;
    const ent = await harvestEntropy(32);
    hmacState = await hmacDrbgReseed(hmacState, ent, new Uint8Array(0));
    hmacPanel.stateDisplay.textContent = `reseed_counter: ${hmacState.reseedCounter} (reseeded)`;
  });

  chachaPanel.generateBtn.addEventListener('click', async () => {
    if (!chacha20State) return;
    const result = await chacha20DrbgGenerate(chacha20State, 256, new Uint8Array(0));
    chacha20State = result.state;
    chachaPanel.output.textContent = toHex(result.result.bytes);
    chachaPanel.stateDisplay.textContent = `reseed_counter: ${result.state.reseedCounter}`;
    renderBitHeatmap(chachaPanel.heatmap, result.result.bytes, 'ChaCha20-DRBG');
  });

  chachaPanel.reseedBtn.addEventListener('click', async () => {
    if (!chacha20State) return;
    const ent = await harvestEntropy(32);
    chacha20State = await chacha20DrbgReseed(chacha20State, ent, new Uint8Array(0));
    chachaPanel.stateDisplay.textContent = `reseed_counter: ${chacha20State.reseedCounter} (reseeded)`;
  });

  // The Dual_EC predict-confirmation badge (shown once an attack is armed).
  const predictBadge = document.createElement('div');
  predictBadge.style.cssText = 'font-family:var(--font-mono);font-size:0.72rem;line-height:1.5;margin-top:0.4rem;display:none';
  dualEcPanel.container.appendChild(predictBadge);

  async function dualEcGenerateOne(): Promise<Uint8Array> {
    const result = await dualEcDrbgGenerate(dualEcState!, 240, new Uint8Array(0), NIST_P, DEMO_Q);
    dualEcState = result.state;
    dualEcOutputs.push(result.result.bytes);
    const hex = toHex(result.result.bytes);
    dualEcPanel.output.textContent = hex;
    dualEcPanel.output.className = 'hex-output corrupted';
    dualEcPanel.stateDisplay.textContent = `reseed_counter: ${result.state.reseedCounter}`;
    renderBitHeatmap(dualEcPanel.heatmap, result.result.bytes, 'Dual_EC_DRBG');

    // If the attacker has a standing prediction, check this output against it.
    if (pendingIdx < pendingPredictions.length) {
      const predicted = pendingPredictions[pendingIdx];
      const match = predicted === hex;
      pendingIdx++;
      predictBadge.style.display = 'block';
      if (match) {
        predictBadge.style.color = 'var(--red-corrupt)';
        predictBadge.innerHTML = `✓ The attacker predicted this exact output <em>before you clicked</em>.`
          + (pendingIdx < pendingPredictions.length
            ? ` Next predicted: <span style="color:var(--text-muted)">${pendingPredictions[pendingIdx].slice(0, 24)}…</span>`
            : '');
        announce('Prediction confirmed. The attacker predicted your output before you clicked Generate.');
      } else {
        predictBadge.style.color = 'var(--amber-warn)';
        predictBadge.textContent = 'Prediction did not match (state changed — reseed clears the attack).';
      }
    }
    return result.result.bytes;
  }

  dualEcPanel.generateBtn.addEventListener('click', () => {
    if (!dualEcState) return;
    void dualEcGenerateOne();
  });

  dualEcPanel.reseedBtn.addEventListener('click', async () => {
    if (!dualEcState) return;
    const ent = await harvestEntropy(32);
    dualEcState = await dualEcDrbgReseed(dualEcState, ent, new Uint8Array(0));
    dualEcPanel.stateDisplay.textContent = `reseed_counter: ${dualEcState.reseedCounter} (reseeded)`;
    dualEcOutputs.length = 0;
    pendingPredictions = [];
    pendingIdx = 0;
    predictBadge.style.display = 'none';
  });

  // Attack button
  const attackBtn = dualEcPanel.container.querySelector('.btn-danger') as HTMLButtonElement;
  if (attackBtn) {
    attackBtn.addEventListener('click', async () => {
      if (!dualEcState) return;

      attackBtn.disabled = true;
      attackBtn.textContent = 'ATTACKING...';
      attackContainer.style.display = 'block';
      attackContainer.innerHTML = '';
      predictBadge.style.display = 'none';
      pendingPredictions = [];
      pendingIdx = 0;

      const theater = createAttackTheater(attackContainer);

      // The attacker works from intercepted traffic — the output YOU generated.
      // Make sure there are two consecutive blocks to work from; if you haven't
      // generated enough, the attacker simply captures a couple now.
      while (dualEcOutputs.length < 2) {
        await dualEcGenerateOne();
      }
      const n = dualEcOutputs.length;
      const outA = dualEcOutputs[n - 2];
      const outB = dualEcOutputs[n - 1];
      theater.setIntercepted(toHex(outA), toHex(outB));
      announce('Backdoor attack started. Brute-forcing 65,536 candidates from intercepted output.');

      // Run the attack. It sees ONLY the two intercepted output blocks (and the
      // backdoor secret d) — never the generator's internal state.
      const result = await recoverState(
        outA, outB, DEMO_BACKDOOR_D, NIST_P, DEMO_Q,
        (event) => theater.handleEvent(event),
        10,
      );

      if (result.success) {
        // The recovered state equals the generator's CURRENT internal state, so
        // the attacker's predictions are exactly your future Generate clicks. We
        // verify each against the real generator advanced from its true state —
        // WITHOUT consuming it, so your next real click reproduces prediction #1.
        let trueState = bytesToBigint(dualEcState!.internalState);
        for (let i = 0; i < result.predictedOutputs.length; i++) {
          const actual = dualEcGenerate(trueState, NIST_P, DEMO_Q);
          const predictedHex = toHex(result.predictedOutputs[i]);
          const actualHex = toHex(actual.output);
          pendingPredictions.push(predictedHex);
          theater.handleEvent({
            type: 'prediction',
            candidatesTried: result.candidatesTried,
            totalCandidates: 65536,
            predictedOutput: predictedHex,
            actualOutput: actualHex,
            match: predictedHex === actualHex,
          });
          trueState = actual.nextState;
          // Small stagger so the matches reveal one row at a time.
          await new Promise((r) => setTimeout(r, 90));
        }
        // Invite the learner to confirm it with their own hands.
        theater.armNextClick(pendingPredictions[0]);
        predictBadge.style.display = 'block';
        predictBadge.style.color = 'var(--red-corrupt)';
        predictBadge.innerHTML = `Attacker's prediction for your NEXT Generate: `
          + `<span style="color:var(--text-muted)">${pendingPredictions[0].slice(0, 24)}…</span> — click Generate to verify.`;
      } else {
        theater.handleEvent({
          type: 'progress',
          candidatesTried: result.candidatesTried,
          totalCandidates: 65536,
        });
        const failMsg = document.createElement('div');
        failMsg.style.cssText = 'color:var(--amber-warn);font-family:var(--font-mono);font-size:0.8rem;margin-top:0.5rem';
        failMsg.textContent = 'Attack failed — try again with fresh output.';
        attackContainer.appendChild(failMsg);
      }

      announce(result.success ? 'Attack complete. All predictions matched. Click Generate to verify the next one yourself.' : 'Attack failed.');
      attackBtn.disabled = false;
      attackBtn.textContent = 'TRIGGER ATTACK';
    });
  }

  // Statistical tests
  document.getElementById('btn-run-stats')?.addEventListener('click', async () => {
    const statsOutput = document.getElementById('stats-output');
    if (!statsOutput) return;

    statsOutput.textContent = 'Running statistical tests on 125,000 bytes per algorithm...';
    announce('Running statistical tests.');

    // Generate large samples
    const sampleSize = 125_000; // 1,000,000 bits
    const sampleBits = sampleSize * 8;

    let hmacSample = new Uint8Array(0);
    let chachaSample = new Uint8Array(0);
    let dualEcSample = new Uint8Array(0);

    // HMAC-DRBG sample
    if (hmacState) {
      let st = hmacState;
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (total < sampleSize) {
        const chunkSize = Math.min(256, sampleSize - total);
        const res = await hmacDrbgGenerate(st, chunkSize * 8, new Uint8Array(0));
        if (res.result.reseedRequired) {
          st = await hmacDrbgReseed(st, await harvestEntropy(32), new Uint8Array(0));
          continue;
        }
        st = res.state;
        chunks.push(res.result.bytes);
        total += res.result.bytes.length;
      }
      hmacSample = concatArrays(chunks).slice(0, sampleSize);
    }

    // ChaCha20 sample
    if (chacha20State) {
      const res = await chacha20DrbgGenerate(chacha20State, sampleBits, new Uint8Array(0));
      chachaSample = res.result.bytes.slice(0, sampleSize);
    }

    // Dual_EC sample
    if (dualEcState) {
      let st = dualEcState;
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (total < sampleSize) {
        const res = await dualEcDrbgGenerate(st, 240, new Uint8Array(0), NIST_P, DEMO_Q);
        st = res.state;
        chunks.push(res.result.bytes);
        total += res.result.bytes.length;
      }
      dualEcSample = concatArrays(chunks).slice(0, sampleSize);
    }

    // Run tests
    const hmacResults = runAllTests(hmacSample);
    const chachaResults = runAllTests(chachaSample);
    const dualEcResults = runAllTests(dualEcSample);

    // Render table
    renderStatTable(statsOutput, hmacResults, chachaResults, dualEcResults);
    announce('Statistical tests complete. Results displayed in table.');
  });

  // KAT modal
  document.getElementById('btn-kat')?.addEventListener('click', async () => {
    showKATModal();
  });

  // About modal
  document.getElementById('btn-about')?.addEventListener('click', () => {
    showAboutModal();
  });
}

// ─── Helpers ─────────────────────────────────────────────────────────

function createAlgoPanel(name: string, icon: string, subtitle: string, variant: 'clean' | 'corrupt', description?: string) {
  const container = document.createElement('div');
  container.className = 'panel';
  if (variant === 'corrupt') {
    container.style.borderColor = 'var(--red-dim)';
  }

  const header = document.createElement('h2');
  header.className = 'panel-header';
  header.style.fontSize = '0.85rem';
  header.innerHTML = `<span class="status-icon" aria-hidden="true">${icon}</span> ${name}`;

  const subtitleEl = document.createElement('div');
  subtitleEl.style.cssText = 'font-family:var(--font-mono);font-size:0.65rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em';
  subtitleEl.textContent = subtitle;

  const btnRow = document.createElement('div');
  btnRow.style.cssText = 'display:flex;gap:0.5rem;flex-wrap:wrap';

  const generateBtn = document.createElement('button');
  generateBtn.className = 'btn';
  generateBtn.textContent = 'Generate';
  generateBtn.setAttribute('aria-label', `Generate random bytes with ${name}`);

  const reseedBtn = document.createElement('button');
  reseedBtn.className = 'btn';
  reseedBtn.textContent = 'Reseed';
  reseedBtn.setAttribute('aria-label', `Reseed ${name}`);

  btnRow.appendChild(generateBtn);
  btnRow.appendChild(reseedBtn);

  if (variant === 'corrupt') {
    const attackBtn = document.createElement('button');
    attackBtn.className = 'btn btn-danger';
    attackBtn.textContent = 'TRIGGER ATTACK';
    attackBtn.setAttribute('aria-label', 'TRIGGER ATTACK: the backdoor state recovery attack');
    btnRow.appendChild(attackBtn);
  }

  const stateDisplay = document.createElement('div');
  stateDisplay.style.cssText = 'font-family:var(--font-mono);font-size:0.7rem;color:var(--text-secondary)';
  stateDisplay.textContent = 'Not yet instantiated';

  const output = document.createElement('div');
  output.className = `hex-output${variant === 'corrupt' ? ' corrupted' : ''}`;
  output.setAttribute('role', 'status');
  output.setAttribute('aria-live', 'polite');
  output.setAttribute('aria-label', `${name} output`);
  output.textContent = '—';

  const heatmap = document.createElement('div');
  // A bare <div> may not carry aria-label (aria-prohibited-attr). Give it an
  // explicit group role so the label names the region; the rendered heatmap
  // inside carries its own role="img" with a descriptive label.
  heatmap.setAttribute('role', 'group');
  heatmap.setAttribute('aria-label', `${name} bit pattern`);

  container.appendChild(header);
  container.appendChild(subtitleEl);

  if (description) {
    const desc = document.createElement('p');
    desc.style.cssText = 'font-size:0.78rem;line-height:1.6;color:var(--text-secondary);margin:0.25rem 0 0.5rem';
    desc.textContent = description;
    container.appendChild(desc);
  }

  container.appendChild(btnRow);
  container.appendChild(stateDisplay);
  container.appendChild(output);
  container.appendChild(heatmap);

  return { container, generateBtn, reseedBtn, output, stateDisplay, heatmap };
}

/**
 * Wrap a node in a horizontally scrolling box that is a keyboard focus target
 * exactly while it is actually scrolling.
 *
 * A scrolling box holding nothing focusable is unreachable by keyboard (WCAG
 * 2.1.1), and the usual fix — a static `tabindex="0"` — leaves a tab stop that
 * does nothing on every viewport wide enough not to scroll. Whether the box
 * scrolls is a function of the viewport, so whether it should be a focus target
 * is too; a ResizeObserver is what keeps the two in step across a rotation or a
 * window drag. Both the box and its content are observed, because the content
 * can change size without the box doing so.
 */
function scrollRegion(label: string, child: HTMLElement): HTMLElement {
  const box = document.createElement('div');
  box.className = 'table-scroll';
  box.setAttribute('role', 'region');
  box.setAttribute('aria-label', label);
  box.appendChild(child);
  const sync = (): void => {
    if (box.scrollWidth > box.clientWidth + 1) box.setAttribute('tabindex', '0');
    else box.removeAttribute('tabindex');
  };
  const ro = new ResizeObserver(sync);
  ro.observe(box);
  ro.observe(child);
  return box;
}

function renderStatTable(
  container: HTMLElement,
  hmacResults: StatTestResult[],
  chachaResults: StatTestResult[],
  dualEcResults: StatTestResult[]
): void {
  const table = document.createElement('table');
  table.className = 'stat-table';
  table.setAttribute('role', 'table');
  table.setAttribute('aria-label', 'Statistical test results comparison');

  const thead = document.createElement('thead');
  thead.innerHTML = `<tr>
    <th>Test</th>
    <th>HMAC-DRBG</th>
    <th>ChaCha20-DRBG</th>
    <th>Dual_EC_DRBG</th>
  </tr>`;
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (let i = 0; i < hmacResults.length; i++) {
    const row = document.createElement('tr');
    row.innerHTML = `
      <td>${hmacResults[i].name}</td>
      <td>${formatStatResult(hmacResults[i])}</td>
      <td>${formatStatResult(chachaResults[i])}</td>
      <td>${formatStatResult(dualEcResults[i])}</td>
    `;
    tbody.appendChild(row);
  }
  table.appendChild(tbody);

  container.innerHTML = '';
  container.appendChild(scrollRegion('Statistical test results, scrolls horizontally', table));
}

/**
 * Render a p-value so the printed number lands on the same side of the 0.01
 * pass threshold as the ✅/❌ printed beside it.
 *
 * `p.toFixed(3)` did not do that, despite a comment here claiming it did: a
 * passing p of 0.0104 printed as "0.010", so the table showed "✅ p=0.010" —
 * a pass badge next to a number that reads as a fail. Widen the precision
 * until the printed value is unambiguously on the right side, and if no
 * precision can separate it (p within ~1e-8 of the threshold) name the side
 * rather than print a number that contradicts the verdict.
 */
export function formatPValue(p: number, passed: boolean): string {
  if (p < 0.001) return '<0.001';
  for (let digits = 3; digits <= 8; digits += 1) {
    const shown = p.toFixed(digits);
    if (Number(shown) > 0.01 === passed) return shown;
  }
  return passed ? '>0.01' : '<0.01';
}

function formatStatResult(result: StatTestResult): string {
  const icon = result.passed ? '✅' : '❌';
  return `${icon} p=${formatPValue(result.pValue, result.passed)}`;
}

function concatArrays(arrays: Uint8Array[]): Uint8Array {
  const totalLen = arrays.reduce((s, a) => s + a.length, 0);
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const a of arrays) {
    result.set(a, offset);
    offset += a.length;
  }
  return result;
}

async function showKATModal(): Promise<void> {
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  backdrop.setAttribute('aria-label', 'Known Answer Test Results');

  const content = document.createElement('div');
  content.className = 'modal-content';
  content.innerHTML = '<div class="panel-header">Known Answer Test Results</div><p style="font-family:var(--font-mono);font-size:0.75rem;color:var(--text-secondary);margin:0.5rem 0">Running HMAC-DRBG KAT vectors...</p>';

  const closeBtn = document.createElement('button');
  closeBtn.className = 'btn';
  closeBtn.textContent = 'Close';
  closeBtn.style.marginTop = '1rem';
  closeBtn.setAttribute('aria-label', 'Close KAT results modal');

  content.appendChild(closeBtn);
  backdrop.appendChild(content);
  document.body.appendChild(backdrop);

  closeBtn.addEventListener('click', () => { backdrop.remove(); restoreFocus(); });
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) { backdrop.remove(); restoreFocus(); } });
  const previousFocus = document.activeElement as HTMLElement | null;
  function restoreFocus() { previousFocus?.focus(); }
  document.addEventListener('keydown', function handler(e) {
    if (e.key === 'Escape') { backdrop.remove(); restoreFocus(); document.removeEventListener('keydown', handler); }
    if (e.key === 'Tab') { trapFocus(e, content); }
  });

  // Run KAT
  const summary = await runKATSummary();
  const p = content.querySelector('p');
  if (p) {
    p.textContent = `${summary.passed}/${summary.total} vectors passed`;
    if (summary.failed > 0) {
      p.style.color = 'var(--amber-warn)';
      p.textContent += ' — check implementation against NIST CAVS expected values';
    }
  }

  const table = document.createElement('table');
  table.className = 'stat-table';
  table.style.marginTop = '0.75rem';
  table.innerHTML = `<thead><tr><th>Vector ID</th><th>Status</th><th>Expected (first 16)</th><th>Actual (first 16)</th></tr></thead>`;
  const tbody = document.createElement('tbody');
  for (const r of summary.results) {
    const row = document.createElement('tr');
    row.innerHTML = `
      <td>${r.vectorId}</td>
      <td>${r.passed ? '✅ PASS' : '❌ FAIL'}</td>
      <td style="font-family:var(--font-mono);font-size:0.65rem">${r.expected.substring(0, 16)}...</td>
      <td style="font-family:var(--font-mono);font-size:0.65rem">${r.actual.substring(0, 16)}...</td>
    `;
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  content.insertBefore(
    scrollRegion('Known Answer Test vector results, scrolls horizontally', table),
    closeBtn,
  );

  const sourceNote = document.createElement('p');
  sourceNote.style.cssText = 'font-family:var(--font-mono);font-size:0.65rem;color:var(--text-muted);margin-top:0.5rem';
  sourceNote.textContent = 'Vectors: NIST CAVS 14.3 HMAC_DRBG(SHA-256), PR=False, Count 0–4';
  content.insertBefore(sourceNote, closeBtn);

  closeBtn.focus();
}

function showAboutModal(): void {
  // Prove the trapdoor live: d·Q must equal P for the demo constants.
  const dQ = scalarMult(DEMO_BACKDOOR_D, DEMO_Q);
  const trapdoorHolds = dQ.x === NIST_P.x && dQ.y === NIST_P.y;
  const shortHex = (n: bigint): string => {
    const h = n.toString(16);
    return '0x' + h.slice(0, 12) + '…' + h.slice(-8);
  };

  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  backdrop.setAttribute('aria-label', 'About Corrupted Oracle');

  const content = document.createElement('div');
  content.className = 'modal-content';
  content.style.maxWidth = '700px';
  content.innerHTML = `
    <div class="panel-header" style="margin-bottom:1rem">About Corrupted Oracle</div>

    <div style="font-size:0.85rem;line-height:1.7;color:var(--text-primary)">
      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--green-clean);margin:0 0 0.5rem">What is a DRBG?</h2>
      <p style="margin-bottom:0.75rem">
        A Deterministic Random Bit Generator (DRBG) is an algorithm that takes a short
        secret seed and stretches it into a long stream of bits that <em>appear</em> random.
        Every TLS handshake, every cryptographic key, every session token depends on a DRBG.
        If an attacker can predict a DRBG's output, they can silently break encryption,
        forge signatures, and impersonate users — all without leaving a trace.
      </p>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--green-clean);margin:0 0 0.5rem">What is Dual_EC_DRBG?</h2>
      <p style="margin-bottom:0.75rem">
        Dual_EC_DRBG (Dual Elliptic Curve Deterministic Random Bit Generator) was one of
        four DRBGs standardized by NIST in SP 800-90A (2006). Unlike HMAC-DRBG or CTR-DRBG,
        which use symmetric cryptography, Dual_EC_DRBG uses <em>elliptic curve</em> arithmetic:
        it maintains a secret scalar <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">s</code>
        and updates it via P-multiplication, then derives output via Q-multiplication.
        P is the standard generator; Q was published by NIST as a "randomly selected" constant.
      </p>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--red-corrupt);margin:0 0 0.5rem">How the Backdoor Works</h2>
      <p style="margin-bottom:0.5rem">
        Each output round of this lab's simplified model works in three steps:
      </p>
      <ol style="margin:0 0 0.75rem 1.2rem;line-height:1.8;color:var(--text-primary)">
        <li>Update state: <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">s = (s_old · P).x</code> — multiply old state by P, take x-coordinate</li>
        <li>Compute output: <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">r = (s · Q).x</code> — multiply new state by Q</li>
        <li><strong>Output</strong> the low 30 bytes of <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">r</code> (drop the top 16 bits)</li>
      </ol>
      <p style="margin-bottom:0.75rem">
        The crucial leak: each output reveals 240 of the 256 bits of <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">r</code>.
        That leaves only 2<sup>16</sup> = 65,536 possibilities for the full x-coordinate of the
        point R = s·Q. If you know the
        secret scalar <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">d = e⁻¹ mod n</code>
        where <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">Q = e · P</code>,
        you can compute <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">d · R = d · (s·Q) = s · (d·Q) = s · P</code>.
        And <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">(s · P).x</code> is exactly
        the next internal state. Consecutive raw output identifies the surviving candidate; from there,
        subsequent output remains predictable only while the recovered state continues without a
        successful reseed that incorporates sufficient fresh entropy.
      </p>
      <p style="margin-bottom:0.5rem;color:var(--red-corrupt)">
        At most 65,536 candidates, and the secret turns each one into a cheap, mechanical check.
      </p>
      <p style="margin-bottom:0.75rem;font-size:0.8rem;color:var(--text-secondary)">
        In optimized native code the whole search finishes in well under a second. This page does the
        identical elliptic-curve math from scratch in your browser with plain <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">BigInt</code>
        — written for clarity, not speed — so it takes longer (tens of seconds), and you can watch every
        candidate fall in real time. Either way, the cost to an attacker who holds the secret is trivial.
      </p>
      <p style="margin-bottom:1rem;font-size:0.8rem;color:var(--text-secondary)">
        <strong>Without</strong> knowing <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">d</code>,
        computing d·R requires solving the elliptic curve discrete log problem —
        computationally infeasible with current technology. That's why only the entity that
        chose Q can exploit the backdoor.
      </p>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--red-corrupt);margin:0 0 0.5rem">The NSA Connection</h2>
      <p style="margin-bottom:0.75rem">
        On December 20, 2013, Reuters reported that the NSA had paid RSA Security $10 million
        to make Dual_EC_DRBG the default random number generator in their BSAFE toolkit —
        the most widely used commercial crypto library at the time.
      </p>
      <p style="margin-bottom:0.75rem">
        Earlier that year, on 5 September 2013, <em>The New York Times</em> — reporting on the
        “SIGINT Enabling Project” alongside ProPublica and <em>The Guardian</em> — wrote that
        classified NSA memos leaked by Edward Snowden <strong>appear to confirm</strong> that
        Dual_EC_DRBG's weakness was engineered by the agency. That wording is the Times's
        (Perlroth, Larson and Shane, 5 September 2013); Bernstein, Lange and Niederhagen
        reproduce and discuss the passage in §1.1 of “Dual EC: A Standardized Back Door”.
        It is a report of what the documents appear to show, not a proof, and this page
        does not restate it as one.
      </p>
      <p style="margin-bottom:0.5rem">
        The suspicion was not new. In August 2007, cryptographers Dan Shumow and Niels
        Ferguson gave a talk at the Crypto conference rump session titled <em>"On the
        Possibility of a Back Door in the NIST SP800-90 Dual Ec Prng"</em>. They demonstrated
        that the P-Q relationship was exactly the kind of structure that would enable a
        backdoor — but could not prove one existed because nobody outside the NSA knew
        whether a secret <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">e</code>
        had been chosen. The two findings sit together without contradiction: 2007
        established that the construction made a back door <em>possible</em>, and the
        classified documents reported in 2013 appear to confirm the agency's
        <em>intent</em>. Neither step turns the possibility into a demonstrated secret
        <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">e</code>
        that anyone outside the agency can exhibit.
      </p>
      <p style="margin-bottom:1rem">
        NIST announced in April 2014 that it was removing Dual_EC_DRBG from SP 800-90A, and the
        deletion actually landed with SP 800-90A <strong>Rev. 1, June 2015</strong>. By then it had
        been a published standard for nine years.
      </p>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--amber-warn);margin:0 0 0.5rem">Why Can't You Just Test for It?</h2>
      <p style="margin-bottom:1rem">
        Passing these sample tests does not exclude a trapdoor. Any individual test can also
        reject a genuinely random sample. The weakness demonstrated here is <em>structural</em>:
        the secret relationship between P and Q allows state recovery even when a sample
        passes the displayed checks. Statistical testing cannot replace review of the
        construction and trust in its constants.
      </p>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--amber-warn);margin:0 0 0.5rem">Demo vs. Reality</h2>
      <h3 style="font-family:var(--font-mono);font-size:0.85rem;margin-bottom:0.5rem">Simplified request lifecycle</h3>
      <p style="margin-bottom:0.75rem">
        Each Generate click requests one 240-bit block. The model keeps the output-round state
        for the next click. Archived January 2012 SP 800-90A §10.3.1.4 step 14 instead applies
        another P multiplication at the end of every request; its step 10 increments the counter
        for every output block. Our counter starts at 1 and counts requests, resets to 1 on
        Reseed, and never enforces a reseed interval. Prediction here follows the model's
        continuous rounds, not the standard's complete request lifecycle.
      </p>
      <p style="margin-bottom:0.75rem">
        Seeding reduces SHA-256(entropy) to a scalar; reseeding adds SHA-256(entropy) to the old
        scalar and reduces again. This is not the standard's Hash_df construction. Nonce,
        personalization and additional input are ignored. The shared API's securityStrength
        field does not select P-384 or P-521: this demo always uses P-256, and the field is
        not a claim of 256-bit security. This model is educational and must not be used in production.
      </p>
      <p style="margin-bottom:0.75rem">
        This demo's Reseed button updates its one scalar state and clears the displayed predictions.
        That is a property of this model, not proof that adding entropy necessarily repairs a real PRNG.
        Real implementations can have buffers, counters and other security-critical state: recovery
        requires sufficient fresh entropy and a correct update of all of that state.
      </p>
      <p style="margin-bottom:0.5rem">
        This demonstration uses a <strong>known demo backdoor scalar</strong> — we pick our own
        <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">e</code>
        and compute <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">Q = e · P</code>
        ourselves. This proves the attack mechanism works mathematically.
      </p>
      <p style="margin-bottom:1rem">
        We do <strong>not</strong> claim to have recovered the actual scalar relationship between
        NIST's published P and Q values. The real NIST Q point is shown below for reference, but
        the attack runs against our demo Q. The real-world implication is this: whoever chose
        the NIST Q point — and the NSA is widely believed to have done so — would have known
        <code style="font-size:0.8rem;background-color:var(--bg-secondary);padding:2px 5px">e</code>
        and could have silently exploited every system that used the standard constants.
      </p>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--amber-warn);margin:0 0 0.5rem">What the Evidence Proves</h2>
      <p style="margin-bottom:0.75rem">
        This page's HMAC-DRBG implementation is checked against five selected NIST CAVS
        HMAC-SHA-256 vectors. Ye et al. separately machine-checked HMAC-DRBG Generate and Update
        under stated assumptions and proved functional correctness for mbedTLS 2.1.1. Their paper
        explicitly does not prove Instantiate or Reseed security, fork safety, additional-input
        properties or side-channel resistance, and it is not a proof about this TypeScript code.
      </p>
      <p style="margin-bottom:1rem">
        Robust-DRBG models also ask about recovery after compromise and preservation under state
        exposure or modification, with explicit entropy and query bounds. The cited 2025 proof and
        attacks concern Sponge-DRBG and POSDRBG in an ideal-permutation/min-entropy model, not the
        HMAC or Dual_EC-style implementations here.
      </p>

      <div style="border:1px solid var(--border-accent);padding:0.75rem;margin-bottom:1rem;font-family:var(--font-mono);font-size:0.68rem;line-height:1.7;overflow-wrap:anywhere">
        <div style="color:var(--text-muted);margin-bottom:0.4rem">THE CONSTANTS</div>
        <div><span style="color:var(--green-clean)">P</span> (P-256 generator).x = ${shortHex(NIST_P.x)}</div>
        <div><span style="color:var(--amber-warn)">NIST&nbsp;Q</span> (published).x&nbsp;= ${shortHex(NIST_Q.x)}</div>
        <div><span style="color:var(--red-corrupt)">demo&nbsp;Q</span> = e·P, e = ${shortHex(DEMO_BACKDOOR_E)}</div>
        <div style="margin-top:0.5rem;color:${trapdoorHolds ? 'var(--green-clean)' : 'var(--red-corrupt)'}">
          ${trapdoorHolds ? '✓' : '✗'} trapdoor verified live: d·(demo&nbsp;Q) = P&nbsp;&nbsp;(d = e⁻¹ mod n)
        </div>
        <div style="color:var(--text-muted);margin-top:0.3rem">d·Q computed just now → x = ${shortHex(dQ.x)} (= P.x)</div>
      </div>

      <h2 style="font-family:var(--font-mono);font-size:0.9rem;color:var(--text-secondary);margin:0 0 0.5rem">References</h2>
      <ul style="list-style:none;padding:0;font-family:var(--font-mono);font-size:0.75rem;color:var(--blue-info)">
        <li style="margin-bottom:0.3rem">
          <a href="https://eprint.iacr.org/2007/048" target="_blank" rel="noopener" style="color:inherit">
            Brown &amp; Gjøsteen — "A Security Analysis of the NIST SP 800-90 Elliptic Curve RNG" (2007)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://arxiv.org/abs/1708.08542" target="_blank" rel="noopener" style="color:inherit">
            Ye et al. — "Verified Correctness and Security of mbedTLS HMAC-DRBG" (2017)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://doi.org/10.1145/2660267.2660377" target="_blank" rel="noopener" style="color:inherit">
            Cornejo &amp; Ruhault — "Characterization of Real-Life PRNGs under Partial State Corruption" (2014)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://eprint.iacr.org/2025/951" target="_blank" rel="noopener" style="color:inherit">
            Chung et al. — "Enhancing Provable Security and Efficiency of Permutation-based DRBGs" (2025)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-90a.pdf#page=76" target="_blank" rel="noopener" style="color:inherit">
            Archived January 2012 SP 800-90A §10.3.1.4 (historical lifecycle, not implemented in full here)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://csrc.nist.gov/publications/detail/sp/800-90a/rev-1/final" target="_blank" rel="noopener" style="color:inherit">
            NIST SP 800-90A Rev 1 (post-withdrawal, Dual_EC removed)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://projectbullrun.org/dual-ec/documents/dual-ec-20150731.pdf" target="_blank" rel="noopener" style="color:inherit">
            Bernstein, Lange, Niederhagen — "Dual EC: A Standardized Back Door" (2015)
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://www.nytimes.com/2013/09/06/us/nsa-foils-much-internet-encryption.html" target="_blank" rel="noopener" style="color:inherit">
            Perlroth, Larson &amp; Shane — "N.S.A. Able to Foil Basic Safeguards of Privacy on Web",
            New York Times, 5 September 2013 (source of "appear to confirm")
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://www.reuters.com/article/us-usa-security-rsa-idUSBRE9BJ1C220131220/" target="_blank" rel="noopener" style="color:inherit">
            Reuters (2013) — "Secret contract tied NSA and security industry pioneer"
          </a>
        </li>
        <li style="margin-bottom:0.3rem">
          <a href="https://rump2007.cr.yp.to/15-shumow.pdf" target="_blank" rel="noopener" style="color:inherit">
            Shumow & Ferguson — "On the Possibility of a Back Door in the NIST SP800-90 Dual Ec Prng" (2007)
          </a>
        </li>
      </ul>
    </div>
  `;

  const closeBtn = document.createElement('button');
  closeBtn.className = 'btn';
  closeBtn.textContent = 'Close';
  closeBtn.style.marginTop = '1rem';
  closeBtn.setAttribute('aria-label', 'Close about modal');
  const previousFocus = document.activeElement as HTMLElement | null;
  function restoreFocus() { previousFocus?.focus(); }
  closeBtn.addEventListener('click', () => { backdrop.remove(); restoreFocus(); });

  content.appendChild(closeBtn);
  backdrop.appendChild(content);
  document.body.appendChild(backdrop);

  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) { backdrop.remove(); restoreFocus(); } });
  document.addEventListener('keydown', function handler(e) {
    if (e.key === 'Escape') { backdrop.remove(); restoreFocus(); document.removeEventListener('keydown', handler); }
    if (e.key === 'Tab') { trapFocus(e, content); }
  });

  closeBtn.focus();
}

/** Trap focus inside a container for modal accessibility (WCAG 2.4.3) */
function trapFocus(e: KeyboardEvent, container: HTMLElement): void {
  const focusable = container.querySelectorAll<HTMLElement>(
    'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
  );
  if (focusable.length === 0) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

/** Announce a message to screen readers */
function announce(message: string): void {
  const el = document.getElementById('sr-announcer');
  if (el) {
    el.textContent = '';
    requestAnimationFrame(() => { el.textContent = message; });
  }
}
