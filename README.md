# crypto-lab-corrupted-oracle

## What It Is

Corrupted Oracle compares **HMAC-DRBG** (NIST SP 800-90A §10.1.2) and an educational **ChaCha20-based generator** (using the RFC 8439 primitive) with a **simplified Dual_EC-style educational model**. The model uses real P-256 elliptic curve arithmetic and a live trapdoor attack inspired by the historical Dual_EC_DRBG construction. It is not an implementation of the complete January 2012 SP 800-90A §10.3.1 lifecycle. It shows why passing statistical tests does not establish unpredictability: knowledge of the secret relationship between P and Q can recover the model's internal state and predict subsequent output until reseeding. Its **Challenge** asks you to write the trapdoor attack yourself in Python: from two blocks of a generator started in a fresh random state, and the trapdoor d, predict the third block exactly.

## Model Scope

The page states these limits above the generator controls and in **ABOUT**:

- A 240-bit Generate click keeps the output-round state. The model omits the extra `s = x(s·P)` at the end of each request in [archived January 2012 SP 800-90A §10.3.1.4 step 14](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-90a.pdf#page=76). A second request therefore differs from the historical standard's recurrence.
- The counter starts/resets at 1 and counts requests. The historical process increments per output block (step 10). No reseed interval is enforced; `reseedRequired` is always false.
- Instantiation uses `SHA-256(entropy) mod (n-1) + 1`; reseeding uses `(oldScalar + SHA-256(entropy)) mod (n-1) + 1`. These are not the standard's `Hash_df` constructions. Nonce, personalization and additional input are ignored.
- All `securityStrength` values use P-256. The field does not select another curve or establish 192/256-bit security. Requests trim to `ceil(bits/8)` bytes; the UI requests exactly 240 bits.
- The demo Q is `e·P` for a known scalar. Published NIST Q is shown only as a reference. Recovery follows this model's continuous output rounds; full-standard request-boundary accounting is not implemented.
- Three of the sources under [Further Reading](#further-reading) have a scope of their own. Ye et al.: the paper's Generate/Update and mbedTLS 2.1.1 scope does not establish this repository's complete lifecycle. Cornejo and Ruhault: real implementations can hold security-critical state beyond the single scalar this teaching model displays. Chung et al.: its recovery and preservation results concern Sponge-DRBG and POSDRBG under explicit ideal-permutation and entropy assumptions, not this page's generators.

Dual_EC_DRBG was removed in [SP 800-90A Rev. 1 (June 2015)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final). Do not use this educational model in production or copy it as a conforming DRBG.

## When to Use It

- **Teaching the Dual\_EC\_DRBG backdoor** — the demo runs real EC math in the browser so students can see state recovery happen live, not just read about it.
- **Demonstrating why statistical tests are insufficient** — backdoored output can pass the four illustrated SP 800-22 tests (Frequency, Block Frequency, Runs, Longest Run). Individual random samples can also fail. Passing tests does not establish unpredictability or exclude a trapdoor; see [NIST SP 800-22's testing limits](https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final).
- **Comparing DRBG constructions side by side** — HMAC-DRBG, ChaCha20-DRBG, and the Dual_EC-style model generate output in parallel so you can compare their measured samples and different security properties.
- **Illustrating supply-chain trust in cryptographic standards** — the demo makes concrete what it means for a standards body to publish compromised constants.
- **Do not use any code from this project in production** — the Dual\_EC\_DRBG implementation is intentionally backdoored for educational purposes and the demo DRBGs are not hardened for real-world use.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-corrupted-oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)**

Generate random output from all three DRBGs, run NIST SP 800-22 statistical tests against each, and trigger the Dual\_EC\_DRBG backdoor attack to watch the attacker brute-force 2¹⁶ candidates, recover internal state from **two** consecutive intercepted blocks, and predict your next Generate click before you make it. You can reseed any generator and view bit heatmaps comparing output from all three algorithms — the heatmaps are painted in one colour for all three, because tinting the backdoored one red would draw a difference the bytes do not contain. The closing verdict is the tally of how many predictions actually matched, so a failed recovery reads as a failure. The curve arithmetic is real NIST P-256 with the real generator P; NIST's published Q is replaced by a demo point `Q = e·P` whose scalar we chose, since the attack needs the trapdoor — the page states this above the panels, and shows the unused real Q under **ABOUT**.

The exhibits, in page order (the numbered strip at the top links to 1 to 5), are:

1. **KAT and model scope** — inspect selected known-answer checks, the demonstration points and the exact differences from the historical DRBG lifecycle.
2. **Generator comparison** — generate HMAC-based, ChaCha20-based and simplified Dual_EC-style samples side by side, with their actual output bytes and bit maps.
3. **Trapdoor attack theater** — intercept two consecutive truncated blocks, complete the missing coordinate bits with real P-256 arithmetic and compare ten predicted future outputs with the generator's continuation.
4. **Statistical tests** — run four illustrated SP 800-22 tests while keeping their sample-level results separate from a construction-level security claim.
5. **Challenge** — write `predict(scenario) -> bytes` in Python. `scenario.info()` gives blocks 1 and 2, P, the demo Q and the trapdoor d (d·Q = P); you return block 3 (30 bytes). Your program completes the 16 missing bits of block 1, lifts each candidate to a curve point R, computes d·R to get the generator's next state, keeps the state that reproduces block 2, and runs one more round. To keep each game inside the 4-second limit, the 16 missing bits of block 1 are always a number below 16 (the page says so). The worked solution should win every game; without d, a random 30-byte answer wins with probability 2<sup>-240</sup>. The downloadable `python/` kit plays the same game on your own computer.
6. **Further reading** — eight primary sources connect the comparison, trapdoor mechanism, lifecycle boundary and robustness claims to the literature.

## What Can Go Wrong

- Trusting a generator because one sample passes statistical tests: the Dual_EC-style model can pass these four checks yet remain predictable to the trapdoor holder. This is not the full SP 800-22 battery or a certification of security.
- Adopting unverifiable "magic constants": when generator constants cannot be independently re-derived, a standards body or vendor can embed a trapdoor that users can never detect from the output alone.
- DRBG state compromise without recovery: after enough consecutive raw output identifies the recovered state, an attacker can predict subsequent output while state continuity is preserved. Recovery requires a successful reseed with sufficient fresh entropy and a correct update of all security-critical state; merely injecting some entropy is not a universal repair.
- Insufficient entropy at seed time: a DRBG is only as strong as its seed, so low-entropy or predictable seeding makes the output guessable regardless of the algorithm.
- Output-truncation assumptions: Dual\_EC's relatively small truncation left enough bits in each block to make state recovery cheap for the trapdoor holder.

## Real-World Usage

- HMAC-DRBG, Hash-DRBG, and CTR-DRBG are the mechanisms retained by NIST SP 800-90A Rev. 1 and appear in cryptographic libraries and validated modules; deployments choose and wrap them with their own entropy and lifecycle rules.
- Some operating systems and runtimes use ChaCha-family primitives inside evolving random subsystems, but those designs are not the classroom generator on this page and are not specified by RFC 8439 alone.
- Dual\_EC\_DRBG was a published NIST standard that shipped in products such as RSA BSAFE and Juniper ScreenOS before being withdrawn over the backdoor concerns this demo reconstructs — a real cautionary tale in standards trust.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-corrupted-oracle
cd crypto-lab-corrupted-oracle
npm install
npm run dev
```

The pinned Pyodide runtime is self-hosted under this lab's Pages base path and is fetched only on the first Challenge Run. The downloadable dependency-free `python/` kit mirrors the browser contract:

```bash
cd python
python3 run_game.py starters/predict.py
python3 run_game.py solutions/trapdoor_prediction.py --trials 10
cd ..
npm run test:python
```

## Verifying the Cryptography

Don't take the demo's word for it — the math is checked by an automated test suite:

```bash
npm test
```

Use Node 22.13 or later (CI uses Node 22). The independent Node controls erase
TypeScript types in an isolated temporary directory; they add no dependency or
browser debug interface. `npm run build` checks types and builds the site;
`npm run test:a11y -- --retries=0` runs all configured functional and accessibility
browser checks, including desktop/mobile model disclosures. `npm test` runs
53 Vitest tests, seven independent Node controls and the Python kit's 12 tests;
Playwright lists 30 production-browser tests. `npm run test:challenge-mutation` makes 13
deliberate mistakes in the Challenge game (each part of the win rule, each limit, the fresh
randomness and what `info()` discloses), proves that each one changes the production artifact
and makes its named test fail, and verifies exact restoration.

The suite verifies, against authoritative sources:

- **HMAC-DRBG** reproduces the five bundled NIST CAVS 14.3 `HMAC_DRBG(SHA-256)` known-answer vectors (PR=False, Count 0–4). These selected vectors check concrete behavior; they are not formal verification of this TypeScript implementation or its whole lifecycle.
- **ChaCha20** reproduces the RFC 8439 §2.3.2 keystream test vector.
- **P-256** arithmetic is correct: the generator has the right order (`n·G = ∞`), and both the standard generator P and the published constant Q lie on the curve.
- **The trapdoor holds**: `d·Q = P`, where `d = e⁻¹ mod n` and `Q = e·P` — this is the relationship that turns intercepted output back into internal state.
- **The end-to-end attack** recovers the generator's state from two consecutive output blocks and predicts subsequent output exactly while that state remains continuous.
- **Independent request-boundary controls** use Node/OpenSSL `prime256v1`, not the lab's arithmetic or attacker. They reproduce scalar 12345's output-round state and the historical standard's different final state, compare subsequent requests, and check multi-block counters and simplified seeding/reseeding. These tests document the model's limits; they do not assert NIST conformance.
- **The statistical tests have a working failing tail.** Block Frequency's p-value is checked against the closed-form χ² upper tail at 8 df (χ² = 15.5 → p = 0.05012205) and against an all-zero input, which must fail. It previously returned p = 1.000000 → PASS for that input, because the incomplete-gamma series was truncated at 200 terms and could not reach the tail; the tail is now evaluated by continued fraction.
- **Sample outcomes are retained rather than retried until green.** Fixed predictable synthetic fixtures cover a passing battery and a failing Runs result. Browser checks compare every measured badge with its p-value and confirm that Run Tests on unchanged state repeats the same sample: it samples copies so it cannot consume the learner's next-click prediction. Use Generate or Reseed to change the sampled state.
- **The bit heatmap is a function of the bytes only.** Identical bytes render identical markup whichever generator supplied them, and the grid is sized to the data rather than zero-padded to a fixed 16×16 (which gave the 30-byte Dual_EC block a permanent all-dark bottom row).
- **The attack verdict is the match tally.** "TOTAL COMPROMISE" appears only when every prediction compared equal; a mismatch prints the measured count and says the recovery did not fully succeed.
- **The Python Challenge mirrors the game independently.** Browser TypeScript and native Python reproduce one pinned P-256 fixture, show that each game's blocks are exactly the generator's own rounds, and refuse the same wrong answers and calls (not bytes, not 30 bytes, an argument to `info()`, a ninth `info()` call). The worked solution wins fresh games and the same program without d never does. Browser tests also cover lazy runtime loading, time-outs, stale-result retirement, duplicate runs, fragment sharing and both legacy anchors.

A note on speed: the backdoor search is genuinely cheap — in optimized native code it finishes in well under a second. This project runs the same elliptic-curve math from scratch in the browser with plain `BigInt` (written for clarity, not speed), so the live attack takes tens of seconds and you can watch every candidate fall in real time. The cost to an attacker who holds the secret is trivial either way.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Trapdoor attack theater, Challenge.** Daniel R. L. Brown and Kristian Gjøsteen, “A Security Analysis of the NIST SP 800-90 Elliptic Curve Random Number Generator,” IACR Cryptology ePrint Archive, Report 2007/048, 2007. Published in Advances in Cryptology – CRYPTO 2007, Lecture Notes in Computer Science 4622, doi:10.1007/978-3-540-74143-5_26. [Official source (no DOI)](https://eprint.iacr.org/2007/048). Trapdoor attack theater: The point-completion and secret-relation analysis is the mathematical mechanism reconstructed by the trapdoor theater. Challenge: A security analysis of the elliptic-curve generator that this Challenge models.
- **Trapdoor attack theater.** Daniel J. Bernstein, Tanja Lange and Ruben Niederhagen, “Dual EC: A Standardized Back Door,” Lecture Notes in Computer Science, 2016, pp. 256–281. [doi:10.1007/978-3-662-49301-4_17](https://doi.org/10.1007/978-3-662-49301-4_17). Trapdoor attack theater: Traces the history of Dual EC, including suspicious changes to the standard, and explains how the back door works in real-life applications, the mechanism the Trapdoor attack theater rebuilds with its demonstration Q.
- **Trapdoor attack theater.** Stephen Checkoway, Jacob Maskiewicz, Christina Garman, Joshua Fried, Shaanan Cohney, Matthew Green, Nadia Heninger, Ralf-Philipp Weinmann, Eric Rescorla and Hovav Shacham, “A Systematic Analysis of the Juniper Dual EC Incident,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 468–479. [doi:10.1145/2976749.2978395](https://doi.org/10.1145/2976749.2978395). Trapdoor attack theater: Analyses Juniper ScreenOS, where a changed Dual EC curve point let whoever selected it passively decrypt VPN sessions, a deployed case of the trapdoor that the Trapdoor attack theater runs with its own chosen Q.
- **Statistical tests.** Yevgeniy Dodis, Chaya Ganesh, Alexander Golovnev, Ari Juels and Thomas Ristenpart, “A Formal Treatment of Backdoored Pseudorandom Generators,” Lecture Notes in Computer Science, 2015, pp. 101–126. [doi:10.1007/978-3-662-46800-5_5](https://doi.org/10.1007/978-3-662-46800-5_5). Statistical tests: Defines backdoored pseudorandom generators, in which whoever chose the instance holds a trapdoor that predicts future outputs, and builds such generators without the output biases of Dual EC; read it beside the Statistical tests exhibit, which warns that passing tests does not exclude a trapdoor.
- **Generator comparison.** Katherine Q. Ye, Matthew Green, Naphat Sanguansin, Lennart Beringer, Adam Petcher and Andrew W. Appel, “Verified Correctness and Security of mbedTLS HMAC-DRBG,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 2007–2020. [doi:10.1145/3133956.3133974](https://doi.org/10.1145/3133956.3133974). Generator comparison: The proof and functional-correctness scope separates selected HMAC-DRBG guarantees from Instantiate, Reseed, fork and side-channel claims.
- **Model scope.** Mario Cornejo and Sylvain Ruhault, “Characterization of Real-Life PRNGs under Partial State Corruption,” Proceedings of the 2014 ACM SIGSAC Conference on Computer and Communications Security, 2014, pp. 1004–1015. [doi:10.1145/2660267.2660377](https://doi.org/10.1145/2660267.2660377). Model scope: The real-implementation study shows why one recovered scalar is not automatically every security-critical state component.
- **Model scope, Challenge.** Elaine B. Barker and John M. Kelsey, “Recommendation for Random Number Generation Using Deterministic Random Bit Generators,” NIST Special Publication 800-90A Revision 1, 2015. [doi:10.6028/NIST.SP.800-90Ar1](https://doi.org/10.6028/NIST.SP.800-90Ar1). Model scope: Sections eight through ten define the retained DRBG lifecycle and make clear which historical Dual_EC details this page does not implement. Challenge: The 2015 revision of the standard no longer contains Dual_EC_DRBG; read it for the generators that remain.
- **Generator comparison, Statistical tests.** Woohyuk Chung, Seongha Hwang, Hwigyeom Kim and Jooyoung Lee, “Enhancing Provable Security and Efficiency of Permutation-Based DRBGs,” Lecture Notes in Computer Science, 2025, pp. 467–496. [doi:10.1007/978-3-032-01901-1_15](https://doi.org/10.1007/978-3-032-01901-1_15). Generator comparison: The recovery and preservation definitions show how explicit entropy and query assumptions differ from a visual generator comparison. Statistical tests: The security model asks recovery and preservation questions that sample-level statistical tests cannot answer.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [DRBG Arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/)
- [VRF Gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/)
- [Phantom Vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)

<!-- END GENERATED RELATED DEMOS -->

How the related labs connect to this one:

- [crypto-lab-drbg-arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/) — HMAC_DRBG, CTR_DRBG, and Hash_DRBG (NIST SP 800-90A) compared head to head.
- [crypto-lab-vrf-gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/) — verifiable random functions and VDFs, randomness you can prove rather than trust.
- [crypto-lab-phantom-vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/) — HMAC-DRBG with rejection sampling in an applied key-derivation setting.
- [crypto-lab-chacha20-stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/) — the ChaCha20 keystream that the ChaCha20-DRBG in this demo is built on.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
