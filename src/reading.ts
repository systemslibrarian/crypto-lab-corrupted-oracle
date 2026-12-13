import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the Master Catalog copies. DOI metadata
 * was verified on 13 December 2026; the IACR paper has no verified DOI. */
export const READING_DATA = {
  papers: {
    dualEcAnalysis: {
      url: 'https://eprint.iacr.org/2007/048',
      cite: 'Daniel R. L. Brown and Kristian Gjøsteen, “A Security Analysis of the NIST SP 800-90 Elliptic Curve Random Number Generator,” IACR Cryptology ePrint Archive, Report 2007/048, 2007',
      short: 'Brown and Gjøsteen (2007)',
      library: 'CL283',
      checkedUtc: '2026-12-13',
    },
    hmacProof: {
      doi: '10.1145/3133956.3133974',
      cite: 'Katherine Q. Ye, Matthew Green, Naphat Sanguansin, Lennart Beringer, Adam Petcher and Andrew W. Appel, “Verified Correctness and Security of mbedTLS HMAC-DRBG,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 2007–2020',
      short: 'Ye et al. (2017)',
      library: 'ARX-1708.08542v1',
      checkedUtc: '2026-12-13',
    },
    partialState: {
      doi: '10.1145/2660267.2660377',
      cite: 'Mario Cornejo and Sylvain Ruhault, “Characterization of Real-Life PRNGs under Partial State Corruption,” Proceedings of the 2014 ACM SIGSAC Conference on Computer and Communications Security, 2014, pp. 1004–1015',
      short: 'Cornejo and Ruhault (2014)',
      library: 'CL11360',
      checkedUtc: '2026-12-13',
    },
    standard: {
      doi: '10.6028/NIST.SP.800-90Ar1',
      cite: 'Elaine B. Barker and John M. Kelsey, “Recommendation for Random Number Generation Using Deterministic Random Bit Generators,” NIST Special Publication 800-90A Revision 1, 2015',
      short: 'Barker and Kelsey (2015)',
      library: 'CL11482',
      checkedUtc: '2026-12-13',
    },
    robustDrbg: {
      doi: '10.1007/978-3-032-01901-1_15',
      cite: 'Woohyuk Chung, Seongha Hwang, Hwigyeom Kim and Jooyoung Lee, “Enhancing Provable Security and Efficiency of Permutation-Based DRBGs,” Lecture Notes in Computer Science, 2025, pp. 467–496',
      short: 'Chung et al. (2025)',
      library: 'CL7161',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    'dual-ec-model-scope': [
      { paper: 'standard', why: 'Sections eight through ten define the retained DRBG lifecycle and make clear which historical Dual_EC details this page does not implement.' },
      { paper: 'partialState', why: 'The real-implementation study shows why one recovered scalar is not automatically every security-critical state component.' },
    ],
    'generator-comparison': [
      { paper: 'hmacProof', why: 'The proof and functional-correctness scope separates selected HMAC-DRBG guarantees from Instantiate, Reseed, fork and side-channel claims.' },
      { paper: 'robustDrbg', why: 'The recovery and preservation definitions show how explicit entropy and query assumptions differ from a visual generator comparison.' },
    ],
    'attack-container': [
      { paper: 'dualEcAnalysis', why: 'The point-completion and secret-relation analysis is the mathematical mechanism reconstructed by the trapdoor theater.' },
    ],
    'statistics-section': [
      { paper: 'robustDrbg', why: 'The security model asks recovery and preservation questions that sample-level statistical tests cannot answer.' },
    ],
    challenge: [
      { paper: 'dualEcAnalysis', why: 'Its truncated-coordinate analysis explains the exhaustive missing-prefix scan and the second output’s candidate check.' },
      { paper: 'standard', why: 'The standard’s state-machine boundary is why the Challenge is explicitly limited to this page’s continuous teaching recurrence.' },
    ],
  },
  labels: {
    'dual-ec-model-scope': 'Model scope',
    'generator-comparison': 'Generator comparison',
    'attack-container': 'Trapdoor attack theater',
    'statistics-section': 'Statistical tests',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
