import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). Relevant sections
 * of the five entries dated 13 December 2026 were read from the Master Catalog copies, and their
 * DOI metadata was verified that day; the IACR paper has no verified DOI. The three entries dated
 * 24 December 2026 were checked against OpenAlex (docs/doi-verification.json). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at two sources from inside its own panel: the Further reading
 * entries with these keys (DOI, or official source), under the short names the card's links show. */
const DUAL_EC_ANALYSIS = 'https://eprint.iacr.org/2007/048';
const STANDARD = '10.6028/NIST.SP.800-90Ar1';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [DUAL_EC_ANALYSIS]: 'Brown and Gjøsteen (2007)',
  [STANDARD]: 'Barker and Kelsey (2015)',
};

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === key);
  if (!record) throw new Error(`The Challenge cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short: SHORT_NAMES[key]!,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** The Further reading entries the Challenge card cites, with the card's own sentence. The same
 * sentences close those entries' notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: DUAL_EC_ANALYSIS, why: 'A security analysis of the elliptic-curve generator that this Challenge models.' },
    { paper: STANDARD, why: 'The 2015 revision of the standard no longer contains Dual_EC_DRBG; read it for the generators that remain.' },
  ],
} as const;

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
