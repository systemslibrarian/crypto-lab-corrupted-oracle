// @vitest-environment happy-dom
import { beforeAll, describe, expect, it } from 'vitest';

import page from '../index.html?raw';
import { EXHIBIT_NOTES, READING_LIST, withReading } from './reading';
import { initUI } from './ui/panels';

/** The exhibits the notes name, with the element id of each on the page. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Model scope': 'dual-ec-model-scope',
  'Generator comparison': 'generator-comparison',
  'Trapdoor attack theater': 'attack-container',
  'Statistical tests': 'statistics-section',
  Challenge: 'challenge',
};

const markup = page.slice(
  page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
  page.indexOf('<!-- END GENERATED FURTHER READING -->'),
);

describe('Further reading data', () => {
  beforeAll(async () => {
    document.body.innerHTML = '<div id="app"></div>';
    await initUI();
  });

  it('pins seven verified DOIs and one official source in reading order', () => {
    expect(READING_LIST.map((record) => record.doi ?? record.officialSource)).toEqual([
      'https://eprint.iacr.org/2007/048',
      '10.1007/978-3-662-49301-4_17',
      '10.1145/2976749.2978395',
      '10.1007/978-3-662-46800-5_5',
      '10.1145/3133956.3133974',
      '10.1145/2660267.2660377',
      '10.6028/NIST.SP.800-90Ar1',
      '10.1007/978-3-032-01901-1_15',
    ]);
    expect(READING_LIST.map((record) => record.catalogId)).toEqual([
      'CL283', 'CL224', 'CL225', 'CL385', 'ARX-1708.08542v1', 'CL11360', 'CL11482', 'CL7161',
    ]);
  });

  it('names real exhibit ids, keeps notes fraction-free and renders matching DOI text', () => {
    const named = new Set<string>();
    for (const record of READING_LIST) {
      for (const label of record.label.split(', ')) {
        named.add(label);
        expect(record.note).toContain(`${label}: `);
        expect(document.getElementById(EXHIBIT_IDS[label] ?? ''), label).not.toBeNull();
      }
      expect(record.note).not.toMatch(/\b\d+\.\d+\b/);
    }
    expect([...named].sort()).toEqual(Object.keys(EXHIBIT_IDS).sort());
    expect(markup).toContain('>Further reading</h2>');
    for (const record of READING_LIST) {
      if (record.doi) {
        expect(markup).toContain(`href="https://doi.org/${record.doi}"`);
        expect(markup).toContain(`>doi:${record.doi}</a>`);
      } else {
        expect(markup).toContain(`href="${record.officialSource}"`);
        expect(markup).toContain('>Official source (no DOI)</a>');
      }
    }
  });

  it('gives the Challenge card the two entries whose notes close with its sentences', () => {
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.links).toEqual([
      { href: 'https://eprint.iacr.org/2007/048', label: 'Brown and Gjøsteen (2007), official source (no DOI)' },
      { href: 'https://doi.org/10.6028/NIST.SP.800-90Ar1', label: 'Barker and Kelsey (2015), via its DOI' },
    ]);
    expect(card.notes).toHaveLength(EXHIBIT_NOTES.challenge.length);
    for (const [index, { paper, why }] of EXHIBIT_NOTES.challenge.entries()) {
      const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === paper)!;
      expect(record.note.endsWith(`Challenge: ${why}`)).toBe(true);
      expect(card.notes![index]).toBe(`Read: ${record.citation} ${why}`);
    }
  });
});
