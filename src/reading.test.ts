import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup } from './reading';

describe('Further reading data', () => {
  it('pins four verified DOIs and one official source in exhibit order', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => 'doi' in paper ? paper.doi : paper.url)).toEqual([
      'https://eprint.iacr.org/2007/048',
      '10.1145/3133956.3133974',
      '10.1145/2660267.2660377',
      '10.6028/NIST.SP.800-90Ar1',
      '10.1007/978-3-032-01901-1_15',
    ]);
    expect(Object.values(READING_DATA.papers).map((paper) => paper.library)).toEqual([
      'CL283', 'ARX-1708.08542v1', 'CL11360', 'CL11482', 'CL7161',
    ]);
  });

  it('names real exhibit ids, keeps notes fraction-free and renders matching DOI text', () => {
    const ids = new Set(['dual-ec-model-scope', 'generator-comparison', 'attack-container', 'statistics-section', 'challenge']);
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(ids.has(id), id).toBe(true);
      for (const entry of entries) expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
    }
    const markup = readingSectionMarkup();
    expect(markup).toContain('>Further reading</h2>');
    for (const paper of Object.values(READING_DATA.papers)) {
      if ('doi' in paper) {
        expect(markup).toContain(`href="https://doi.org/${paper.doi}"`);
        expect(markup).toContain(`>doi:${paper.doi}</a>`);
      } else {
        expect(markup).toContain(`href="${paper.url}"`);
        expect(markup).toContain('>Official source (no DOI)</a>');
      }
    }
  });
});
