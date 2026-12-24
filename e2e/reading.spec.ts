import { expect, test } from '@playwright/test';

const LINKS = [
  ['Official source (no DOI)', 'https://eprint.iacr.org/2007/048'],
  ['doi:10.1007/978-3-662-49301-4_17', 'https://doi.org/10.1007/978-3-662-49301-4_17'],
  ['doi:10.1145/2976749.2978395', 'https://doi.org/10.1145/2976749.2978395'],
  ['doi:10.1007/978-3-662-46800-5_5', 'https://doi.org/10.1007/978-3-662-46800-5_5'],
  ['doi:10.1145/3133956.3133974', 'https://doi.org/10.1145/3133956.3133974'],
  ['doi:10.1145/2660267.2660377', 'https://doi.org/10.1145/2660267.2660377'],
  ['doi:10.6028/NIST.SP.800-90Ar1', 'https://doi.org/10.6028/NIST.SP.800-90Ar1'],
  ['doi:10.1007/978-3-032-01901-1_15', 'https://doi.org/10.1007/978-3-032-01901-1_15'],
] as const;

test('Further reading is visible outside main with pinned matching links', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main') === null)).toBe(true);
  const links = section.locator('a');
  await expect(links).toHaveCount(LINKS.length);
  for (let index = 0; index < LINKS.length; index += 1) {
    await expect(links.nth(index)).toHaveText(LINKS[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', LINKS[index]![1]);
  }
  await expect(section.locator('ul > li')).toHaveCount(LINKS.length);
});

test('Further reading remains visible when a Challenge deep link is active', async ({ page }) => {
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
  await expect(page.locator('#further-reading')).toBeVisible();
  await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
});

test('the old address #lecture-reading still lands on Further reading, under the top bar', async ({ page }) => {
  await page.goto('./#lecture-reading');
  await expect(page).toHaveURL(/#further-reading$/);
  // The Challenge above loads by itself and pushes the list down; the page lands again after it.
  await expect(page.locator('#student-code')).toBeAttached({ timeout: 180_000 });
  await expect(page.locator('#further-reading > h2')).toBeInViewport();
  const bar = (await page.locator('header.cl-topbar').boundingBox())!;
  await expect.poll(async () => (await page.locator('#further-reading').boundingBox())!.y).toBeGreaterThanOrEqual(bar.height - 1);
});
