import { expect, test } from '@playwright/test';

test('student-facing claims preserve the state-continuity and evidence boundaries', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true');

  const body = page.locator('body');
  await expect(body).toContainText('while that state continued without a successful fresh-entropy reseed');
  await expect(body).toContainText('five selected NIST CAVS vectors');
  const algorithms = page.getByRole('region', { name: 'Algorithm comparison panels' });
  await expect(algorithms).toContainText('Educational design · ChaCha20 primitive');
  await expect(algorithms).toContainText('The RFC 8439 §2.3.2 test checks the block function.');
  await expect(body).toContainText('not a formal verification of this implementation');

  const model = page.getByRole('note', { name: 'Dual_EC model limits' });
  await expect(model).toContainText('sufficient fresh entropy');
  await expect(model).toContainText('every security-critical part of its state');

  const robustness = page.locator('#robustness-scope');
  await expect(robustness).toContainText('recover after compromise');
  await expect(robustness).toContainText('ideal-permutation and min-entropy assumptions');
  await expect(robustness).toContainText('does not prove either implementation on this page');

  await expect(body).not.toContainText('every "random" number it would ever produce');
  await expect(body).not.toContainText('predict every future output');

  await page.locator('#btn-about').click();
  const about = page.getByRole('dialog');
  await expect(about).toContainText('not proof that adding entropy necessarily repairs a real PRNG');
  await expect(about).toContainText('does not prove Instantiate or Reseed security');
  await expect(about).toContainText('not a proof about this TypeScript code');
  await expect(about).toContainText('Sponge-DRBG and POSDRBG');
  await expect(about.locator('a[href="https://arxiv.org/abs/1708.08542"]')).toHaveCount(1);
  await expect(about.locator('a[href="https://doi.org/10.1145/2660267.2660377"]')).toHaveCount(1);
  await expect(about.locator('a[href="https://eprint.iacr.org/2025/951"]')).toHaveCount(1);
});
