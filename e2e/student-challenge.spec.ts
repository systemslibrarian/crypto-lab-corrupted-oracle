import { expect, test, type Page } from '@playwright/test';

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials = 10): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Challenge', () => {
  test.setTimeout(300_000);

  test('standard identity, order, final placement, lazy runtime and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('main > section').last()).toHaveId('challenge');
    expect(pythonRequests).toEqual([]);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Predict');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def predict\(scenario\) -> bytes:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual([
      'title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit',
    ]);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'corrupted-oracle-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('the worked trapdoor solution wins, the blind starter loses, and the control without d never wins', async ({ page }) => {
    await enter(page);
    expect(await runBatch(page)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Prediction did not match');
    await expect(page.locator('#student-trial')).toContainText('Your 30 bytes are not the third block.');
    await loadWorked(page);
    const worked = await page.locator('#student-code').inputValue();
    expect(await runBatch(page, 10)).toBe(10);
    await expect(page.locator('#student-trial')).toContainText('Third block predicted');
    await expect(page.locator('#student-stat-explanation')).toContainText('fresh random state');
    // Control: the same program without the trapdoor step (it uses x(R) itself as the next state).
    const control = worked.replace('mul(d, R)[0]', 'R[0]');
    expect(control).not.toBe(worked);
    await page.locator('#student-code').fill(control);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('no value of the missing bits gave block 2');
    await expect(page.locator('#student-wins')).toHaveText('0');
  });

  test('a returned block that the game showed loses with its own explanation', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def predict(scenario) -> bytes:\n    return scenario.info()["output_2"]\n');
    expect(await runBatch(page)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('You returned block 2, which the game showed you.');
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicate submissions are ignored', async ({ page }) => {
    await enter(page);
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def predict(scenario) -> bytes:\n    return b"changed"\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  async function expectErrors(page: Page, cases: readonly (readonly [string, string])[]): Promise<void> {
    for (const [source, message] of cases) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
  }

  test('wrong return types and sizes end the game as an error', async ({ page }) => {
    await enter(page);
    await expectErrors(page, [
      ['def predict(scenario) -> bytes:\n    return "not bytes"\n', 'must return bytes'],
      ['def predict(scenario) -> bytes:\n    return list(bytes(30))\n', 'must return bytes'],
      ['def predict(scenario) -> bytes:\n    return bytes(29)\n', 'must return exactly 30 bytes, but it returned 29.'],
    ]);
  });

  test('wrong info arguments, a ninth info call, unknown methods and exceptions end the game as an error', async ({ page }) => {
    await enter(page);
    await expectErrors(page, [
      ['def predict(scenario) -> bytes:\n    scenario.info(None)\n    return bytes(30)\n', 'Call scenario.info() with no arguments.'],
      ['def predict(scenario) -> bytes:\n    try:\n        scenario.info(1)\n    except Exception:\n        pass\n    return bytes(30)\n', 'Call scenario.info() with no arguments.'],
      ['def predict(scenario) -> bytes:\n    for _ in range(9):\n        scenario.info()\n    return bytes(30)\n', 'This game allows at most 8 calls'],
      ['def predict(scenario) -> bytes:\n    scenario.scan_prefixes(list(range(4096)))\n    return bytes(30)\n', "has no method 'scan_prefixes'"],
      ["def predict(scenario) -> bytes:\n    raise ValueError('student boom')\n", 'student boom'],
    ]);
  });

  test('a time-out ends the game, and an oversized program is not shared', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def predict(scenario) -> bytes:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def predict(scenario) -> bytes:\n    return b"x" * 30\n');
    await runBatch(page);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef predict(scenario) -> bytes:\n    return b"x" * 30\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('the quick reference names scenario.info() and the 30-byte answer, and the code shows no ligatures', async ({ page }) => {
    await enter(page);
    const reference = page.locator('#student-python-reference');
    await expect(reference).toContainText('info = scenario.info()');
    await expect(reference).toContainText('Return exactly 30 bytes');
    await expect(reference).not.toContainText('oracle.encrypt');
    for (const selector of ['#student-code', '#student-worked-code', '#challenge']) {
      await expect(page.locator(selector)).toHaveCSS('font-variant-ligatures', 'none');
    }
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'corrupted-oracle-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await loadWorked(page);
    expect(await runBatch(page)).toBe(10);
  });

  test('Share my solution stores code only in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    const source = 'def predict(scenario) -> bytes:\n    return b"x" * 30\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });
});

test('a reader who lands below the Challenge still gets its panel', async ({ page }) => {
  // On a phone the reading list alone is taller than the screen, so the end of the page is well past the
  // Challenge. An observer reports only changes, so one that watched the Challenge alone stayed silent here.
  await page.setViewportSize({ width: 390, height: 600 });
  await page.goto('.');
  await expect(page.locator('.scripture-footer')).toBeAttached();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#student-code')).toHaveCount(0);
  const below = await page.evaluate(() => {
    document.querySelector('.scripture-footer')!.scrollIntoView({ block: 'end', behavior: 'instant' });
    return -document.querySelector('#challenge')!.getBoundingClientRect().bottom;
  });
  expect(below, 'the jump lands farther below the Challenge than its loading margin').toBeGreaterThan(300);
  await expect(page.locator('#student-code')).toHaveCount(1, { timeout: 60_000 });
});
