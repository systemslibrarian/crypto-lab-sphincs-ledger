import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('signing evidence belongs to the current message and parameter set', async ({ page }) => {
  await page.goto('.');
  const message = page.locator('#message-input');
  const generate = page.locator('#btn-generate');
  const verify = page.locator('#btn-verify');
  const verdict = page.locator('#verify-output');
  const status = page.getByRole('status', { name: 'Signing result' });
  await message.fill('Café 🔒');
  await expect(status).toBeEmpty();
  await generate.click();
  await verify.click();
  await expect(verdict).toContainText('VERIFIED');
  await expect(verdict).toContainText('10 message bytes under the generated public key');
  await expect(page.locator('#sign-output')).toContainText('Private key (64 B): Bytes hidden.');
  await expect(page.getByRole('tabpanel', { name: 'Sign & Verify' }))
    .toContainText('Identifying a signer requires a trusted link');
  await expect(page.locator('#btn-tamper-sig')).toHaveAccessibleName('Flip one bit in the signature and re-verify');
  const axe = await new AxeBuilder({ page }).include('#sign-output').include('#verify-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
  await page.locator('#btn-peek').click();
  await message.fill('second signed message');
  await expect(verdict).toBeEmpty();
  await expect(page.locator('#sign-output')).toBeEmpty();
  await expect(page.locator('#peek-card')).toBeHidden();
  await expect(verify).toBeDisabled();
  await expect(status).toHaveText('Inputs changed. Generate a new signature before verifying.');
  await expect(status).not.toHaveClass(/sr-only/);
  await message.fill('third signed message');
  await expect(status).toHaveText('Inputs changed. Generate a new signature before verifying.');
  await generate.click();
  await verify.click();
  await expect(verdict).toContainText('VERIFIED');
  await page.locator('#param-select').selectOption('sha2-256f');
  await expect(verdict).toBeEmpty();
  await expect(verify).toBeDisabled();
  await expect(status).toHaveText('Inputs changed. Generate a new signature before verifying.');
  await message.fill('');
  await generate.click();
  await verify.click();
  await expect(verdict).toContainText('VERIFIED');
  await expect(verdict).toContainText('0 message bytes under the generated public key');
  await expect(page.locator('#btn-tamper-msg')).toBeDisabled();
});

test('an interrupted ordinary signing run explains the missing result and supports retry', async ({ page }) => {
  await page.goto('.');
  const generate = page.locator('#btn-generate');
  const verify = page.locator('#btn-verify');
  const output = page.getByRole('status', { name: 'Signing result' });
  const verdict = page.locator('#verify-output');
  await generate.press('Enter');
  await verify.press('Enter');
  await expect(verdict).toContainText('VERIFIED');

  await page.evaluate(() => {
    const random = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = () => {
      crypto.getRandomValues = random;
      throw new DOMException('Classroom sample unavailable', 'OperationError');
    };
  });

  await generate.press('Enter');
  await expect(output).toHaveText('Signing did not complete. No signature is available to verify. Try generating a fresh signature.');
  await expect(verify).toBeDisabled();
  await expect(verdict).toBeEmpty();
  await expect(generate).toBeFocused();
  await expect(generate).toBeEnabled();
  const scan = await new AxeBuilder({ page }).include('#tab-sign')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await generate.press('Enter');
  await expect(output).toHaveText('Signature generated. Use Verify Signature to check it.');
  await expect(page.locator('#sign-output')).toContainText('Signature (17,088 B');
  await verify.press('Enter');
  await expect(verdict).toContainText('VERIFIED');
});

test('keyboard signing shows the full public key and the length of the signature preview', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#param-select').selectOption('sha2-256f');
  await page.locator('#message-input').fill('Café 🔒');

  const generate = page.locator('#btn-generate');
  await generate.focus();
  await page.keyboard.press('Enter');

  const status = page.getByRole('status', { name: 'Signing result' });
  const result = page.locator('#sign-output');
  await expect(status).toHaveText('Signature generated. Use Verify Signature to check it.');
  await expect(result).not.toHaveAttribute('role', 'status');
  await expect(result).not.toHaveAttribute('aria-live', /.+/);
  const lines = (await result.innerText()).split('\n').filter(Boolean);
  await expect(result).toContainText('Public key (64 B):');
  expect(lines).toContainEqual(expect.stringMatching(/^[a-f0-9]{128}$/));
  await expect(result).toContainText('Signature (49,856 B, first 40 B shown):');
  expect(lines).toContainEqual(expect.stringMatching(/^[a-f0-9]{80}…$/));
  await expect(generate).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#tab-sign')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.keyboard.press('Tab');
  await expect(page.locator('#btn-verify')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#verify-output')).toContainText('10 message bytes');
  await page.locator('#message-input').fill('Second message');
  await expect(result).toBeHidden();
  await expect(status).toHaveText('Inputs changed. Generate a new signature before verifying.');
  await expect(page.locator('#verify-output')).toBeEmpty();
});

test('the session signing chart exposes its sample count and duration in the accessibility tree', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#tab-btn-compare').press('Enter');
  const chart = page.locator('#speed-chart');
  await expect(chart).toContainText('No signing operations recorded yet.');
  await page.locator('#tab-btn-sign').press('Enter');
  await page.locator('#btn-generate').click();
  const signing = page.locator('#sign-output');
  await expect(signing).toContainText('Signature (');
  const duration = (await signing.innerText()).match(/Signing:\s+([0-9.]+ ms)/)?.[1];
  expect(duration).toBeDefined();
  await page.locator('#tab-btn-compare').press('Enter');
  await expect(chart).toHaveRole('group');
  await expect(chart).toContainText(/SLH-DSA-sha2-128f \(1 run\)/i);
  const snapshot = await chart.ariaSnapshot();
  expect(snapshot).toMatch(/SLH-DSA-sha2-128f \(1 run\)/i);
  expect(snapshot).toContain(duration!);
  const scan = await new AxeBuilder({ page }).include('#speed-chart')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the signing chart scales bars to the displayed means', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto('.');
  const generate = page.locator('#btn-generate');
  const signing = page.locator('#sign-output');
  const signWithDuration = async (duration: number) => {
    await page.evaluate((ms) => {
      const original = performance.now;
      const readings = [0, 10, 20, 20 + ms];
      performance.now = () => {
        const reading = readings.shift()!;
        if (readings.length === 0) performance.now = original;
        return reading;
      };
    }, duration);
    await generate.press('Enter');
    await expect(signing).toContainText('Signing: ' + duration.toFixed(1) + ' ms');
  };

  await signWithDuration(100);
  await signWithDuration(300);
  await page.locator('#param-select').selectOption('sha2-256f');
  await signWithDuration(2);
  await page.locator('#tab-btn-compare').press('Enter');

  const chart = page.locator('#speed-chart');
  const longest = chart.locator('.speed-bar-container').filter({ hasText: '200.0 ms' });
  const short = chart.locator('.speed-bar-container').filter({ hasText: '2.0 ms' });
  await expect(longest).toContainText('(2 runs)');
  await expect(short).toContainText('(1 run)');
  await expect(longest.locator('.speed-bar-fill')).toHaveAttribute('style', 'width:100%');
  await expect(short.locator('.speed-bar-fill')).toHaveAttribute('style', 'width:1%');
  const widths = await short.evaluate((row) => ({
    bar: row.querySelector('.speed-bar-fill')!.getBoundingClientRect().width,
    track: row.querySelector('.speed-bar-track')!.getBoundingClientRect().width,
  }));
  expect(widths.bar / widths.track).toBeCloseTo(0.01, 2);
  const scan = await new AxeBuilder({ page }).include('#speed-chart')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
