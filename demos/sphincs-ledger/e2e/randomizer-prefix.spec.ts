import { createHmac } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the mechanism displays the current signature randomizer and its digest inputs', async ({ page }) => {
  // Use synthetic entropy to make the classroom signature prefix independently calculable.
  await page.addInitScript(() => {
    const draw = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = <T extends ArrayBufferView | null>(buffer: T): T => {
      if (buffer instanceof Uint8Array && (buffer.length === 48 || buffer.length === 96)) {
        const n = buffer.length / 3;
        buffer.fill(0x11, 0, n);
        buffer.fill(0x22, n, 2 * n);
        buffer.fill(0x33, 2 * n);
        return buffer;
      }
      if (buffer instanceof Uint8Array && (buffer.length === 16 || buffer.length === 32)) {
        buffer.fill(0x44);
        return buffer;
      }
      return draw(buffer);
    };
  });
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const message = page.getByRole('textbox', { name: 'Message text to sign' });
  const peek = page.getByRole('button', { name: 'Show the mechanism' });
  const randomizer = page.getByTestId('signature-r');

  for (const fixture of [
    { set: 'sha2-128f', hash: 'sha256', n: 16, text: 'é🔏' },
    { set: 'sha2-256f', hash: 'sha512', n: 32, text: 'A' }
  ]) {
    await page.selectOption('#param-select', fixture.set);
    await message.fill(fixture.text);
    await expect(randomizer).toHaveCount(0);
    await page.locator('#btn-generate').press('Enter');
    await expect(peek).toBeVisible();
    await peek.press('Enter');
    const expected = createHmac(fixture.hash, Buffer.alloc(fixture.n, 0x22))
      .update(Buffer.alloc(fixture.n, 0x44))
      .update(Buffer.from([0, 0]))
      .update(fixture.text, 'utf8')
      .digest('hex').slice(0, 2 * fixture.n);
    await expect(randomizer).toHaveText(expected);
    await expect(page.locator('#sign-output')).toContainText(expected);
    await expect(page.locator('#peek-steps')).toContainText('uses R, PK.seed, PK.root, and the framed message');
    await expect(page.locator('#peek-steps')).toContainText('the bottom hypertree address');
  }

  const mechanic = page.locator('#peek-steps');
  expect(await mechanic.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  const scan = await new AxeBuilder({ page }).include('#peek-card')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await message.fill('Next message');
  await expect(randomizer).toHaveCount(0);
  await expect(page.locator('#peek-card')).toBeHidden();
});
