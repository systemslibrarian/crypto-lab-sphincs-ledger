import { createHash } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('FORS keeps keyboard focus and publishes only the current teaching result', async ({ page }) => {
  await page.addInitScript(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    Object.defineProperty(crypto.subtle, 'digest', {
      configurable: true,
      value: async (...args: Parameters<SubtleCrypto['digest']>) => {
        if (new TextDecoder().decode(args[1] as ArrayBuffer) === 'fors-demo-sk:sha2-128s') {
          await new Promise<void>(resolve => addEventListener('audit-resume-fors', () => resolve(), { once: true }));
        }
        return digest(...args);
      },
    });
  });

  await page.goto('./');
  await page.getByRole('tab', { name: 'FORS', exact: true }).click();
  const message = page.getByRole('textbox', { name: 'Message to FORS-sign' });
  const button = page.getByRole('button', { name: 'Compute FORS indices and build the forest' });
  const output = page.locator('#fors-output');
  await page.locator('#fors-param').selectOption('sha2-128s');
  await message.fill('Earlier example');
  await message.press('Tab');
  await expect(button).toBeFocused();
  await button.press('Enter');
  await expect(button).toBeFocused();
  await expect(output).toHaveText('Computing the teaching forest…');

  await message.fill('Library café');
  await expect(output).toBeEmpty();
  await page.evaluate(() => dispatchEvent(new Event('audit-resume-fors')));
  await expect(button).toBeEnabled();
  await expect(output).toBeEmpty();

  await message.press('Tab');
  await button.press('Enter');
  await expect(output).toHaveText('Computing the teaching forest…');
  await page.evaluate(() => dispatchEvent(new Event('audit-resume-fors')));
  const seed = createHash('sha256').update('fors-demo-R').update('Library café').digest();
  const exactDigest = createHash('sha256').update(seed).update(Buffer.alloc(4)).digest('hex').slice(0, 42);
  await expect(output.locator('code').first()).toHaveText(exactDigest);
  const toySeed = createHash('sha256').update('fors-demo-sk:sha2-128s').digest();
  const hash = (input: Buffer) => createHash('sha256').update(input).digest();
  const roots = Array.from({ length: 14 }, (_, tree) => {
    let nodes = Array.from({ length: 16 }, (_, leaf) => {
      const address = Buffer.alloc(8);
      address.writeUInt32BE(tree);
      address.writeUInt32BE(leaf, 4);
      return hash(hash(Buffer.concat([toySeed, address])));
    });
    while (nodes.length > 1) {
      nodes = Array.from({ length: nodes.length / 2 }, (_, i) =>
        hash(Buffer.concat(nodes.slice(2 * i, 2 * i + 2))));
    }
    return nodes[0];
  });
  await expect(output.getByTestId('teaching-fors-key')).toHaveText(hash(Buffer.concat(roots)).toString('hex'));
  await expect(button).toBeFocused();

  const scan = await new AxeBuilder({ page }).include('#tab-fors')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
