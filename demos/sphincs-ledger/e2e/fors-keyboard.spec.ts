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
  await expect(button).toBeFocused();
  const details = output.getByText('Inspect the path for tree T0');
  await details.press('Enter');
  const siblings = await output.getByTestId('fors-path-siblings').getByRole('listitem').allTextContents();
  expect(siblings).toHaveLength(4);
  let index = Number(await output.getByTestId('fors-path-index').innerText());
  expect(index).toBe(Number.parseInt(exactDigest.slice(0, 3), 16) % 16);
  const revealed = Buffer.from(await output.getByTestId('fors-revealed-value').innerText(), 'hex');
  let reconstructed = hash(revealed);
  for (const sibling of siblings.map(value => Buffer.from(value.trim(), 'hex'))) {
    reconstructed = hash(Buffer.concat(index % 2 === 0 ? [reconstructed, sibling] : [sibling, reconstructed]));
    index = Math.floor(index / 2);
  }
  expect(reconstructed).toEqual(roots[0]);
  await expect(output.getByTestId('fors-reconstructed-root')).toHaveText(reconstructed.toString('hex'));
  await expect(output.getByTestId('teaching-fors-key')).toHaveText(hash(Buffer.concat(roots)).toString('hex'));
  await expect(details).toBeFocused();

  const scan = await new AxeBuilder({ page }).include('#tab-fors')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});


test('FORS shows the bits read for leaf indices and any bits left over', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.getByRole('tab', { name: 'FORS', exact: true }).click();
  const set = page.locator('#fors-param');
  const build = page.getByRole('button', { name: 'Compute FORS indices and build the forest' });
  const output = page.locator('#fors-output');
  for (const [name, count, width] of [['sha2-128f', 33, 6], ['sha2-128s', 14, 12]] as const) {
    await set.selectOption(name);
    await expect(output).toBeEmpty();
    await build.press('Enter');
    await expect(output.locator('.badge')).toHaveCount(count);
    const digest = Buffer.from(await output.locator('code').first().innerText(), 'hex');
    const bitstream = Array.from(digest, value => value.toString(2).padStart(8, '0')).join('');
    const expected = Array.from({ length: count }, (_, tree) =>
      Number.parseInt(bitstream.slice(tree * width, (tree + 1) * width), 2));
    const labels = await output.locator('.badge').allTextContents();
    expect(labels.map(label => Number(label.match(/^T\d+: (\d+)/)?.[1]))).toEqual(expected);
    await expect(output).toContainText(`Read the first ${count * width} of ${digest.length * 8} bits, most-significant bit first`);
    await expect(output).toContainText(name === 'sha2-128f'
      ? 'The final 2 bits are outside these fields and do not select a leaf.'
      : 'This parameter set uses every bit of the teaching digest.');
  }
  const scan = await new AxeBuilder({ page }).include('#tab-fors')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
