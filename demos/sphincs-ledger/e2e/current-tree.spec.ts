import { createHash } from 'node:crypto';
import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the Merkle proof follows the selected leaf and current tree size', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#tab-btn-tree').click();
  const size = page.locator('#tree-leaves');
  const leaf = page.locator('#leaf-select');
  const verify = page.locator('#btn-verify-leaf');
  const output = page.locator('#tree-verify-output');
  const status = page.getByRole('status', { name: 'Leaf verification result' });
  await expect(status).toBeAttached();
  await expect(status).toBeEmpty();
  const tree = page.locator('#tree-container');
  await size.selectOption('4');
  await page.locator('#btn-build-tree').click();
  await expect(leaf.locator('option')).toHaveCount(4);

  const hashes = await tree.locator('circle[data-base-fill="#3b82f6"]').evaluateAll(
    (circles) => circles.map((circle) => circle.getAttribute('data-node-hash')!),
  );
  expect(hashes).toHaveLength(4);
  const pair = (a: string, b: string) => createHash('sha256').update(Buffer.from(a + b, 'hex')).digest('hex');
  const expected = pair(pair(hashes[0], hashes[1]), pair(hashes[2], hashes[3]));
  await expect(tree.locator('circle').first()).toHaveAttribute('data-node-hash', expected);

  await verify.click();
  await expect(output).toContainText('Leaf 0 verification');
  await expect(output).toContainText('ROOT MATCHES');
  await expect(status).toHaveText('Leaf 0 verified. The computed root matches.');
  await leaf.selectOption('1');
  await expect(status).toBeEmpty();
  await expect.soft(output).toBeHidden({ timeout: 750 });
  await expect.soft(page.locator('#tree-caption')).toBeHidden({ timeout: 750 });
  await verify.click();
  await expect(output).toContainText('Leaf 1 verification');
  await expect(status).toHaveText('Leaf 1 verified. The computed root matches.');
  await expect(output).toContainText(expected.slice(0, 32));
  const details = page.locator('#tree-proof-details');
  const proof = details.locator('pre');
  await details.getByText('Inspect complete proof hashes', { exact: true }).press('Enter');
  await expect(proof).toBeVisible();
  const report = await proof.innerText();
  const start = report.match(/Leaf hash: ([0-9a-f]{64})/)?.[1];
  const siblings = [...report.matchAll(/Level \d+ sibling on (left|right): ([0-9a-f]{64})/g)];
  expect(start).toBe(hashes[1]);
  expect(siblings.map(([, side]) => side)).toEqual(['left', 'right']);
  const recomputed = siblings.reduce((hash, [, side, other]) =>
    side === 'left' ? pair(other, hash) : pair(hash, other), start!);
  expect(recomputed).toBe(expected);
  expect(report).toContain(`Computed root: ${recomputed}`);
  expect(report).toContain(`Expected root: ${expected}`);
  const openedAxe = await new AxeBuilder({ page }).include('#tree-proof-details')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(openedAxe.violations).toEqual([]);


  await size.selectOption('8');
  await expect(status).toBeEmpty();
  await expect(details).toBeHidden();
  await expect(proof).toBeEmpty();
  await expect.soft(tree.locator('svg')).toHaveCount(0, { timeout: 750 });
  await expect.soft(verify).toBeDisabled({ timeout: 750 });
  await page.locator('#btn-build-tree').click();
  await expect(leaf.locator('option')).toHaveCount(8);
  await expect(output).toBeHidden();
  const axe = await new AxeBuilder({ page }).include('#tab-tree')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});

test('the Merkle actions keep keyboard focus while hashing', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await page.locator('#tab-btn-tree').click();
  await page.locator('#tree-leaves').selectOption('4');
  const build = page.locator('#btn-build-tree');
  const verify = page.locator('#btn-verify-leaf');

  for (const action of [build, verify]) {
    await page.evaluate(() => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      crypto.subtle.digest = async (...args) => {
        crypto.subtle.digest = digest;
        await new Promise<void>(resolve => {
          document.addEventListener('finish-merkle-hash', () => resolve(), { once: true });
          document.body.dataset.merkleHash = 'paused';
        });
        return digest(...args);
      };
    });
    await action.press('Enter');
    await expect(page.locator('body')).toHaveAttribute('data-merkle-hash', 'paused');
    if (action === verify) {
      await expect(page.getByRole('status', { name: 'Leaf verification result' })).toHaveText('Checking leaf 0…');
    }
    await expect(action).toBeFocused({ timeout: 1200 });
    await page.keyboard.press('Tab');
    await page.keyboard.press('Shift+Tab');
    await expect(action).toBeFocused({ timeout: 1200 });
    await expect(action).toHaveAttribute('aria-disabled', 'true');
    await page.keyboard.press('Enter');
    await page.evaluate(() => {
      delete document.body.dataset.merkleHash;
      document.dispatchEvent(new Event('finish-merkle-hash'));
    });
    await expect(action).toBeEnabled();
    await expect(action).toBeFocused();
  }

  await expect(page.locator('#tree-verify-output')).toContainText('ROOT MATCHES');
});
