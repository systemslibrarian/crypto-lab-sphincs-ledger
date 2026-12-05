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
  await leaf.selectOption('1');
  await expect.soft(output).toBeHidden({ timeout: 750 });
  await expect.soft(page.locator('#tree-caption')).toBeHidden({ timeout: 750 });
  await verify.click();
  await expect(output).toContainText('Leaf 1 verification');
  await expect(output).toContainText(expected.slice(0, 32));

  await size.selectOption('8');
  await expect.soft(tree.locator('svg')).toHaveCount(0, { timeout: 750 });
  await expect.soft(verify).toBeDisabled({ timeout: 750 });
  await page.locator('#btn-build-tree').click();
  await expect(leaf.locator('option')).toHaveCount(8);
  await expect(output).toBeHidden();
  const axe = await new AxeBuilder({ page }).include('#tab-tree')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});
