import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('horizontal tabs preserve scrolling keys and let Tab reach the selected panel', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');

  const sign = page.getByRole('tab', { name: 'Sign & Verify', exact: true });
  const tree = page.getByRole('tab', { name: 'Hash Tree', exact: true });
  const compare = page.getByRole('tab', { name: 'vs RSA / Dilithium', exact: true });
  const challenge = page.getByRole('tab', { name: 'Challenge', exact: true });
  await sign.focus();
  for (const key of ['ArrowDown', 'ArrowUp']) {
    await page.keyboard.press(key);
    await expect(sign).toBeFocused();
    await expect(sign).toHaveAttribute('aria-selected', 'true');
  }
  await page.keyboard.press('Tab');
  await expect(page.getByRole('tabpanel', { name: 'Sign & Verify' })).toBeFocused();

  await sign.press('ArrowRight');
  await expect(tree).toBeFocused();
  await expect(tree).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('tabpanel', { name: 'Hash Tree' })).toBeFocused();
  await expect(page.getByRole('tabpanel')).toHaveCount(1);
  const treePanel = page.getByRole('tabpanel', { name: 'Hash Tree' });
  await expect(treePanel.getByRole('button', { name: /^Build Tree/ })).toBeVisible();
  await expect(treePanel.getByRole('button', { name: /^Verify Leaf/ })).toBeVisible();
  const treeScan = await new AxeBuilder({ page }).include('#tab-tree')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(treeScan.violations).toEqual([]);

  // Challenge is the last tab, after the reference tabs.
  await tree.press('End');
  await expect(challenge).toBeFocused();
  await challenge.press('Tab');
  await expect(page.getByRole('tabpanel', { name: 'Challenge' })).toBeFocused();
  await challenge.press('ArrowLeft');
  await expect(compare).toBeFocused();
  await compare.press('Tab');
  await expect(page.getByRole('tabpanel', { name: 'vs RSA / Dilithium' })).toBeFocused();
  await compare.press('Home');
  await expect(sign).toBeFocused();
  await sign.press('ArrowLeft');
  await expect(challenge).toBeFocused();
  await challenge.press('ArrowLeft');
  await expect(compare).toBeFocused();

  const scan = await new AxeBuilder({ page }).include('.tabs').include('#tab-compare')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
