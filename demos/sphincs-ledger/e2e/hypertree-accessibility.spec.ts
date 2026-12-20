import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the hypertree exposes one current diagram in a keyboard-focusable region', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.getByRole('tab', { name: 'Hypertree', exact: true }).press('Enter');
  const controls = page.getByRole('combobox', { name: 'Hypertree parameter set' });
  const region = page.getByRole('region', { name: 'Hypertree diagram' });
  await controls.selectOption('sha2-128s');
  await expect(region.getByRole('img')).toHaveAccessibleName(/7 stacked XMSS layers of height 9.*512 leaves per tree/);
  await controls.selectOption('sha2-256f');
  await expect(region.getByRole('img')).toHaveAccessibleName(/17 stacked XMSS layers of height 4.*16 leaves per tree/);
  await expect(region.getByRole('img')).toHaveCount(1);
  await page.getByRole('button', { name: 'Render the hypertree' }).focus();
  await page.keyboard.press('Tab');
  await expect(region).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#hypertree-container')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the ordinary signing mechanism uses the generated signature’s parameters', async ({ page }) => {
  await page.goto('./');
  await page.locator('#message-input').fill('Classroom notice');
  await page.locator('#btn-generate').click();
  await page.getByRole('button', { name: 'Show the mechanism' }).click();
  const region = page.getByRole('region', { name: 'Signing pipeline diagram' });
  await expect(region.getByRole('img')).toHaveCount(1);
  await expect(region.getByRole('img')).toHaveAccessibleName(/22 stacked XMSS layers of height 3.*8 leaves per tree/);
});
