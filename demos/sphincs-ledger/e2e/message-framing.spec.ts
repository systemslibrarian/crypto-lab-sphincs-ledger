import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the signing lesson states its pure mode and empty context beside the message', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const message = page.getByRole('textbox', { name: 'Message text to sign' });
  await expect(message).toHaveAccessibleDescription(/pure SLH-DSA.*empty context.*00 00/);
  await message.fill('é🔏');
  await page.locator('#btn-generate').click();
  await expect(page.locator('#btn-verify')).toBeEnabled();
  await page.locator('#btn-verify').click();
  await expect(page.locator('#verify-output')).toContainText('6 message bytes under the generated public key');
  const results = await new AxeBuilder({ page }).include('#tab-sign')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(results.violations).toEqual([]);
});
