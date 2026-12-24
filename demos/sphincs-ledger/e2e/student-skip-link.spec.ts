import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`the first skip link focuses the signing lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('./');

    const skip = page.getByRole('link', { name: /^Skip to/ });
    await expect(skip).toHaveCount(1);
    await page.keyboard.press('Tab');
    await expect(skip).toBeFocused();
    await expect(skip).toBeInViewport();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('main')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('tabpanel', { name: 'Sign & Verify' })).toBeFocused();

    if (width === 390) {
      const results = await new AxeBuilder({ page }).include('#tab-sign').withTags([
        'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'
      ]).analyze();
      expect(results.violations).toEqual([]);
    }
  });
}
