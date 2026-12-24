import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`the Ledger tab keeps keyboard focus visible at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('./');
    const tab = page.getByRole('tab', { name: 'Ledger', exact: true });
    const panel = page.getByRole('tabpanel', { name: 'Ledger', exact: true });
    await tab.focus();

    for (const key of ['Enter', 'Space']) {
      await page.keyboard.press(key);
      await expect(tab).toHaveAttribute('aria-selected', 'true');
      await expect(tab).toBeFocused();
      await expect(tab).toBeInViewport({ ratio: 0.99 });
    }

    await page.keyboard.press('Tab');
    await expect(panel).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(tab).toBeFocused();
    const scan = await new AxeBuilder({ page }).include('[role="tablist"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);

    await tab.click();
    await expect.poll(() => panel.evaluate((element) =>
      Math.abs(element.getBoundingClientRect().top - parseFloat(getComputedStyle(element).scrollMarginTop))
    )).toBeLessThanOrEqual(2);
  });
}
