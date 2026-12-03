import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('FORS coverage keeps its model and current inputs explicit', async ({ page }) => {
  await page.goto('.');
  await page.locator('#tab-btn-collision').click();
  const set = page.locator('#collision-param');
  const count = page.locator('#collision-n');
  const estimate = page.locator('#btn-collision-margin');
  const margin = page.locator('#collision-margin');
  const coverage = page.locator('#collision-coverage');
  await set.selectOption('sha2-128f');
  await count.fill('1');
  await estimate.click();
  await expect(margin).toContainText('Probability all selections were seen before');
  await expect(margin).toContainText('2^-198.0');
  await expect(coverage).toContainText('expected');
  const result = await new AxeBuilder({ page }).include('#tab-collision')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);

  await count.fill('2');
  await expect(margin).toBeHidden();
  await expect(coverage).toBeHidden();
  await estimate.click();
  await expect(margin).toContainText('N=2');
  await set.selectOption('sha2-128s');
  await expect(margin).toBeHidden();
  await expect(coverage).toBeHidden();

  await count.fill('1.5');
  await estimate.click();
  await expect(margin).toHaveText('Enter a whole number from 1 to 100,000,000.');
  await expect(coverage).toBeHidden();
});

test('editing a message clears finished and in-flight FORS comparisons', async ({ page }) => {
  await page.goto('.');
  await page.locator('#tab-btn-collision').click();
  const compare = page.locator('#btn-collision-compare');
  const result = page.locator('#collision-output');
  await compare.click();
  await expect(result.locator('tbody tr')).not.toHaveCount(0);
  await page.getByRole('textbox', { name: 'First message' }).fill('new first message');
  await expect(result).toBeEmpty();

  await page.evaluate(() => {
    document.querySelector<HTMLButtonElement>('#btn-collision-compare')!.click();
    const input = document.querySelector<HTMLInputElement>('#collision-msg-b')!;
    input.value = 'new second message';
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await expect(compare).toBeEnabled();
  await expect(result).toBeEmpty();
});
