import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('signing evidence belongs to the current message and parameter set', async ({ page }) => {
  await page.goto('.');
  const message = page.locator('#message-input');
  const generate = page.locator('#btn-generate');
  const verify = page.locator('#btn-verify');
  const verdict = page.locator('#verify-output');
  await message.fill('Café 🔒');
  await generate.click();
  await verify.click();
  await expect(verdict).toContainText('VERIFIED');
  await expect(verdict).toContainText('10 message bytes under the generated public key');
  await expect(page.locator('#sign-output')).toContainText('Private key (64 B): Bytes hidden.');
  await expect(page.getByRole('tabpanel', { name: 'Sign & Verify' }))
    .toContainText('Identifying a signer requires a trusted link');
  await expect(page.locator('#btn-tamper-sig')).toHaveAccessibleName('Flip one bit in the signature and re-verify');
  const axe = await new AxeBuilder({ page }).include('#sign-output').include('#verify-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
  await page.locator('#btn-peek').click();
  await message.fill('second signed message');
  await expect(verdict).toBeEmpty();
  await expect(page.locator('#sign-output')).toBeEmpty();
  await expect(page.locator('#peek-card')).toBeHidden();
  await expect(verify).toBeDisabled();
  await generate.click();
  await verify.click();
  await expect(verdict).toContainText('VERIFIED');
  await page.locator('#param-select').selectOption('sha2-256f');
  await expect(verdict).toBeEmpty();
  await expect(verify).toBeDisabled();
  await message.fill('');
  await generate.click();
  await verify.click();
  await expect(verdict).toContainText('VERIFIED');
  await expect(verdict).toContainText('0 message bytes under the generated public key');
  await expect(page.locator('#btn-tamper-msg')).toBeDisabled();
});
