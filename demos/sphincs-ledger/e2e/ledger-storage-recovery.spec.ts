import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the Ledger still signs when the browser denies session storage', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    Object.defineProperty(window, 'sessionStorage', {
      get: () => { throw new DOMException('Storage access denied', 'SecurityError'); },
    });
  });
  await page.goto('./');
  await page.locator('#tab-btn-ledger').press('Enter');
  const message = page.locator('#ledger-message');
  const add = page.locator('#btn-ledger-add');
  await message.fill('Local\té');
  await add.press('Enter');
  const row = page.locator('#ledger-entries .ledger-entry');
  await expect(row).toHaveCount(1, { timeout: 8000 });
  await expect(row.locator('.entry-message')).toHaveJSProperty('textContent', 'Local\té');
  await expect(row.locator('.entry-meta')).toContainText('8 UTF-8 bytes');
  await expect(row.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  await expect(page.locator('#ledger-storage-status')).toContainText('Could not save changes');
  await expect(add).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#ledger-storage-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('a failed write or clear is reported separately from signature verification', async ({ page }) => {
  await page.addInitScript(() => {
    const originalSet = Storage.prototype.setItem;
    const originalRemove = Storage.prototype.removeItem;
    Storage.prototype.setItem = function (key, value) {
      if (key === 'sphincs-ledger' && document.documentElement.dataset.allowSave !== 'yes') {
        throw new DOMException('Storage is full', 'QuotaExceededError');
      }
      originalSet.call(this, key, value);
    };
    Storage.prototype.removeItem = function (key) {
      if (key === 'sphincs-ledger') throw new DOMException('Removal refused', 'SecurityError');
      originalRemove.call(this, key);
    };
  });
  await page.goto('./');
  await page.locator('#tab-btn-ledger').press('Enter');
  const row = page.locator('#ledger-entries .ledger-entry');
  const storage = page.locator('#ledger-storage-status');
  await page.locator('#ledger-message').fill('Keep this signature');
  await page.locator('#btn-ledger-add').press('Enter');
  await expect(row.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  await expect(storage).toContainText('Could not save changes');

  await page.evaluate(() => { document.documentElement.dataset.allowSave = 'yes'; });
  await page.locator('#btn-ledger-verify').press('Enter');
  await expect(row.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  await expect(storage).toBeEmpty();
  await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('sphincs-ledger') ?? '[]').length))
    .toBe(1);

  await page.locator('#btn-ledger-clear').press('Enter');
  await expect(row).toHaveCount(0);
  await expect(storage).toContainText('Earlier entries may return if you reload');
});

test('a storage write failure during Verify keeps the real verdict and reports the storage warning', async ({ page }) => {
  await page.goto('./');
  await page.locator('#tab-btn-ledger').click();
  await page.locator('#btn-ledger-add').click();
  const badge = page.locator('#ledger-entries .ledger-entry .badge');
  const storage = page.locator('#ledger-storage-status');
  await expect(badge).toHaveText('VALID MESSAGE SIGNATURE');
  await expect(storage).toBeEmpty();
  await page.evaluate(() => {
    const setItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key, value) {
      if (key === 'sphincs-ledger') throw new DOMException('Controlled persistence failure', 'QuotaExceededError');
      setItem.call(this, key, value);
    };
  });
  await page.locator('#btn-ledger-verify').click();
  await expect(storage).toContainText('Could not save changes');
  await expect(badge).toHaveText('VALID MESSAGE SIGNATURE');
});
