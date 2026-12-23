import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

/**
 * Catalog findings CL-SPHINCSLEDGER-20261129-004 and -005.
 *
 * -004: the Add Entry handler read `.value || '(empty)'` for the message and
 * `.value || 'Anonymous'` for the author. A blank message field therefore had
 * the seven-character string "(empty)" substituted for it, and the entry signed
 * THAT and reported VALID MESSAGE SIGNATURE. A reader who signed nothing was
 * shown a valid signature over content they never wrote, rendered identically
 * to an entry where someone had typed "(empty)" deliberately. The input bytes
 * now pass through unchanged and the absence is drawn as muted italic chrome.
 *
 * -005: .entry-author painted var(--info) #3b82f6 on the entry card's
 * --surface2 #222238 fill. At 13.6px weight 600 that is not large text, so
 * SC 1.4.3 wants 4.5:1 and it measured 4.22:1. The finding also asks that the
 * Ledger panel join the normal accessibility round, so the contrast of every
 * text layer in a populated entry is asserted here directly rather than left to
 * axe, which passed this page throughout.
 */

const MIN_NORMAL = 4.5;
const MIN_LARGE = 3;

async function addEntry(page: import('@playwright/test').Page, author: string, message: string) {
  await page.fill('#ledger-author', author);
  await page.fill('#ledger-message', message);
  await page.click('#btn-ledger-add');
  await expect(page.locator('#btn-ledger-add')).toBeEnabled({ timeout: 60_000 });
}

test('a blank message is signed as itself, not as a substituted literal', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('');
  await page.click('#tab-btn-ledger');

  await addEntry(page, '', '');
  const entry = page.locator('#ledger-entries .ledger-entry').first();
  await expect(entry).toBeVisible({ timeout: 60_000 });

  // The literal the handler used to substitute must not appear as content.
  await expect(entry.locator('.entry-message')).not.toHaveText('(empty)');
  await expect(entry.locator('.entry-author')).not.toContainText('Anonymous');

  // The absence is chrome, and it states what the signature really covers.
  const marker = entry.locator('.entry-message .entry-empty');
  await expect(marker).toBeVisible();
  await expect(marker).toContainText('no message');
  await expect(marker).toContainText('0 bytes');
  await expect(entry.locator('.entry-author .entry-empty')).toContainText('no author given');

  // It is still a real signature over the real (empty) input.
  await expect(entry.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');

  // And a writer who types the literal is rendered as content, not as chrome.
  // Entries render oldest-first, so the new one is last.
  await addEntry(page, 'Dana', '(empty)');
  const typed = page.locator('#ledger-entries .ledger-entry').last();
  await expect(typed.locator('.entry-message')).toHaveText('(empty)');
  await expect(typed.locator('.entry-message .entry-empty')).toHaveCount(0);
});

test('the Ledger shows exact message byte counts and names NIST categories', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('');
  await page.click('#tab-btn-ledger');
  const selector = page.getByRole('combobox', { name: 'Signature parameter set' });
  await expect(selector.locator('option')).toHaveText([
    'SLH-DSA-SHA2-128f (NIST Category 1)', 'SLH-DSA-SHA2-128s (NIST Category 1)',
    'SLH-DSA-SHA2-256f (NIST Category 5)', 'SLH-DSA-SHA2-256s (NIST Category 5)',
  ]);

  for (const [message, bytes] of [['é ☕', 6], ['é   ☕', 8], ['   ', 3]] as const) {
    await addEntry(page, 'Dana', message);
    const entry = page.locator('#ledger-entries .ledger-entry').last();
    const display = entry.locator('.entry-message');
    expect(await display.textContent()).toBe(message);
    await expect(display).toHaveCSS('white-space', 'pre-wrap');
    await expect(entry.locator('.entry-meta')).toContainText(`Signature scope: ${bytes} UTF-8 bytes`);
    await expect(entry.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  }
});

test('the ledger signs, displays and reloads a multiline message without dropping the line break', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('');
  await page.getByRole('tab', { name: 'Ledger', exact: true }).click();
  const message = 'Café\n🔐';
  const bytes = Buffer.byteLength(message, 'utf8');

  await addEntry(page, 'Dana', message);
  const entry = page.locator('#ledger-entries .ledger-entry').last();
  expect(await entry.locator('.entry-message').textContent()).toBe(message);
  await expect(entry.locator('.entry-meta')).toContainText(`Signature scope: ${bytes} UTF-8 bytes`);
  await expect(entry.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');

  await page.reload();
  await page.getByRole('tab', { name: 'Ledger', exact: true }).click();
  expect(await entry.locator('.entry-message').textContent()).toBe(message);
  await expect(entry.locator('.badge')).toHaveText('NOT VERIFIED');
  await page.locator('#btn-ledger-verify').press('Enter');
  await expect(entry.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
});

test('every text layer of a populated Ledger entry clears its SC 1.4.3 ratio', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('');
  await page.click('#tab-btn-ledger');
  await addEntry(page, 'Alice', 'Transfer 10 tokens to Bob');
  await expect(page.locator('#ledger-entries .ledger-entry').first()).toBeVisible({ timeout: 60_000 });

  const measure = () => page.evaluate(() => {
    const cv = document.createElement('canvas');
    cv.width = cv.height = 1;
    const ctx = cv.getContext('2d', { willReadFrequently: true })!;
    const rgba = (c: string): [number, number, number, number] => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = '#000';
      ctx.fillStyle = c;
      ctx.fillRect(0, 0, 1, 1);
      const d = ctx.getImageData(0, 0, 1, 1).data;
      return [d[0], d[1], d[2], d[3] / 255];
    };
    const chan = (c: number): number => {
      const v = c / 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    };
    const lum = (c: number[]): number => 0.2126 * chan(c[0]) + 0.7152 * chan(c[1]) + 0.0722 * chan(c[2]);
    const ratio = (a: number[], b: number[]): number => {
      const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
      return (hi + 0.05) / (lo + 0.05);
    };
    const hex = (c: number[]): string =>
      '#' + c.slice(0, 3).map((v) => v.toString(16).padStart(2, '0')).join('');
    const behind = (el: Element): [number, number, number, number] => {
      let n: Element | null = el;
      while (n && n !== document.documentElement) {
        const c = rgba(getComputedStyle(n).backgroundColor);
        if (c[3] > 0.5) return c;
        n = n.parentElement;
      }
      return rgba(getComputedStyle(document.documentElement).backgroundColor);
    };

    const out: { sel: string; color: string; bg: string; ratio: number; required: number }[] = [];
    document.querySelectorAll('#ledger-entries .ledger-entry').forEach((card, i) => {
      for (const sel of ['.entry-author', '.entry-message', '.entry-meta', '.badge', '.entry-empty']) {
        card.querySelectorAll(sel).forEach((el) => {
          const cs = getComputedStyle(el);
          if (!(el as HTMLElement).innerText.trim()) return;
          const px = parseFloat(cs.fontSize);
          const bold = Number(cs.fontWeight) >= 700;
          const large = px >= 24 || (px >= 18.66 && bold);
          const fg = rgba(cs.color);
          const bg = behind(el);
          out.push({
            sel: `entry[${i}] ${sel}`,
            color: hex(fg),
            bg: hex(bg),
            ratio: Number(ratio(fg, bg).toFixed(2)),
            required: large ? 3 : 4.5,
          });
        });
      }
    });
    return out;
  });

  // A VALID card is filled --surface2 #222238; an INVALID one is #1c0f0f. The
  // author colour that failed only failed on the valid fill, so measuring after
  // a tamper alone would have passed a broken page. Both states are measured.
  const valid = await measure();
  await page.click('#btn-ledger-tamper');
  await expect(page.locator('#ledger-tamper-explanation')).toBeVisible({ timeout: 30_000 });
  await expect(page.locator('#ledger-entries .ledger-entry.invalid').first()).toBeVisible({ timeout: 30_000 });
  const invalid = await measure();

  const rows = [...valid.map((r) => ({ ...r, state: 'valid' })),
                ...invalid.map((r) => ({ ...r, state: 'invalid' }))];
  expect(valid.length, 'no text measured on the valid card').toBeGreaterThan(3);
  expect(invalid.length, 'no text measured on the invalid card').toBeGreaterThan(3);
  const bgs = new Set(rows.map((r) => r.bg));
  expect(bgs.size, `both card fills must be exercised, saw ${[...bgs].join(', ')}`).toBeGreaterThan(1);

  const failures = rows
    .filter((r) => r.ratio < r.required)
    .map((r) => `${r.state} ${r.sel}: ${r.color} on ${r.bg} = ${r.ratio}:1, needs ${r.required}:1`);
  expect(failures, `Ledger text below its SC 1.4.3 ratio\n${failures.join('\n')}`).toEqual([]);
  void MIN_NORMAL; void MIN_LARGE;
});

test('the Ledger retires checked badges while verification is pending', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('');
  await page.click('#tab-btn-ledger');
  const verify = page.locator('#btn-ledger-verify');
  await addEntry(page, 'Dana', 'Library note');
  const entries = page.locator('#ledger-entries');
  await expect(entries.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');

  // Measure the pending display before a fast local verifier can finish.
  const pending = await verify.evaluate((button: HTMLButtonElement) => {
    button.click();
    const entries = document.getElementById('ledger-entries')!;
    return { badge: entries.querySelector('.badge')?.textContent, busy: entries.getAttribute('aria-busy') };
  });
  expect(pending).toEqual({ badge: 'CHECKING SIGNATURE', busy: 'true' });
  await expect(entries.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  await expect(entries).toHaveAttribute('aria-busy', 'false');
  await expect(entries).toContainText('1 valid, 0 invalid out of 1 present entries');
  const { violations } = await new AxeBuilder({ page }).include('#ledger-entries')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await page.locator('#btn-ledger-clear').click();
  await expect(verify).toBeDisabled();
  await expect(entries).toContainText('No entries yet.');
  await expect(entries.locator('.badge')).toHaveCount(0);
});

test('the Ledger keeps keyboard focus through adding and verifying an entry', async ({ page }) => {
  await page.goto('');
  await page.locator('#tab-btn-ledger').press('Enter');
  await page.locator('#ledger-message').fill('classroom note');
  const add = page.locator('#btn-ledger-add');
  const verify = page.locator('#btn-ledger-verify');
  const entries = page.locator('#ledger-entries');
  await page.evaluate(() => {
    document.addEventListener('focusin', (e) => {
      if ((e.target as HTMLElement).id === 'ledger-spinner') {
        document.body.dataset.ledgerStatusFocused = 'true';
      }
    });
  });
  await add.press('Enter');
  await expect(entries.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  await expect(add).toBeFocused();
  await expect(page.locator('body')).toHaveAttribute('data-ledger-status-focused', 'true');

  await page.keyboard.press('Tab');
  await expect(verify).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(entries).toContainText('1 valid, 0 invalid out of 1 present entries');
  await expect(verify).toBeFocused();
  await expect(entries.locator('.ledger-entry')).toHaveCount(1);
});

test('ordinary Ledger verification announces completion and clears old evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('');
  await page.getByRole('tab', { name: 'Ledger', exact: true }).click();
  const panel = page.getByRole('tabpanel', { name: 'Ledger', exact: true });
  const status = panel.getByRole('status', { name: 'Ledger verification result' });
  const add = panel.getByRole('button', { name: 'Add a new signed entry to the ledger' });
  const verify = panel.getByRole('button', { name: 'Verify all ledger entries' });
  const clear = panel.getByRole('button', { name: 'Clear all ledger entries' });
  const message = 'Café\n🧪';

  await expect(status).toBeEmpty();
  await panel.getByRole('textbox', { name: 'Ledger message' }).fill(message);
  await add.press('Enter');
  await expect(status).toContainText('1 valid, 0 invalid out of 1 present entries');
  await expect(status).toContainText('This does not verify author/time, order, completeness or trusted identity.');
  await expect(add).toBeFocused();
  const entry = panel.locator('.ledger-entry');
  expect(await entry.locator('.entry-message').textContent()).toBe(message);
  await expect(entry.locator('.entry-meta')).toContainText(`Signature scope: ${Buffer.byteLength(message, 'utf8')} UTF-8 bytes`);

  await verify.press('Enter');
  await expect(status).toContainText('1 valid, 0 invalid out of 1 present entries');
  await expect(verify).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#tab-ledger')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await clear.press('Enter');
  await expect(status).toHaveText('Ledger cleared. No entries remain.');
  await expect(clear).toBeFocused();
  await expect(entry).toHaveCount(0);
  await expect(verify).toBeDisabled();
});

test('a zero byte survives ledger readback and appears in the signed UTF-8 evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('');
  await page.getByRole('tab', { name: 'Ledger', exact: true }).click();
  const message = 'A\0B  café\n📚';
  await addEntry(page, 'Dana', message);
  const entry = page.locator('#ledger-entries .ledger-entry').last();
  await expect(entry.locator('.badge')).toHaveText('VALID MESSAGE SIGNATURE');
  expect(await entry.locator('.entry-message').textContent()).toBe(message);
  await expect(entry.locator('.entry-meta')).toContainText('Signature scope: 15 UTF-8 bytes');
  await entry.locator('.entry-message-bytes summary').press('Enter');
  await expect(entry.locator('.entry-message-bytes code')).toHaveText('4100422020636166c3a90af09f939a');

  const scan = await new AxeBuilder({ page }).include('#tab-ledger')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
