import { expect, test } from '@playwright/test';

/**
 * WCAG 2.2 SC 1.4.11 (Non-text Contrast) for interactive controls.
 *
 * axe is not an oracle for this. It checks text contrast (1.4.3) and leaves the
 * *boundary* of a custom-styled control alone, so every button on this page
 * passed the a11y gate while carrying a 1.22-2.71:1 edge:
 *
 *   .btn-secondary  border --border  #2d2d4a on #1a1a2e  1.29:1
 *   .learn-step     border --border  #2d2d4a on #1e1e38  1.22:1
 *   .btn-danger     border          #7f1d1d on #1a1a2e  1.70:1
 *   .btn-primary    fill            #4f46e5 on #1a1a2e  2.71:1  (no border at all)
 *
 * styles.css had already introduced --border-strong for exactly this reason,
 * but it reached only select / input / textarea. This test is what makes the
 * convention hold for the rest of the controls.
 *
 * Colours are resolved through a 1x1 canvas rather than parsed out of the
 * computed string, because the page uses color-mix()/oklab backgrounds that a
 * regex over `rgb(...)` silently mangles into a wrong ratio.
 *
 * The boundary measured is the one a reader actually perceives: the border when
 * the control has one, otherwise its own fill. Hover is kept off the controls
 * throughout, so what is asserted is the resting state every reader sees first.
 */

const MIN_RATIO = 3;

test('every interactive control boundary clears 3:1 against what sits behind it', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('');
  await page.mouse.move(0, 0);

  // Every tab, the Challenge tab (id tab-challenge) included.
  const tabs = await page.$$eval('[role="tab"]', (els) => els.map((e) => e.id));
  expect(tabs).toContain('tab-challenge');
  expect(tabs.length).toBeGreaterThan(1);

  const failures: string[] = [];
  const measured: string[] = [];

  for (const tab of tabs) {
    await page.click(`#${tab}`);
    await page.mouse.move(0, 0);
    await page.waitForTimeout(150);

    const rows = await page.evaluate(() => {
      const cv = document.createElement('canvas');
      cv.width = cv.height = 1;
      const ctx = cv.getContext('2d', { willReadFrequently: true })!;
      const rgba = (col: string): [number, number, number, number] => {
        ctx.clearRect(0, 0, 1, 1);
        ctx.fillStyle = '#000';
        ctx.fillStyle = col;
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
      const behindOf = (el: Element): [number, number, number, number] => {
        let n: Element | null = el;
        while (n && n !== document.documentElement) {
          const c = rgba(getComputedStyle(n).backgroundColor);
          if (c[3] > 0.5) return c;
          n = n.parentElement;
        }
        return rgba(getComputedStyle(document.documentElement).backgroundColor);
      };

      const out: { label: string; kind: string; color: string; behind: string; ratio: number }[] = [];
      document.querySelectorAll('button, input, select, textarea, [role="button"]').forEach((el) => {
        const cs = getComputedStyle(el);
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height || cs.visibility === 'hidden' || el.closest('[hidden]')) return;
        const behind = behindOf(el.parentElement ?? document.body);

        // The tabs are the cells of the exhibit strip. A cell has no border on
        // its top edge: it is bounded by a 1px inset line (box-shadow) in
        // --strip-line, which must reach 3:1 against the cell's own fill and
        // against the page around the strip. A missing line counts as 0:1.
        if (el.classList.contains('exhibit-strip-item')) {
          const lineColour = /rgba?\([^)]*\)/.exec(cs.boxShadow)?.[0];
          const line = lineColour ? rgba(lineColour) : null;
          const cell = rgba(cs.backgroundColor);
          const label = `button#${el.id}.exhibit-strip-item`;
          for (const [kind, against] of [['strip line on cell', cell], ['strip line on page', behind]] as const) {
            out.push({
              label,
              kind,
              color: line ? hex(line) : 'none',
              behind: hex(against),
              ratio: line && line[3] > 0.5 ? Number(ratio(line, against).toFixed(2)) : 0,
            });
          }
          return;
        }
        const hasBorder = cs.borderTopStyle !== 'none' && parseFloat(cs.borderTopWidth) > 0;
        const fill = rgba(cs.backgroundColor);
        let kind: string;
        let col: [number, number, number, number];
        if (hasBorder) {
          kind = 'border';
          col = rgba(cs.borderTopColor);
        } else if (fill[3] > 0.5) {
          kind = 'fill';
          col = fill;
        } else {
          return;
        }
        out.push({
          label: `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}.${String(
            (el as HTMLElement).className || ''
          ).trim().split(/\s+/)[0]}`,
          kind,
          color: hex(col),
          behind: hex(behind),
          ratio: Number(ratio(col, behind).toFixed(2)),
        });
      });
      return out;
    });

    expect(rows.length, `${tab} exposed no measurable controls`).toBeGreaterThan(0);
    for (const r of rows) {
      measured.push(`${tab} ${r.label} ${r.kind} ${r.color}/${r.behind} ${r.ratio}:1`);
      if (r.ratio < MIN_RATIO) {
        failures.push(`${tab}: ${r.label} ${r.kind} ${r.color} on ${r.behind} = ${r.ratio}:1`);
      }
    }
  }

  expect(measured.length, 'nothing was measured — the walk found no controls').toBeGreaterThan(10);
  expect(failures, `controls below ${MIN_RATIO}:1\n${failures.join('\n')}`).toEqual([]);
});
