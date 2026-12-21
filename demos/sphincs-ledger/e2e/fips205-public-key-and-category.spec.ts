import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

/**
 * Catalog findings CL-SPHINCSLEDGER-20261129-001 and -006.
 *
 * -001: five places said the top root *is* the public key, and both signature
 * layouts omitted the randomizer. FIPS 205 publishes the public key as
 * PK.seed || PK.root (Algorithm 18; the H_msg instantiation in section 11.2.1
 * takes R, PK.seed, PK.root and M separately), and the encoded signature begins
 * with the n-byte R before SIG_FORS and SIG_HT (Algorithm 19). For
 * SLH-DSA-SHA2-128f that is 16 + 3,696 + 13,376 = 17,088 bytes, which is the
 * figure the page already shows — so R was missing from the explanation of a
 * total that already included it.
 *
 * -006: the selector and README table labelled the sets "128-bit"/"256-bit".
 * FIPS 205 Table 2 assigns security CATEGORY 1 to the n=16 sets and CATEGORY 5
 * to the n=32 sets, and the standard says in terms that SLH-DSA strength "is
 * not described by a single number, such as '128 bits of security'".
 */

test('the public key is PK.seed and PK.root, in visible text and in accessible names', async ({ page }) => {
  await page.goto('');

  // Glossary.
  const glossary = page.locator('dd', { hasText: 'XMSS trees stacked' });
  await expect(glossary).toContainText('PK.root');
  await expect(glossary).toContainText('PK.seed');

  // The hypertree tab's own prose.
  await page.click('#tab-btn-hypertree');
  const tab = page.locator('#tab-hypertree');
  await expect(tab).toContainText('PK.root');
  await expect(tab).toContainText('PK.seed');

  // Accessible name of the hypertree figure, which screen readers get instead
  // of the drawing. This is the half of -001 that is easy to leave behind.
  const svgLabel = await page.locator('#hypertree-container svg').first().getAttribute('aria-label');
  expect(svgLabel, 'hypertree svg aria-label').toContain('PK.root');
  expect(svgLabel, 'hypertree svg aria-label').toContain('PK.seed');

  // Nothing should still claim the root alone is the whole key.
  const body = (await page.locator('body').innerText()).replace(/\s+/g, ' ');
  expect(body).not.toContain('top root is your public key');
  expect(body).not.toContain('top root = the SLH-DSA public key');
});

test('hypertree tooltips distinguish the public key and the values authenticated at each layer', async ({ page }) => {
  await page.goto('');
  await page.getByRole('tab', { name: 'Hypertree', exact: true }).press('Enter');
  const diagram = page.locator('#hypertree-container svg');
  const set = page.getByLabel('Hypertree parameter set');
  for (const [name, leaves] of [['sha2-128s', '512'], ['sha2-128f', '8']]) {
    await set.selectOption(name);
    await expect(diagram.locator('circle title').first()).toHaveText(
      'Top root (PK.root) is one half of the SLH-DSA public key. The other half is PK.seed.',
    );
    await expect(diagram.locator('rect title').first()).toHaveText(
      `WOTS+ leaf (1 of ${leaves} in this XMSS tree) signs the XMSS root from the layer below.`,
    );
    await expect(diagram.locator('rect title').last()).toHaveText(
      `WOTS+ leaf (1 of ${leaves} in this XMSS tree) signs the FORS public key.`,
    );
    await expect(diagram).toHaveAccessibleName(/bottom WOTS\+ leaf signs the FORS public key.*PK\.root and the public seed PK\.seed form the public key/);
  }
  const scan = await new AxeBuilder({ page }).include('#tab-hypertree')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the signature layout names the randomizer R before FORS and the hypertree', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('');
  await page.click('#tab-btn-hypertree');
  const story = page.locator('#hypertree-sizestory');
  await expect(story).toBeVisible();

  // FIPS 205 §§5, 6.2, 8.2, 9.2 and Table 2.
  const examples = [
    ['sha2-128f', '17,088', '16 B', '3,696 B', '13,376 B', '560 B', '48 B'],
    ['sha2-128s', '7,856', '16 B', '2,912 B', '4,928 B', '560 B', '144 B'],
    ['sha2-256f', '49,856', '32 B', '11,200 B', '38,624 B', '2,144 B', '128 B'],
    ['sha2-256s', '29,792', '32 B', '10,560 B', '19,200 B', '2,144 B', '256 B'],
  ] as const;
  for (const [set, total, randomizer, fors, hypertree, wots, path] of examples) {
    await page.selectOption('#hypertree-param', set);
    await expect(story).toContainText(total);
    const text = (await story.innerText()).replace(/\s+/g, ' ');
    expect(text, set).toMatch(/signature\s*=\s*R\s*\+\s*FORS sig\s*\+/);
    expect(text, set).toContain(`${randomizer} + ${fors} + ${hypertree}`);
    expect(text, set).toContain(`${wots} for WOTS+ + ${path} for the XMSS path`);
    expect(text, set).toContain('randomizer');
  }
  const scan = await new AxeBuilder({ page }).include('#hypertree-sizestory')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('parameter sets are labelled by NIST category, not by a bare bit count', async ({ page }) => {
  await page.goto('');
  const options = await page.locator('#param-select option').allInnerTexts();
  expect(options.length).toBe(4);
  const byValue = Object.fromEntries(
    await page.locator('#param-select option').evaluateAll((els) =>
      els.map((e) => [(e as HTMLOptionElement).value, (e as HTMLOptionElement).text])),
  );
  // FIPS 205 Table 2: n=16 -> category 1, n=32 -> category 5.
  expect(byValue['sha2-128f']).toContain('NIST Category 1');
  expect(byValue['sha2-128s']).toContain('NIST Category 1');
  expect(byValue['sha2-256f']).toContain('NIST Category 5');
  expect(byValue['sha2-256s']).toContain('NIST Category 5');
  // The standardized parameter name is retained, as the finding asks.
  for (const [value, text] of Object.entries(byValue)) {
    expect(text).toContain('SLH-DSA-SHA2-' + value.replace('sha2-', ''));
    await page.selectOption('#param-select', value);
    await expect(page.locator('#param-info')).toContainText('NIST security category');
    await expect(page.locator('#param-info')).toContainText(value.startsWith('sha2-128') ? 'Category 1' : 'Category 5');
  }
  for (const text of options) {
    expect(text, `"${text}" still carries a bare bit label`).not.toMatch(/\b(128|192|256)-bit\b/);
  }
  await expect(page.locator('.cl-hero-desc')).toContainText('SHA2-128s/f');
  await expect(page.locator('.cl-hero-desc')).toContainText('SHA2-256s/f');
  await page.locator('#tab-btn-compare').click();
  const comparison = page.locator('#compare-content');
  for (const name of ['SHA2-128s', 'SHA2-128f', 'SHA2-256s', 'SHA2-256f']) {
    await expect(comparison.getByRole('cell', { name: 'SLH-DSA-' + name, exact: true })).toBeVisible();
  }
  await expect(comparison).toContainText('The standard also includes two SHA2-192 sets and six SHAKE sets.');
  const scan = await new AxeBuilder({ page }).include('#compare-content')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('security basis distinguishes the query model and has a keyboard-readable comparison', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('');
  const intro = page.locator('.cl-hero-why-text');
  await expect(intro).toContainText('sufficiently capable quantum computer');
  await expect(intro).toContainText('The Security Basis tab explains the assumptions');
  await page.getByRole('tab', { name: 'Security Basis' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Security Basis' });
  await expect(panel).toContainText('categories 1, 3 and 5');
  await expect(panel).toContainText('quadratic query speedup');
  await expect(panel).not.toContainText('Grover reduces to 128-bit');

  const table = panel.getByRole('region', { name: 'Quantum impact comparison' });
  await table.focus();
  await expect(table).toBeFocused();
  await expect(table).toContainText('Security category depends on the parameter set');
  const scan = await new AxeBuilder({ page }).include('#tab-security')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

/**
 * Catalog findings CL-SPHINCSLEDGER-20261129-002 and -003.
 *
 * -002: the mechanism described the digest-selected leaves as themselves
 * forming the FORS public key. FIPS 205 Algorithm 17 reconstructs each of the k
 * tree roots from its revealed leaf and authentication path, and only then
 * derives pk <- T_k(PK.seed, forspkADRS, root). The leaves are signature
 * elements; the roots derive the key.
 *
 * -003: the mechanism claimed "the hypertree guarantees each [WOTS+ leaf] is
 * used once". SLH-DSA is stateless and the digest pseudorandomly selects the
 * FORS key, so the same address can be selected again. Safety comes from
 * footnote 10: the message a WOTS+ key signs "is either an XMSS public key or a
 * FORS public key" — one fixed value per position. FIPS 205 also states that an
 * XMSS key "consists of 2^h' WOTS+ keys", so 2^h' counts one tree's leaves, not
 * a layer's.
 */

test('FORS roots are reconstructed before the public key is derived', async ({ page }) => {
  await page.goto('');
  await page.click('#tab-btn-sign');
  await page.click('#btn-generate');
  await expect(page.locator('#peek-card')).toBeVisible({ timeout: 120_000 });
  await page.click('#btn-peek');

  const steps = (await page.locator('#peek-steps').innerText()).replace(/\s+/g, ' ');
  expect(steps).toContain('authentication path');
  expect(steps).toMatch(/recover that tree's fixed root|fixed root/);
  expect(steps).toContain('hashed together');
  expect(steps).toContain('signature elements, not the public key');
  // The superseded claim must be gone.
  expect(steps).not.toContain('Those leaves form a');
});

test('repeat leaf selection is allowed for, and 2^h-prime counts one tree', async ({ page }) => {
  await page.goto('');
  await page.click('#tab-btn-sign');
  await page.click('#btn-generate');
  await expect(page.locator('#peek-card')).toBeVisible({ timeout: 120_000 });
  await page.click('#btn-peek');

  const steps = (await page.locator('#peek-steps').innerText()).replace(/\s+/g, ' ');
  expect(steps).toContain('stateless');
  expect(steps).toMatch(/same leaf again|select the same leaf/);
  expect(steps).toMatch(/one fixed value|fixed value/);
  expect(steps).not.toContain('the hypertree guarantees each is used once');

  await page.click('#tab-btn-hypertree');
  const params = (await page.locator('#hypertree-params').innerText()).replace(/\s+/g, ' ');
  expect(params).toContain('WOTS+ leaves per XMSS tree');
  expect(params).not.toContain('WOTS+ leaves per layer');
});

test('the signature budget applies the draft limit rather than the FIPS 205 security condition', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const section = page.locator('#limited-signature-use');
  await expect(section.locator('#fips-signing-volume sup')).toHaveText(['64', '24']);
  await expect(section.locator('#fips-signing-volume')).toContainText('separate draft lifetime cap');
  await section.getByLabel('Daily signatures across all workers').fill('100000');
  await section.getByLabel('Years of use', { exact: false }).fill('1');
  const result = section.getByRole('status');
  await expect(result).toContainText('36,500,000 signatures');
  await expect(result).toContainText('Budget exceeded');
  await section.getByLabel('Independently managed keys').fill('3');
  await expect(result).toContainText('12,166,667');
  await expect(result).toContainText('Within this modeled budget');

  const daily = section.getByLabel('Daily signatures across all workers');
  await daily.fill('1e3');
  await expect(result).toHaveText('Enter whole counts using digits only, without decimal points or exponent notation.');
  await daily.fill('1000');
  await expect(result).toContainText('365,000 signatures');
  await expect(result).toContainText('Within this modeled budget');
  const axe = await new AxeBuilder({ page }).include('#limited-signature-use')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('comparison separates RSA modulus width from the key and names ML-DSA assumptions', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  await page.getByRole('tab', { name: 'vs RSA / Dilithium' }).click();
  const comparison = page.getByRole('region', { name: 'Signature and public-key sizes' });
  await comparison.focus();
  await expect(comparison).toBeFocused();
  await expect(comparison.getByRole('row', { name: /RSA-2048/ })).toContainText('256 B modulus + public exponent');
  await expect(comparison.getByRole('row', { name: /ML-DSA-44/ })).toContainText('MLWE and SelfTargetMSIS');
  await expect(comparison.getByRole('row', { name: /SLH-DSA-SHA2-128f/ })).toContainText('17,088 B');
  const scan = await new AxeBuilder({ page }).include('#tab-compare')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the glossary agrees with the XMSS capacities of the selectable parameter sets', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 840 });
  await page.goto('.');
  const glossary = page.locator('.glossary');
  await glossary.locator('summary').press('Enter');
  await expect(glossary).toContainText('8 to 512 leaves per XMSS tree');
  await expect(glossary).toContainText('Using that key for a different message can weaken its unforgeability');

  await page.locator('#tab-btn-hypertree').press('Enter');
  const params = page.locator('#hypertree-params');
  const leafCount = params.locator('.label').filter({ hasText: 'WOTS+ leaves per XMSS tree' }).locator('xpath=following-sibling::*[1]');
  for (const [name, leaves] of [['sha2-128f', 8], ['sha2-128s', 512], ['sha2-256f', 16], ['sha2-256s', 256]] as const) {
    await page.locator('#hypertree-param').selectOption(name);
    await page.locator('#btn-hypertree-build').press('Enter');
    await expect(leafCount).toHaveText(String(leaves));
  }

  const scan = await new AxeBuilder({ page }).include('.glossary').include('#tab-hypertree')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('balanced signature budget distinguishes partial and full exhaustion', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.getByRole('tab', { name: 'vs RSA / Dilithium' }).press('Enter');
  const section = page.locator('#limited-signature-use');
  const daily = section.getByLabel('Daily signatures across all workers');
  const years = section.getByLabel('Years of use', { exact: false });
  const keys = section.getByLabel('Independently managed keys');
  const result = section.getByRole('status');

  await daily.fill('1700704');
  await years.fill('1');
  await keys.fill('37');
  await expect(result).toContainText('620,756,960 signatures');
  await expect(result).toContainText('16,777,216');
  await expect(result).toContainText('At least one key reaches the modeled limit.');
  await expect(result).toContainText('32 additional signatures in total.');
  await expect(result).not.toContainText('no remaining budget');
  await expect(keys).toBeFocused();

  await daily.fill('16777216');
  await keys.fill('365');
  await expect(result).toContainText('All modeled keys reach the limit.');
  await expect(result).not.toContainText('additional signatures in total');
  await keys.fill('364');
  await expect(result).toContainText('Budget exceeded');
  await expect(result).not.toContainText('reach the limit');
  await keys.fill('366');
  await expect(result).toContainText('Within this modeled budget');
  const scan = await new AxeBuilder({ page }).include('#limited-signature-use')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
