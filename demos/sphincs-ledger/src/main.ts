import './styles.css';
import { bindSignatureBudget } from './signature-budget';
bindSignatureBudget();
import {
  generateKeyPair,
  sign,
  verify,
  PARAM_SIZES,
  type SphincsParamSet,
  type SphincsKeyPair,
} from './crypto/sphincs';
import { bytesToHex, sha256Hex } from './crypto/hash';
import { buildMerkleTree, getAuthPath, verifyAuthPath } from './crypto/merkle';
import { renderMerkleTree, walkAuthPath } from './visualization/tree';
import {
  generateWotsKeyPair,
  wotsSign,
  wotsVerify,
  wotsForge,
  checkReuseWarning,
  type WotsKeyPair,
  type WotsSignatureResult,
} from './crypto/wots';
import { renderWotsChain, animateForge } from './visualization/wots-chain';
import {
  WP_LEN,
  WP_LEN1,
  WP_LEN2,
  generateWotsPlusKeyPair,
  wotsPlusSign,
  wotsPlusVerify,
  observeSignatures,
  forgeAttempt,
  searchForgeableMessage,
  type WotsPlusKeyPair,
  type WotsPlusSignature,
} from './crypto/wotsplus';
import { getStructuralParams, getWotsDimensions } from './crypto/params';
import { computeForsIndices, buildFors, illustrativeForgeryProbability } from './crypto/fors';
import { renderFors } from './visualization/fors';
import { renderHypertree } from './visualization/hypertree';
import { Ledger } from './ledger/ledger';
import { mountSphincsLedgerChallenge } from './student-challenge';

type ThemeMode = 'dark' | 'light';

const documentRoot = document.documentElement;
const themeToggle = document.getElementById('theme-toggle') as HTMLButtonElement | null;
const themeColorMeta = document.querySelector('meta[name="theme-color"]');

function getCurrentTheme(): ThemeMode {
  return documentRoot.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}

function syncThemeToggle(theme: ThemeMode) {
  if (themeToggle) {
    themeToggle.textContent = theme === 'dark' ? '🌙' : '☀️';
    themeToggle.setAttribute('aria-label', theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
  }

  const background = getComputedStyle(documentRoot).getPropertyValue('--bg').trim();
  if (themeColorMeta && background) {
    themeColorMeta.setAttribute('content', background);
  }
}

function setTheme(theme: ThemeMode) {
  documentRoot.setAttribute('data-theme', theme);
  localStorage.setItem('theme', theme);
  syncThemeToggle(theme);
}

if (!documentRoot.getAttribute('data-theme')) {
  documentRoot.setAttribute('data-theme', 'dark');
}
syncThemeToggle(getCurrentTheme());

themeToggle?.addEventListener('click', () => {
  setTheme(getCurrentTheme() === 'dark' ? 'light' : 'dark');
});

// ─── Speed tracking ───
const speedRecords: Record<string, number[]> = {};

function recordSpeed(paramSet: string, ms: number) {
  if (!speedRecords[paramSet]) speedRecords[paramSet] = [];
  speedRecords[paramSet].push(ms);
  renderSpeedChart();
}

// ─── Tab switching ───
const allTabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab'));

const CHALLENGE_HASHES = ['#challenge', '#student-adversary', '#attack-challenge'];

function activateTab(btn: HTMLButtonElement, focus = true) {
  allTabs.forEach((t) => {
    t.classList.remove('active');
    t.setAttribute('aria-selected', 'false');
    t.setAttribute('tabindex', '-1');
  });
  document.querySelectorAll('.tab-panel').forEach((p) => {
    p.classList.remove('active');
    p.classList.add('hidden');
  });
  btn.classList.add('active');
  btn.setAttribute('aria-selected', 'true');
  btn.setAttribute('tabindex', '0');
  if (focus) btn.focus();
  // Each tab names its own panel; the Challenge panel is not called tab-challenge.
  const panel = document.getElementById(btn.getAttribute('aria-controls') ?? `tab-${btn.dataset.tab}`);
  if (panel) {
    panel.classList.add('active');
    panel.classList.remove('hidden');
  }
  // The address names the Challenge while its tab is open, and only then.
  if (btn.dataset.tab === 'challenge') {
    if (location.hash !== '#challenge' && !location.hash.startsWith('#share=')) {
      history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    }
  } else if (CHALLENGE_HASHES.includes(location.hash) || location.hash.startsWith('#share=')) {
    history.replaceState(null, '', `${location.pathname}${location.search}`);
  }
}

// Pointer activation scrolls to the panel. Keyboard activation keeps the
// focused tab visible so Tab can move into the selected panel.
allTabs.forEach((btn) => btn.addEventListener('click', (event) => {
  activateTab(btn);
  if (event.detail > 0) {
    document.getElementById(btn.getAttribute('aria-controls') ?? '')?.scrollIntoView({ block: 'start' });
  }
}));

// Jump to a tab by its data-tab name (used by the guided learn-path steps and the
// "See the X tab" links inside the Peek-inside pipeline).
function gotoTab(tabName: string) {
  const btn = allTabs.find((t) => t.dataset.tab === tabName);
  if (btn) {
    activateTab(btn);
    btn.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
}
// Delegated so it also catches the Peek-inside links injected after page load.
document.body.addEventListener('click', (e) => {
  const target = (e.target as HTMLElement).closest<HTMLElement>('[data-goto]');
  if (target) {
    e.preventDefault();
    gotoTab(target.dataset.goto!);
  }
});

// Keyboard arrow navigation for tablist (WCAG)
document.querySelector('.tabs')?.addEventListener('keydown', (e) => {
  const ev = e as KeyboardEvent;
  const idx = allTabs.indexOf(document.activeElement as HTMLButtonElement);
  if (idx === -1) return;
  let next = -1;
  if (ev.key === 'ArrowRight') {
    next = (idx + 1) % allTabs.length;
  } else if (ev.key === 'ArrowLeft') {
    next = (idx - 1 + allTabs.length) % allTabs.length;
  } else if (ev.key === 'Home') {
    next = 0;
  } else if (ev.key === 'End') {
    next = allTabs.length - 1;
  }
  if (next >= 0) {
    ev.preventDefault();
    activateTab(allTabs[next]);
  }
});

// Set initial tabindex state
allTabs.forEach((btn) => {
  btn.setAttribute('tabindex', btn.classList.contains('active') ? '0' : '-1');
});

// ─── TAB 1: Sign & Verify ───
const paramSelect = document.getElementById('param-select') as HTMLSelectElement;
const paramInfo = document.getElementById('param-info')!;
const messageInput = document.getElementById('message-input') as HTMLTextAreaElement;
const btnGenerate = document.getElementById('btn-generate') as HTMLButtonElement;
const signSpinner = document.getElementById('sign-spinner')!;
const signStatus = document.getElementById('sign-status')!;
const signOutput = document.getElementById('sign-output')!;
const btnVerify = document.getElementById('btn-verify') as HTMLButtonElement;
const verifyOutput = document.getElementById('verify-output')!;
const btnTamperSig = document.getElementById('btn-tamper-sig') as HTMLButtonElement;
const btnTamperMsg = document.getElementById('btn-tamper-msg') as HTMLButtonElement;
const tamperOutput = document.getElementById('tamper-output')!;

const peekCard = document.getElementById('peek-card')!;
const btnPeek = document.getElementById('btn-peek') as HTMLButtonElement;
const peekBody = document.getElementById('peek-body')!;
const peekSchematic = document.getElementById('peek-schematic')!;
const peekSteps = document.getElementById('peek-steps')!;

let currentKeyPair: SphincsKeyPair | null = null;
let currentSignature: Uint8Array | null = null;
let currentMessage: Uint8Array | null = null;
let currentParamSet: SphincsParamSet = 'sha2-128f';

// Bridge the opaque hex blob to the mechanism tabs: render the same amber-path
// hypertree schematic and a plain-language pipeline. Noble does not expose the
// signature's internal indices, so its amber path is explicitly illustrative.
function renderPeek() {
  if (!currentSignature) return;
  const p = getStructuralParams(currentParamSet);
  const randomizer = bytesToHex(currentSignature.subarray(0, p.n));
  renderHypertree(peekSchematic, p, currentParamSet);
  peekSteps.innerHTML =
    peekStep(1, `The signer derives the ${p.n}-byte randomizer <strong>R</strong> from its secret PRF key, fresh randomness, and the framed message. This signature starts with <code data-testid="signature-r">${randomizer}</code>. The message digest uses R, PK.seed, PK.root, and the framed message. It selects the FORS leaves and the bottom hypertree address.`, 'fors') +
    peekStep(2, `The verifier climbs each revealed leaf and its authentication path to recover <strong>that tree's fixed root</strong>. Only when all ${p.k} roots are in hand are they hashed together into the <strong>FORS public key</strong> (the amber box at the bottom). The selected leaves are signature elements, not the public key itself. FORS is a <em>few-time</em> signature, so reuse degrades gracefully.`, 'fors') +
    peekStep(3, `A single <strong>WOTS+ leaf</strong> in the bottom XMSS tree signs that FORS public key. WOTS+ is <em>one-time</em>, and SLH-DSA is stateless, so nothing stops the digest from selecting the same leaf again. What makes that safe is that a given WOTS+ key always authenticates <em>one fixed value</em> — the FORS or XMSS public key its position determines — so a repeat signs the identical bytes rather than a second, different message.`, 'wots') +
    peekStep(4, `The path then <strong>climbs ${p.d} XMSS layers</strong>: each tree's root is signed by a leaf of the tree above, following the amber line.`, 'hypertree') +
    peekStep(5, `The top root is <strong>PK.root</strong>. It is half the public key, not all of it: FIPS 205 publishes <strong>PK.seed ∥ PK.root</strong>, ${p.n} bytes each, ${2 * p.n} in total. And the signature opens with the ${p.n}-byte randomizer <strong>R</strong> before the climb — R + FORS sig + ${p.d} × (WOTS+ sig + auth path) — which is ${PARAM_SIZES[currentParamSet].signature.toLocaleString()} bytes.`, 'hypertree');
}

function peekStep(n: number, text: string, tab: string): string {
  return `<div class="peek-step" role="listitem"><span class="peek-step-num" aria-hidden="true">${n}</span>` +
    `<span>${text} <a href="#" data-goto="${tab}">See the ${tab === 'fors' ? 'FORS' : tab === 'wots' ? 'WOTS+' : 'Hypertree'} tab →</a></span></div>`;
}

btnPeek.addEventListener('click', () => {
  const open = peekBody.hasAttribute('hidden');
  if (open) {
    renderPeek();
    peekBody.removeAttribute('hidden');
    btnPeek.setAttribute('aria-expanded', 'true');
    btnPeek.textContent = 'Hide the mechanism';
  } else {
    peekBody.setAttribute('hidden', '');
    btnPeek.setAttribute('aria-expanded', 'false');
    btnPeek.textContent = 'Show the mechanism';
  }
});

function updateParamInfo() {
  currentParamSet = paramSelect.value as SphincsParamSet;
  const p = PARAM_SIZES[currentParamSet];
  paramInfo.innerHTML = `
    <span class="label">Public key</span><span class="value">${p.publicKey} bytes</span>
    <span class="label">Private key</span><span class="value">${p.privateKey} bytes</span>
    <span class="label">Signature</span><span class="value">${p.signature.toLocaleString()} bytes</span>
    <span class="label">NIST security category</span><span class="value">Category ${p.securityCategory}</span>
  `;
  updateWotsScaleNote();
}
let signingRevision = 0;
let signingNeedsRefresh = false;
function clearSigningResult(): void {
  signingRevision++;
  signStatus.textContent = '';
  signStatus.classList.add('sr-only');
  currentKeyPair = currentSignature = currentMessage = null;
  for (const output of [signOutput, verifyOutput, tamperOutput]) {
    output.replaceChildren();
    output.classList.add('hidden');
  }
  peekCard.hidden = true;
  peekBody.hidden = true;
  peekSteps.replaceChildren();
  btnPeek.setAttribute('aria-expanded', 'false');
  btnPeek.textContent = 'Show the mechanism';
  signSpinner.classList.add('hidden');
  btnVerify.disabled = btnTamperSig.disabled = btnTamperMsg.disabled = true;
  btnGenerate.removeAttribute('aria-disabled');
}
function retireSigningResult(): void {
  signingNeedsRefresh ||= currentSignature !== null || btnGenerate.getAttribute('aria-disabled') === 'true';
  clearSigningResult();
  if (signingNeedsRefresh) {
    signStatus.classList.remove('sr-only');
    signStatus.textContent = 'Inputs changed. Generate a new signature before verifying.';
  }
}
messageInput.addEventListener('input', retireSigningResult);
paramSelect.addEventListener('change', () => {
  retireSigningResult();
  updateParamInfo();
});
updateParamInfo();

btnGenerate.addEventListener('click', async () => {
  if (btnGenerate.getAttribute('aria-disabled') === 'true') return;
  signingNeedsRefresh = false;
  clearSigningResult();
  const revision = signingRevision;
  const params = paramSelect.value as SphincsParamSet;
  currentParamSet = params;
  const msg = new TextEncoder().encode(messageInput.value);

  signSpinner.classList.remove('hidden');
  signStatus.textContent = 'Signing the current message…';
  signOutput.classList.add('hidden');
  btnGenerate.setAttribute('aria-disabled', 'true');

  try {
    const t0 = performance.now();
    const keyPair = await generateKeyPair(params);
    if (revision !== signingRevision) return;
    const tKeygen = performance.now() - t0;

    const t1 = performance.now();
    const sig = await sign(keyPair.privateKey, msg, params);
    if (revision !== signingRevision) return;
    const tSign = performance.now() - t1;

    currentKeyPair = keyPair;
    currentSignature = sig;
    currentMessage = msg;

    recordSpeed(params, tSign);

    const signaturePreview = sig.subarray(0, 40);
    signOutput.innerHTML =
      `<strong>Keygen:</strong> ${tKeygen.toFixed(1)} ms\n` +
      `<strong>Signing:</strong> ${tSign.toFixed(1)} ms\n\n` +
      `<strong>Public key (${keyPair.publicKey.length} B):</strong>\n${bytesToHex(keyPair.publicKey)}\n\n` +
      `<strong>Private key (${keyPair.privateKey.length} B):</strong> Bytes hidden.\n\n` +
      `<strong>Signature (${sig.length.toLocaleString()} B, first ${signaturePreview.length} B shown):</strong>\n${bytesToHex(signaturePreview)}…`;
    signOutput.classList.remove('hidden');
    signStatus.textContent = 'Signature generated. Use Verify Signature to check it.';

    btnVerify.disabled = false;
    btnTamperSig.disabled = false;
    btnTamperMsg.disabled = msg.length === 0;
    verifyOutput.classList.add('hidden');
    tamperOutput.classList.add('hidden');

    // Reveal the mechanism bridge; refresh it if the learner already opened it.
    peekCard.removeAttribute('hidden');
    if (!peekBody.hasAttribute('hidden')) renderPeek();
  } catch {
    if (revision !== signingRevision) return;
    const failure = document.createElement('span');
    failure.className = 'text-danger';
    failure.textContent = 'Signing did not complete. No signature is available to verify. Try generating a fresh signature.';
    signStatus.textContent = failure.textContent;
    signOutput.replaceChildren(failure);
    signOutput.classList.remove('hidden');
  } finally {
    if (revision === signingRevision) {
      signSpinner.classList.add('hidden');
      btnGenerate.removeAttribute('aria-disabled');
    }
  }
});

btnVerify.addEventListener('click', async () => {
  if (!currentKeyPair || !currentSignature || !currentMessage) return;
  const revision = signingRevision;
  const t0 = performance.now();
  const valid = await verify(currentKeyPair.publicKey, currentMessage, currentSignature, currentParamSet);
  if (revision !== signingRevision) return;
  const elapsed = performance.now() - t0;
  verifyOutput.innerHTML = valid
    ? `<span class="badge badge-valid">VERIFIED</span> in ${elapsed.toFixed(1)} ms — the signature verifies for ${currentMessage.length} message bytes under the generated public key.`
    : `<span class="badge badge-invalid">FAILED</span> in ${elapsed.toFixed(1)} ms — verification rejected.`;
  verifyOutput.classList.remove('hidden');
});

btnTamperSig.addEventListener('click', async () => {
  if (!currentKeyPair || !currentSignature || !currentMessage) return;
  const revision = signingRevision;
  const tampered = new Uint8Array(currentSignature);
  tampered[0] ^= 0x01; // flip one bit of the first byte
  const mgf1 = getStructuralParams(currentParamSet).n === 16 ? 'MGF1-SHA-256' : 'MGF1-SHA-512';
  const valid = await verify(currentKeyPair.publicKey, currentMessage, tampered, currentParamSet);
  if (revision !== signingRevision) return;
  tamperOutput.innerHTML = valid
    ? `<span class="badge badge-valid">VERIFIED</span> — unexpected!`
    : `<span class="badge badge-invalid">REJECTED</span> — flipped one bit in byte[0], the first byte of the signature randomizer R. Verification recomputes H_msg with ${mgf1} using the altered R, the public key, and the message. The rebuilt hypertree root differs from the public key’s root.`;
  tamperOutput.classList.remove('hidden');
});

btnTamperMsg.addEventListener('click', async () => {
  if (!currentKeyPair || !currentSignature || !currentMessage) return;
  const revision = signingRevision;
  const tampered = new Uint8Array(currentMessage);
  tampered[0] ^= 0x01;
  const mgf1 = getStructuralParams(currentParamSet).n === 16 ? 'MGF1-SHA-256' : 'MGF1-SHA-512';
  const valid = await verify(currentKeyPair.publicKey, tampered, currentSignature!, currentParamSet);
  if (revision !== signingRevision) return;
  tamperOutput.innerHTML = valid
    ? `<span class="badge badge-valid">VERIFIED</span> — unexpected!`
    : `<span class="badge badge-invalid">REJECTED</span> — flipped one bit in the first message byte. The changed message gives a different H_msg (using ${mgf1}), so the rebuilt hypertree root differs from the public key’s root.`;
  tamperOutput.classList.remove('hidden');
});

// ─── TAB 2: Merkle Tree ───
const treeLeavesSelect = document.getElementById('tree-leaves') as HTMLSelectElement;
const btnBuildTree = document.getElementById('btn-build-tree') as HTMLButtonElement;
const leafSelect = document.getElementById('leaf-select') as HTMLSelectElement;
const btnVerifyLeaf = document.getElementById('btn-verify-leaf') as HTMLButtonElement;
const treeContainer = document.getElementById('tree-container')!;
const treeVerifyOutput = document.getElementById('tree-verify-output')!;
const treeCheckStatus = document.getElementById('tree-check-status')!;
const treeProofDetails = document.querySelector<HTMLDetailsElement>('#tree-proof-details')!;
const treeProofHashes = document.getElementById('tree-proof-hashes')!;
const treeCaption = document.getElementById('tree-caption')!;

let treeLeaves: Uint8Array[] = [];
let treeRoot: Awaited<ReturnType<typeof buildMerkleTree>> | null = null;
let treeBusy = false;

function setTreeBusy(busy: boolean): void {
  treeBusy = busy;
  treeLeavesSelect.disabled = busy;
  leafSelect.disabled = busy || !treeRoot;
  btnVerifyLeaf.disabled = !treeRoot;
  for (const button of [btnBuildTree, btnVerifyLeaf]) {
    button.setAttribute('aria-disabled', String(busy || button.disabled));
  }
}

function clearLeafResult(): void {
  treeCheckStatus.textContent = '';
  treeCaption.hidden = true;
  treeCaption.replaceChildren();
  treeVerifyOutput.classList.add('hidden');
  treeVerifyOutput.replaceChildren();
  treeProofDetails.open = false;
  treeProofDetails.hidden = true;
  treeProofHashes.replaceChildren();
}

function clearTree(): void {
  treeLeaves = [];
  treeRoot = null;
  treeContainer.replaceChildren();
  treeContainer.hidden = true;
  leafSelect.replaceChildren();
  clearLeafResult();
}

treeLeavesSelect.addEventListener('change', () => {
  clearTree();
  setTreeBusy(false);
});
leafSelect.addEventListener('change', () => {
  clearLeafResult();
  if (treeRoot) renderMerkleTree(treeContainer, treeRoot);
});

btnBuildTree.addEventListener('click', async () => {
  if (treeBusy) return;
  clearTree();
  setTreeBusy(true);
  try {
    const count = Number(treeLeavesSelect.value);
    const leaves = Array.from({ length: count }, () => crypto.getRandomValues(new Uint8Array(32)));
    const root = await buildMerkleTree(leaves);
    treeLeaves = leaves;
    treeRoot = root;
    renderMerkleTree(treeContainer, root);
    treeContainer.hidden = false;

    for (let i = 0; i < count; i++) {
      leafSelect.add(new Option(`Leaf ${i}`, String(i)));
    }
  } catch {
    clearTree();
    treeCaption.textContent = 'Could not build the tree. Try again.';
    treeCheckStatus.textContent = treeCaption.textContent;
    treeCaption.hidden = false;
  } finally {
    setTreeBusy(false);
  }
});

btnVerifyLeaf.addEventListener('click', async () => {
  const root = treeRoot;
  if (treeBusy || !root) return;
  const leafIdx = Number(leafSelect.value);
  clearLeafResult();
  setTreeBusy(true);
  treeCaption.textContent = `Checking leaf ${leafIdx}…`;
  treeCheckStatus.textContent = treeCaption.textContent;
  treeCaption.hidden = false;

  try {
    const authPath = await getAuthPath(treeLeaves, leafIdx);
    const leafHash = await sha256Hex(treeLeaves[leafIdx]);
    const { valid, intermediates } = await verifyAuthPath(leafHash, leafIdx, authPath, root.hash);

    // Followable, narrated single-path walk: static tree, one edge lit per level,
    // with the running computed hash shown next to the highlight.
    treeCaption.hidden = false;
    treeCaption.innerHTML =
      `<strong>Climbing from leaf ${leafIdx}.</strong> Each level combines the current node with its ` +
      `authentication-path sibling to compute the parent — repeat until we reach the root.`;
    await walkAuthPath(treeContainer, root, authPath, leafIdx, intermediates, (step) => {
      treeCaption.innerHTML =
        `<strong>${step.isRoot ? 'Final level' : 'Level ' + step.level}:</strong> ` +
        `SHA-256( ${step.siblingIsRight ? 'node ‖ sibling' : 'sibling ‖ node'} ) → ` +
        `<span class="caption-hash">${step.parentHash.substring(0, 24)}…</span>` +
        (step.isRoot ? '  — this is the computed root.' : '');
    });

    let html = `<strong>Leaf ${leafIdx} verification: </strong>`;
    html += valid
      ? `<span class="badge badge-valid">ROOT MATCHES</span>`
      : `<span class="badge badge-invalid">MISMATCH</span>`;
    html += `\n\n<strong>Authentication path (sibling hashes):</strong>\n`;
    authPath.forEach((h, i) => { html += `  Level ${i}: ${h.substring(0, 16)}…\n`; });
    html += `\n<strong>Intermediate computations:</strong>\n`;
    intermediates.forEach((h, i) => { html += `  Step ${i}: ${h.substring(0, 16)}…\n`; });
    html += `\n<strong>Computed root:</strong> ${intermediates[intermediates.length - 1].substring(0, 32)}…`;
    html += `\n<strong>Expected root:</strong> ${root.hash.substring(0, 32)}…`;

    treeVerifyOutput.innerHTML = html;
    treeVerifyOutput.classList.remove('hidden');
    treeCheckStatus.textContent = valid
      ? `Leaf ${leafIdx} verified. The computed root matches.`
      : `Leaf ${leafIdx} verification failed. The computed root differs.`;

    let nodeIndex = leafIdx;
    const siblings = authPath.map((hash, level) => {
      const side = nodeIndex % 2 === 0 ? 'right' : 'left';
      nodeIndex = Math.floor(nodeIndex / 2);
      return `Level ${level} sibling on ${side}: ${hash}`;
    });
    treeProofHashes.textContent = [
      `Leaf hash: ${leafHash}`,
      ...siblings,
      `Computed root: ${intermediates.at(-1)}`,
      `Expected root: ${root.hash}`,
    ].join('\n');
    treeProofDetails.hidden = false;
  } catch {
    treeCaption.textContent = 'Could not finish the path check. Try again.';
    treeCheckStatus.textContent = treeCaption.textContent;
  } finally {
    setTreeBusy(false);
  }
});

// ─── TAB 3: WOTS+ ───
const btnGenWots = document.getElementById('btn-gen-wots') as HTMLButtonElement;
const wotsChainContainer = document.getElementById('wots-chains')!;
const wotsSignControls = document.getElementById('wots-sign-controls')!;
const wotsNibble = document.getElementById('wots-nibble') as HTMLInputElement;
const wotsChainIdx = document.getElementById('wots-chain-idx') as HTMLInputElement;
const btnWotsSign = document.getElementById('btn-wots-sign') as HTMLButtonElement;
const btnWotsVerify = document.getElementById('btn-wots-verify') as HTMLButtonElement;
const wotsReuseWarning = document.getElementById('wots-reuse-warning')!;
const wotsOutput = document.getElementById('wots-output')!;
const wotsForgeControls = document.getElementById('wots-forge-controls')!;
const wotsForgeChain = document.getElementById('wots-forge-chain') as HTMLInputElement;
const wotsForgeStep = document.getElementById('wots-forge-step') as HTMLInputElement;
const btnWotsForge = document.getElementById('btn-wots-forge') as HTMLButtonElement;
const wotsForgeOutput = document.getElementById('wots-forge-output')!;
const wotsForgeCaption = document.getElementById('wots-forge-caption')!;

let wotsKeyPair: WotsKeyPair | null = null;
let wotsLastSig: WotsSignatureResult | null = null;
let wotsSignCount = 0;

// Re-render a chain showing the current signature step (amber) plus every step
// ever revealed on it (orange) — activates the previously-dead revealedIndices hook.
function rerenderWotsChain(chainIdx: number, sig?: WotsSignatureResult) {
  if (!wotsKeyPair) return;
  const div = document.getElementById(`wots-chain-${chainIdx}`)!;
  renderWotsChain(div, wotsKeyPair.chains[chainIdx], sig, wotsKeyPair.chains[chainIdx].revealedSteps);
}

btnGenWots.addEventListener('click', async () => {
  wotsKeyPair = await generateWotsKeyPair(4);
  wotsSignCount = 0;
  wotsLastSig = null;
  wotsReuseWarning.classList.add('hidden');
  wotsOutput.classList.add('hidden');
  wotsForgeControls.style.display = 'none';
  wotsForgeOutput.classList.add('hidden');

  wotsChainContainer.innerHTML = '';
  for (let i = 0; i < wotsKeyPair.chains.length; i++) {
    const div = document.createElement('div');
    div.id = `wots-chain-${i}`;
    const label = document.createElement('div');
    label.className = 'muted';
    label.style.marginTop = '8px';
    label.textContent = `Chain ${i}`;
    wotsChainContainer.appendChild(label);
    wotsChainContainer.appendChild(div);
    renderWotsChain(div, wotsKeyPair.chains[i]);
  }

  wotsSignControls.style.display = 'flex';
  btnWotsVerify.disabled = true;
});

btnWotsSign.addEventListener('click', () => {
  if (!wotsKeyPair) return;
  const nibble = parseInt(wotsNibble.value);
  const chainIdx = parseInt(wotsChainIdx.value);
  // Guard out-of-range / empty inputs (the HTML max attribute does not block
  // typed or empty values, which would otherwise crash with an undefined chain).
  if (!Number.isInteger(nibble) || nibble < 0 || nibble > 15 ||
      !Number.isInteger(chainIdx) || chainIdx < 0 || chainIdx >= wotsKeyPair.chains.length) {
    wotsOutput.innerHTML = `<span class="badge badge-invalid">INVALID</span> Enter nibble 0–15 and chain 0–${wotsKeyPair.chains.length - 1}.`;
    wotsOutput.classList.remove('hidden');
    return;
  }
  const chain = wotsKeyPair.chains[chainIdx];

  wotsLastSig = wotsSign(wotsKeyPair, nibble, chainIdx);

  // Accumulate the revealed step on THIS chain (persists across signatures).
  chain.revealedSteps.add(wotsLastSig.revealedStep);
  wotsKeyPair.signedMessages.push(`nibble-${nibble}-chain-${chainIdx}`);
  wotsSignCount++;

  // Honest, per-chain reuse detection (driven by actual revealed steps).
  const reuse = checkReuseWarning(wotsKeyPair);
  if (reuse.isReuse) {
    wotsReuseWarning.textContent = reuse.warning;
    wotsReuseWarning.classList.remove('hidden');
  } else {
    wotsReuseWarning.classList.add('hidden');
  }

  // Re-render with the current step (amber) + all accumulated reveals (orange).
  rerenderWotsChain(chainIdx, wotsLastSig);

  const revealedList = [...chain.revealedSteps].sort((a, b) => a - b).join(', ');
  wotsOutput.innerHTML =
    `<strong>Signed:</strong> nibble=${nibble}, chain=${chainIdx}\n` +
    `<strong>Revealed step:</strong> ${wotsLastSig.revealedStep} of ${chain.chainLength}\n` +
    `<strong>Steps to public key:</strong> ${wotsLastSig.stepsToPublicKey}\n` +
    `<strong>Revealed value:</strong> ${bytesToHex(wotsLastSig.revealedValue).substring(0, 32)}…\n` +
    `<strong>All steps revealed on chain ${chainIdx}:</strong> [${revealedList}]` +
    (chain.revealedSteps.size >= 2
      ? `  ← lowest = ${Math.min(...chain.revealedSteps)}; every higher point on this chain can now be derived.`
      : '');
  wotsOutput.classList.remove('hidden');
  btnWotsVerify.disabled = false;

  // Enable chain derivation once any point is revealed; choose a useful target.
  wotsForgeControls.style.display = 'flex';
  wotsForgeChain.value = String(chainIdx);
});

btnWotsForge.addEventListener('click', async () => {
  if (!wotsKeyPair) return;
  const chainIdx = parseInt(wotsForgeChain.value);
  const targetStep = parseInt(wotsForgeStep.value);
  const chain = wotsKeyPair.chains[chainIdx];
  if (!chain) {
    wotsForgeOutput.innerHTML = `<span class="badge badge-invalid">INVALID</span> Chain index must be 0–${wotsKeyPair.chains.length - 1}.`;
    wotsForgeOutput.classList.remove('hidden');
    return;
  }

  const result = await wotsForge(chain, chainIdx, targetStep);
  if ('error' in result) {
    wotsForgeCaption.hidden = true;
    wotsForgeOutput.innerHTML = `<span class="badge badge-invalid">CANNOT FORGE</span> ${result.error}`;
    wotsForgeOutput.classList.remove('hidden');
    return;
  }

  // Re-render this chain fresh (private=red, revealed=orange) then animate the
  // attacker hashing forward from the lowest revealed box to the target step.
  const chainDiv = document.getElementById(`wots-chain-${chainIdx}`);
  if (chainDiv) {
    renderWotsChain(chainDiv, chain, undefined, chain.revealedSteps);
    btnWotsForge.disabled = true;
    wotsForgeCaption.hidden = false;
    wotsForgeCaption.innerHTML =
      `<strong>Attacker starts at the lowest revealed box (step ${result.basisStep}).</strong> ` +
      `It never touches the red Private box — it only hashes forward.`;
    await animateForge(chainDiv, result.basisStep, result.targetStep, (from, to, isFinal) => {
      if (from === to) {
        wotsForgeCaption.innerHTML =
          `<strong>Grabbing the revealed value at step ${from}.</strong> ` +
          `The red Private box (step 0) stays untouched.`;
      } else {
        wotsForgeCaption.innerHTML =
          `SHA-256 forward: step ${from} → step ${to}` +
          (isFinal
            ? `. <strong>The derived value snaps into place at step ${to}</strong> — identical to the honest signer's box and hashing to this chain's endpoint.`
            : ` (${to - result.basisStep}× from the start).`);
      }
    });
    btnWotsForge.disabled = false;
  }

  // Verify this derived chain point against the genuine chain endpoint. This is
  // not a complete WOTS+ signature: the teaching model has no checksum chains.
  const valid = await wotsVerify(chain.publicKey, {
    chainIndex: chainIdx,
    revealedStep: result.targetStep,
    revealedValue: result.forgedValue,
    stepsToPublicKey: result.stepsToPublicKey,
  });

  wotsForgeOutput.innerHTML =
    `<strong>Derived chain point ${chainIdx}, target step ${result.targetStep}</strong>\n` +
    `Attacker started from the LOWEST revealed step (${result.basisStep}) and hashed forward ` +
    `${result.targetStep - result.basisStep}× — never touching the private seed.\n` +
    `<strong>Derived value:</strong> ${bytesToHex(result.forgedValue).substring(0, 32)}…\n` +
    `<strong>Equals honest signer's value at step ${result.targetStep}:</strong> ` +
    (result.matchesReal ? '<span class="badge badge-valid">YES</span>' : '<span class="badge badge-invalid">no</span>') + '\n' +
    `<strong>Hashes to this chain's public endpoint:</strong> ` +
    (valid
      ? `<span class="badge badge-invalid">CHAIN POINT EXPOSED</span> — genuine one-chain leakage; not a complete WOTS+ signature forgery because checksum chains are omitted.`
      : `<span class="badge badge-valid">rejected</span>`);
  wotsForgeOutput.classList.remove('hidden');
});

btnWotsVerify.addEventListener('click', async () => {
  if (!wotsKeyPair || !wotsLastSig) return;
  const chainIdx = wotsLastSig.chainIndex;
  const valid = await wotsVerify(wotsKeyPair.chains[chainIdx].publicKey, wotsLastSig);
  wotsOutput.innerHTML +=
    `\n\n<strong>Verification:</strong> ` +
    (valid
      ? `<span class="badge badge-valid">VALID</span> — hashed forward ${wotsLastSig.stepsToPublicKey} times from revealed value and reached the public key.`
      : `<span class="badge badge-invalid">FAILED</span>`);
});

// ─── TAB 3b: COMPLETE WOTS+ (with the Winternitz checksum) ───
// The panel above is the checksum-free teaching chain and says so. This one is
// the whole one-time signature, so a forgery verdict here is a real verdict:
// every verdict below is wotsPlusVerify() run against the honest public key.

const btnWpGen = document.getElementById('btn-wp-gen') as HTMLButtonElement;
const wpSignControls = document.getElementById('wp-sign-controls')!;
const wpMessage = document.getElementById('wp-message') as HTMLInputElement;
const btnWpSign = document.getElementById('btn-wp-sign') as HTMLButtonElement;
const wpDigits = document.getElementById('wp-digits')!;
const wpReuseWarning = document.getElementById('wp-reuse-warning')!;
const wpForgeControls = document.getElementById('wp-forge-controls')!;
const wpForgeHelp = document.getElementById('wp-forge-help')!;
const wpTarget = document.getElementById('wp-target') as HTMLInputElement;
const btnWpForge = document.getElementById('btn-wp-forge') as HTMLButtonElement;
const wpForgeOutput = document.getElementById('wp-forge-output')!;

// The search budget the page offers, and the number quoted next to the button.
const WP_FORGE_BUDGET = 20000;

// Fill the scale note from the constants the code actually runs on, so the
// stated parameters cannot drift away from the implementation.
function setText(id: string, value: string) {
  const el = document.getElementById(id);
  if (el) el.textContent = value;
}
setText('wp-len-msg', String(WP_LEN1));
setText('wp-len-csum', String(WP_LEN2));
setText('wp-scale-len1', String(WP_LEN1));
setText('wp-scale-len2', String(WP_LEN2));
setText('wp-scale-len', String(WP_LEN));
function updateWotsScaleNote() {
  const p = getWotsDimensions(currentParamSet);
  setText('wp-scale-fips-set', `SLH-DSA-${currentParamSet.replace('sha2-', 'SHA2-')}`);
  setText('wp-scale-fips-bits', String(p.messageBits));
  setText('wp-scale-fips-len1', String(p.len1));
  setText('wp-scale-fips-len2', String(p.len2));
  setText('wp-scale-fips-len', String(p.len));
}
updateWotsScaleNote();
setText('wp-budget', WP_FORGE_BUDGET.toLocaleString());

let wpKeyPair: WotsPlusKeyPair | null = null;
let wpSigs: WotsPlusSignature[] = [];

function wpHex(digits: number[]): string {
  return digits.map((d) => d.toString(16).toUpperCase()).join(' ');
}

function wpDigitRow(label: string, digits: number[]): string {
  const cells = digits
    .map((d, i) => {
      const hex = d.toString(16).toUpperCase();
      return i === WP_LEN1 ? `| ${hex}` : hex;
    })
    .join(' ');
  return `${label.padEnd(34)} ${cells}`;
}

function renderWpDigits() {
  if (!wpKeyPair) return;
  const lines = [
    `Public key: ${bytesToHex(wpKeyPair.publicKey).substring(0, 32)}…`,
    '',
    `${wpDigitRow('chain', Array.from({ length: WP_LEN }, (_, i) => i))}`,
    `(left of the bar: ${WP_LEN1} message digits. right of it: ${WP_LEN2} checksum digits.)`,
    '',
  ];
  for (const s of wpSigs) {
    lines.push(wpDigitRow(`sig: ${s.message}`.slice(0, 34), s.digits));
  }
  if (wpSigs.length > 1) {
    lines.push(wpDigitRow('ATTACKER FLOOR (per-chain min)', observeSignatures(wpSigs).lowestDigit));
  }
  lines.push('');
  lines.push(
    `Signatures observed under this key: ${wpSigs.length}. The attacker can reach any digit at or ` +
      `above the floor on each chain, and nothing below it.`,
  );
  wpDigits.textContent = lines.join('\n');
  wpDigits.classList.remove('hidden');
}

function resetWpPanel() {
  wpSigs = [];
  wpDigits.classList.add('hidden');
  wpReuseWarning.classList.add('hidden');
  wpForgeOutput.classList.add('hidden');
  wpForgeControls.style.display = 'none';
  wpForgeHelp.style.display = 'none';
}

btnWpGen.addEventListener('click', async () => {
  btnWpGen.disabled = true;
  try {
    wpKeyPair = await generateWotsPlusKeyPair();
    resetWpPanel();
    wpSignControls.style.display = 'flex';
  } finally {
    btnWpGen.disabled = false;
  }
});

btnWpSign.addEventListener('click', async () => {
  if (!wpKeyPair) return;
  const message = wpMessage.value.trim();
  if (message.length === 0) {
    wpDigits.innerHTML = `<span class="badge badge-invalid">INVALID</span> Enter a message to sign.`;
    wpDigits.classList.remove('hidden');
    return;
  }
  if (wpSigs.some((s) => s.message === message)) {
    wpDigits.innerHTML =
      `<span class="badge badge-invalid">ALREADY SIGNED</span> That exact message is already signed ` +
      `under this key. Signing it again reveals nothing new — change the message to reuse the key on ` +
      `a <em>different</em> one.`;
    wpDigits.classList.remove('hidden');
    return;
  }
  btnWpSign.disabled = true;
  try {
    const sig = await wotsPlusSign(wpKeyPair, message);
    wpSigs.push(sig);

    // Real verification of the honest signature, so even the baseline verdict on
    // this panel is computed rather than asserted.
    const honestValid = await wotsPlusVerify(
      wpKeyPair.pkSeed,
      wpKeyPair.publicKey,
      sig.message,
      sig.sig,
    );
    renderWpDigits();
    wpDigits.innerHTML +=
      `\n<strong>Honest signature verifies:</strong> ` +
      (honestValid
        ? '<span class="badge badge-valid">VALID</span>'
        : '<span class="badge badge-invalid">FAILED</span>');

    if (wpSigs.length >= 2) {
      wpReuseWarning.textContent =
        `KEY REUSE: ${wpSigs.length} signatures under one WOTS+ key. Reuse can expose additional chain ` +
        `values, which is why WOTS+ keys are for one-time use. A finite search may or may not find a candidate.`;
      wpReuseWarning.classList.remove('hidden');
    } else {
      wpReuseWarning.classList.add('hidden');
    }

    wpForgeControls.style.display = 'flex';
    wpForgeHelp.style.display = '';
  } finally {
    btnWpSign.disabled = false;
  }
});

btnWpForge.addEventListener('click', async () => {
  if (!wpKeyPair || wpSigs.length === 0) return;
  const base = wpTarget.value.trim();
  if (base.length === 0) {
    wpForgeOutput.innerHTML = `<span class="badge badge-invalid">INVALID</span> Enter a target message.`;
    wpForgeOutput.classList.remove('hidden');
    return;
  }
  btnWpForge.disabled = true;
  wpForgeOutput.textContent = 'Searching…';
  wpForgeOutput.classList.remove('hidden');
  // Yield once so the "Searching…" state paints before the grind starts.
  await new Promise((resolve) => setTimeout(resolve, 0));
  try {
    const knowledge = observeSignatures(wpSigs);
    const result = await searchForgeableMessage(wpKeyPair.pkSeed, knowledge, base, WP_FORGE_BUDGET);

    if (!result.found) {
      // The reachable failure path. Report how close the search came and which
      // chains blocked it, so the refusal is evidence rather than a shrug.
      const closest = await forgeAttempt(wpKeyPair.pkSeed, knowledge, result.bestCandidate);
      wpForgeOutput.innerHTML =
        `<span class="badge badge-valid">FORGERY FAILED</span> — searched ` +
        `${result.tried.toLocaleString()} candidate messages against ${wpSigs.length} observed ` +
        `signature${wpSigs.length === 1 ? '' : 's'}; none was forgeable.\n\n` +
        `<strong>Where the checksum did the work:</strong>\n` +
        `  ${result.msgChainsCleared.toLocaleString()} of ${result.tried.toLocaleString()} candidates ` +
        `cleared every one of the ${WP_LEN1} message chains.\n` +
        `  ${result.blockedOnChecksum.toLocaleString()} of those ${result.msgChainsCleared.toLocaleString()} ` +
        `were then blocked by a checksum chain.\n\n` +
        `These counts describe only the checked candidates. Two distinct messages can share the same ` +
        `24-bit digest in this model.\n\n` +
        `<strong>Closest candidate overall:</strong> ${escapeHtml(result.bestCandidate)}\n` +
        `<strong>Its digits:</strong> ${wpHex(closest.digits)}\n` +
        `<strong>Attacker's floor:</strong> ${wpHex(knowledge.lowestDigit)}\n` +
        `<strong>Chains still out of reach (${closest.blocks.length}):</strong> ` +
        closest.blocks
          .map(
            (b) =>
              `chain ${b.chainIndex}${b.isChecksumChain ? ' (checksum)' : ''} needs ` +
              `${b.needed.toString(16).toUpperCase()}, lowest value held is ` +
              `${b.lowest.toString(16).toUpperCase()}`,
          )
          .join('; ') +
        (wpSigs.length === 1
          ? `\n\nA failed search with one signature establishes this run's outcome. It cannot prove ` +
            `that every input would fail.`
          : '');
      return;
    }

    const attempt = result.attempt!;
    // The verdict is the real verifier's, run against the honest public key.
    const valid = await wotsPlusVerify(
      wpKeyPair.pkSeed,
      wpKeyPair.publicKey,
      attempt.target,
      attempt.sig!,
    );
    const replay = wpSigs.some((s) => s.message === attempt.target);
    const collision = attempt.collidesWithObserved >= 0;

    wpForgeOutput.innerHTML =
      (valid && !replay
        ? `<span class="badge badge-invalid">FORGERY SUCCEEDED</span>`
        : `<span class="badge badge-valid">FORGERY FAILED</span>`) +
      ` — found after ${result.tried.toLocaleString()} candidate ` +
      `message${result.tried === 1 ? '' : 's'}.\n\n` +
      `<strong>Forged message:</strong> ${escapeHtml(attempt.target)}\n` +
      `<strong>Signer ever approved it:</strong> ` +
      `${replay ? 'yes — this is a replay, not a forgery' : 'no'}\n` +
      `<strong>Its digits:</strong> ${wpHex(attempt.digits)}\n` +
      `<strong>Attacker's floor:</strong> ${wpHex(knowledge.lowestDigit)} — every digit at or above ` +
      `this is reachable by hashing forward\n` +
      `<strong>Forged signature (chain 0):</strong> ` +
      `${bytesToHex(attempt.sig![0]).substring(0, 32)}…\n\n` +
      `<strong>wotsPlusVerify() against the honest public key returned:</strong> ` +
      (valid
        ? `<span class="badge badge-invalid">true</span>`
        : `<span class="badge badge-valid">false</span>`) +
      `\n\n` +
      (collision
        ? `<strong>Attribution: this is a DIGEST COLLISION, not a defeat of the checksum.</strong> The ` +
          `candidate's 24-bit digest equals that of the already-signed message ` +
          `"${escapeHtml(knowledge.observedMessages[attempt.collidesWithObserved])}", so its digits are ` +
          `identical and no checksum chain had to be beaten. The standard's WOTS+ message width is ` +
          `${getWotsDimensions(currentParamSet).messageBits} bits for the selected set; this practical ` +
          `collision search is an artefact of the toy's 24-bit width, not a claim that mathematical ` +
          `collisions are impossible at full width. The page will not credit ` +
          `the checksum break for it.`
        : `<strong>Attribution: the checksum was genuinely satisfied by a message the signer never ` +
          `approved.</strong> These digits are not any observed message's digits — they were reachable ` +
          `only from the per-chain minimum across ${wpSigs.length} signatures, a combination no single ` +
          `signature published. This is the real WOTS+ key-reuse forgery, and it works the same way at ` +
          `full FIPS 205 parameters.`);
  } finally {
    btnWpForge.disabled = false;
  }
});

// ─── TAB: FORS ───
const forsParam = document.getElementById('fors-param') as HTMLSelectElement;
const forsMessage = document.getElementById('fors-message') as HTMLInputElement;
const btnForsBuild = document.getElementById('btn-fors-build') as HTMLButtonElement;
const forsParamsCard = document.getElementById('fors-params')!;
const forsOutput = document.getElementById('fors-output')!;

function renderForsParamsCard() {
  const p = getStructuralParams(forsParam.value as SphincsParamSet);
  forsParamsCard.innerHTML = `
    <span class="label">FORS trees (k)</span><span class="value">${p.k}</span>
    <span class="label">Tree height (a)</span><span class="value">${p.a}</span>
    <span class="label">Leaves per tree (t=2^a)</span><span class="value">${p.t.toLocaleString()}</span>
    <span class="label">Digest bytes (⌈k·a/8⌉)</span><span class="value">${p.forsMdBytes} (${p.forsMdBits} bits)</span>
    <span class="label">Hash family</span><span class="value">SHA-2 only</span>
    <span class="label">Source</span><span class="value">noble PARAMS (real)</span>
  `;
}
let forsRevision = 0;
function clearForsOutput() {
  forsRevision++;
  forsOutput.replaceChildren();
}
forsParam.addEventListener('change', () => {
  clearForsOutput();
  renderForsParamsCard();
});
forsMessage.addEventListener('input', clearForsOutput);
renderForsParamsCard();

btnForsBuild.addEventListener('click', async () => {
  if (btnForsBuild.getAttribute('aria-disabled') === 'true') return;
  const set = forsParam.value as SphincsParamSet;
  const p = getStructuralParams(set);
  clearForsOutput();
  const revision = forsRevision;
  btnForsBuild.setAttribute('aria-disabled', 'true');
  forsOutput.textContent = 'Computing the teaching forest…';
  try {
    const msg = new TextEncoder().encode(forsMessage.value);
    // Deterministic randomizer + sk seed for reproducibility in the demo.
    const R = new TextEncoder().encode('fors-demo-R');
    const skSeed = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('fors-demo-sk:' + set));
    const digest = await computeForsIndices(msg, R, p.k, p.a);
    const result = await buildFors(digest, new Uint8Array(skSeed), p.a);
    if (revision === forsRevision) {
      renderFors(forsOutput, result, { k: p.k, a: p.a, t: p.t, forsMdBytes: p.forsMdBytes, set });
    }
  } catch {
    if (revision === forsRevision) forsOutput.textContent = 'Could not compute the teaching forest. Try again.';
  } finally {
    btnForsBuild.removeAttribute('aria-disabled');
  }
});

// ─── TAB: Hypertree ───
const hypertreeParam = document.getElementById('hypertree-param') as HTMLSelectElement;
const btnHypertreeBuild = document.getElementById('btn-hypertree-build') as HTMLButtonElement;
const hypertreeParamsCard = document.getElementById('hypertree-params')!;
const hypertreeContainer = document.getElementById('hypertree-container')!;
const hypertreeSizeStory = document.getElementById('hypertree-sizestory')!;

function renderHypertreeAll() {
  const set = hypertreeParam.value as SphincsParamSet;
  const p = getStructuralParams(set);
  hypertreeParamsCard.innerHTML = `
    <span class="label">Hypertree layers (d)</span><span class="value">${p.d}</span>
    <span class="label">Total height (h)</span><span class="value">${p.h}</span>
    <span class="label">Per-layer XMSS height (h′=h/d)</span><span class="value">${p.hPrime}</span>
    <span class="label">WOTS+ leaves per XMSS tree (2^h′)</span><span class="value">${p.leavesPerLayer.toLocaleString()}</span>
    <span class="label">Total bottom leaves (2^h)</span><span class="value">2^${p.h}</span>
    <span class="label">Source</span><span class="value">noble PARAMS (real)</span>
  `;
  renderHypertree(hypertreeContainer, p, set);
  const sz = PARAM_SIZES[set];
  const wotsBytes = getWotsDimensions(set).len * p.n;
  const pathBytes = p.hPrime * p.n;
  const forsBytes = p.k * (1 + p.a) * p.n;
  const htBytes = p.d * (wotsBytes + pathBytes);
  const bytes = (value: number) => value.toLocaleString() + ' B';
  hypertreeSizeStory.innerHTML =
    `<strong>Why the signature is ${sz.signature.toLocaleString()} bytes:</strong>\n` +
    `signature  =  R  +  FORS sig  +  d × (WOTS+ sig + XMSS auth path)\n` +
    `           =  ${bytes(p.n)}  +  ${bytes(forsBytes)}  +  ${bytes(htBytes)}\n\n` +
    `R: ${bytes(p.n)} for the randomizer at the start of the signature.\n` +
    `FORS: ${p.k} trees × one revealed secret and ${p.a} sibling nodes, all ${p.n} bytes each.\n` +
    `Hypertree: ${p.d} layers × (${bytes(wotsBytes)} for WOTS+ + ${bytes(pathBytes)} for the XMSS path).\n\n` +
    `Within each security category shown here, the f set uses more layers and a larger signature than ` +
    `the s set. FORS and XMSS parameters also change. The byte count does not measure signing speed.`;
}
hypertreeParam.addEventListener('change', renderHypertreeAll);
btnHypertreeBuild.addEventListener('click', renderHypertreeAll);
renderHypertreeAll();

// ─── TAB: Collision Tolerance ───
const collisionParam = document.getElementById('collision-param') as HTMLSelectElement;
const collisionMsgA = document.getElementById('collision-msg-a') as HTMLInputElement;
const collisionMsgB = document.getElementById('collision-msg-b') as HTMLInputElement;
const btnCollisionCompare = document.getElementById('btn-collision-compare') as HTMLButtonElement;
const collisionOutput = document.getElementById('collision-output')!;
const collisionN = document.getElementById('collision-n') as HTMLInputElement;
const btnCollisionMargin = document.getElementById('btn-collision-margin') as HTMLButtonElement;
const collisionMargin = document.getElementById('collision-margin')!;
const collisionCoverage = document.getElementById('collision-coverage')!;
let comparisonRevision = 0;

function clearCollisionComparison() {
  comparisonRevision += 1;
  collisionOutput.textContent = '';
}

function clearCollisionEstimate() {
  collisionMargin.textContent = '';
  collisionMargin.classList.add('hidden');
  collisionCoverage.replaceChildren();
  collisionCoverage.removeAttribute('aria-label');
  collisionCoverage.hidden = true;
}

collisionMsgA.addEventListener('input', clearCollisionComparison);
collisionMsgB.addEventListener('input', clearCollisionComparison);
collisionN.addEventListener('input', clearCollisionEstimate);
collisionParam.addEventListener('change', () => {
  clearCollisionComparison();
  clearCollisionEstimate();
});

// Draw k FORS-tree cells that fill as N grows. A tree is "covered" for a fresh
// target once at least one of that tree's needed leaves has already been revealed;
// expected coverage per tree = 1-(1-1/t)^N. The fill creeping toward all-k is the
// erosion of the few-time margin — watched, not just read.
function renderCoverage(n: number, t: number, k: number) {
  const light = document.documentElement.getAttribute('data-theme') === 'light';
  const perTree = 1 - Math.pow(1 - 1 / t, n);
  const expectedCovered = perTree * k;
  const cols = Math.min(k, 16);
  const cell = 20, gap = 4, rows = Math.ceil(k / cols);
  const w = cols * (cell + gap) + 8;
  const h = rows * (cell + gap) + 40;
  const svgns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgns, 'svg');
  svg.setAttribute('width', String(w));
  svg.setAttribute('height', String(h));
  svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
  svg.setAttribute('aria-hidden', 'true');
  collisionCoverage.setAttribute('aria-label',
    `After ${n.toLocaleString()} earlier ${n === 1 ? 'draw' : 'draws'}, the fresh leaf is expected to match in about ${expectedCovered.toFixed(1)} of ${k} trees.`);
  // Fill the first `expectedCovered` cells solid amber; the fractional cell partial.
  for (let i = 0; i < k; i++) {
    const r = Math.floor(i / cols), c = i % cols;
    const x = 4 + c * (cell + gap), y = 4 + r * (cell + gap);
    const bg = document.createElementNS(svgns, 'rect');
    bg.setAttribute('x', String(x)); bg.setAttribute('y', String(y));
    bg.setAttribute('width', String(cell)); bg.setAttribute('height', String(cell));
    bg.setAttribute('rx', '3');
    bg.setAttribute('fill', light ? '#e2e8f0' : '#222238');
    bg.setAttribute('stroke', '#f59e0b');
    bg.setAttribute('stroke-width', '1');
    svg.appendChild(bg);
    const frac = Math.max(0, Math.min(1, expectedCovered - i));
    if (frac > 0) {
      const fill = document.createElementNS(svgns, 'rect');
      fill.setAttribute('x', String(x));
      fill.setAttribute('y', String(y + cell * (1 - frac)));
      fill.setAttribute('width', String(cell));
      fill.setAttribute('height', String(cell * frac));
      fill.setAttribute('rx', '3');
      fill.setAttribute('fill', '#f59e0b');
      svg.appendChild(fill);
    }
  }
  const label = document.createElementNS(svgns, 'text');
  label.setAttribute('x', '4'); label.setAttribute('y', String(h - 10));
  label.setAttribute('font-size', '11');
  label.setAttribute('font-family', 'monospace');
  label.setAttribute('fill', light ? '#475569' : '#94a3b8');
  label.textContent = `~${expectedCovered.toFixed(1)} of ${k} expected matches`;
  svg.appendChild(label);
  collisionCoverage.innerHTML = '';
  collisionCoverage.appendChild(svg);
  collisionCoverage.hidden = false;
}

btnCollisionCompare.addEventListener('click', async () => {
  const set = collisionParam.value as SphincsParamSet;
  const p = getStructuralParams(set);
  clearCollisionComparison();
  const revision = comparisonRevision;
  btnCollisionCompare.disabled = true;
  try {
    // An empty R makes the teaching digest depend on the message alone.
    const R = new Uint8Array(0);
    const encoder = new TextEncoder();
    const [a, b] = await Promise.all([
      computeForsIndices(encoder.encode(collisionMsgA.value), R, p.k, p.a),
      computeForsIndices(encoder.encode(collisionMsgB.value), R, p.k, p.a),
    ]);
    if (revision !== comparisonRevision) return;

    let collisions = 0;
    let rows = '';
    for (let i = 0; i < p.k; i++) {
      const same = a.indices[i] === b.indices[i];
      if (same) collisions++;
      rows += `<tr${same ? ' style="background:rgba(245,158,11,0.12)"' : ''}>` +
        `<td>T${i}</td><td>${a.indices[i]}</td><td>${b.indices[i]}</td>` +
        `<td>${same ? '<span class="badge badge-invalid">SAME LEAF</span>' : '<span class="badge badge-valid">different</span>'}</td></tr>`;
    }

    collisionOutput.innerHTML =
      `<div class="output" style="white-space:normal">` +
      `<strong>${set}</strong> — k=${p.k} trees, t=${p.t.toLocaleString()} leaves each. ` +
      `<strong>${collisions}</strong> of ${p.k} trees selected the SAME leaf for both messages.\n\n` +
      `A repeated index would select the same secret in that tree. A different index would select ` +
      `another secret. These results show leaf selections in the single-key model.\n\n` +
      `<span class="muted">Identical messages map identically in this teaching digest. ` +
      `FIPS 205 derives R for both hedged and deterministic SLH-DSA signing.</span>` +
      `</div>` +
      `<div class="table-wrap"><table><thead><tr><th>Tree</th><th>Msg A leaf</th><th>Msg B leaf</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } finally {
    btnCollisionCompare.disabled = false;
  }
});

btnCollisionMargin.addEventListener('click', () => {
  const p = getStructuralParams(collisionParam.value as SphincsParamSet);
  clearCollisionEstimate();
  const n = collisionN.valueAsNumber;
  if (!Number.isInteger(n) || !collisionN.validity.valid) {
    collisionMargin.textContent = 'Enter a whole number from 1 to 100,000,000.';
    collisionMargin.classList.remove('hidden');
    return;
  }
  const prob = illustrativeForgeryProbability(n, p.t, p.k);
  const log2 = prob > 0 ? Math.log2(prob) : -Infinity;
  renderCoverage(n, p.t, p.k);
  collisionMargin.innerHTML =
    `<strong>Illustrative</strong> — after N=${n.toLocaleString()} draws under one FORS key:\n` +
    `params: k=${p.k}, t=${p.t.toLocaleString()}\n` +
    `Probability all selections were seen before: [1 − (1 − 1/t)^N]^k\n` +
    `≈ ${prob.toExponential(3)}` +
    (isFinite(log2) ? `  (≈ 2^${log2.toFixed(1)})` : '') + '\n\n' +
    `<span class="muted">This probability describes independent draws within one fixed FORS key. ` +
    `SLH-DSA uses an address to select the FORS key and verifies the hypertree signature as well.</span>`;
  collisionMargin.classList.remove('hidden');
});

// ─── TAB 4: Ledger ───
const ledger = new Ledger();
const btnLedgerAdd = document.getElementById('btn-ledger-add') as HTMLButtonElement;
const btnLedgerVerify = document.getElementById('btn-ledger-verify') as HTMLButtonElement;
const btnLedgerTamper = document.getElementById('btn-ledger-tamper') as HTMLButtonElement;
const btnLedgerClear = document.getElementById('btn-ledger-clear') as HTMLButtonElement;
const ledgerSpinner = document.getElementById('ledger-spinner')!;
const ledgerEntries = document.getElementById('ledger-entries')!;
const ledgerResult = document.getElementById('ledger-result')!;
const ledgerStorageStatus = document.getElementById('ledger-storage-status')!;
const ledgerEntryRows = document.getElementById('ledger-entry-rows')!;
const ledgerTamperExpl = document.getElementById('ledger-tamper-explanation')!;
const btnLedgerMetadata = document.getElementById('btn-ledger-metadata') as HTMLButtonElement;
const btnLedgerReverse = document.getElementById('btn-ledger-reverse') as HTMLButtonElement;
const btnLedgerRemove = document.getElementById('btn-ledger-remove') as HTMLButtonElement;
const btnLedgerReplaceKey = document.getElementById('btn-ledger-replace-key') as HTMLButtonElement;
const ledgerButtons = [btnLedgerAdd, btnLedgerVerify, btnLedgerTamper, btnLedgerClear,
  btnLedgerMetadata, btnLedgerReverse, btnLedgerRemove, btnLedgerReplaceKey];
let ledgerBusy = false;

function showLedgerResult(text: string): void {
  ledgerResult.classList.toggle('output', text.length > 0);
  ledgerResult.textContent = text;
}

function renderLedger() {
  if (ledgerStorageStatus.textContent !== ledger.storageWarning) {
    ledgerStorageStatus.textContent = ledger.storageWarning;
  }
  ledgerEntryRows.replaceChildren();
  ledgerEntries.setAttribute('aria-busy', String(ledgerBusy));
  for (const button of ledgerButtons) button.disabled = ledgerBusy;
  for (const button of [btnLedgerTamper, btnLedgerMetadata, btnLedgerRemove, btnLedgerReplaceKey]) {
    button.disabled = ledgerBusy || ledger.entries.length === 0;
  }
  btnLedgerReverse.disabled = ledgerBusy || ledger.entries.length < 2;
  btnLedgerVerify.disabled = ledgerBusy || ledger.entries.length === 0;
  if (ledger.entries.length === 0) {
    ledgerEntryRows.innerHTML = '<p class="muted">No entries yet. Add one above.</p>';
    return;
  }

  for (const entry of ledger.entries) {
    const div = document.createElement('div');
    const valid = ledgerBusy ? null : entry.valid;
    div.className = `ledger-entry${valid === false ? ' invalid' : ''}`;
    const badgeClass = valid === true ? 'badge-valid' : valid === false ? 'badge-invalid' : '';
    const verdict = ledgerBusy ? 'CHECKING SIGNATURE'
      : valid === true ? 'VALID MESSAGE SIGNATURE'
      : valid === false ? 'INVALID MESSAGE SIGNATURE'
      : 'NOT VERIFIED';
    // An absent author or message is rendered as italic muted chrome, never as
    // content, so it cannot be confused with a writer who typed those words.
    // The byte count says what the signature actually covers.
    const authorLabel = entry.author === ''
      ? '<span class="entry-empty">(no author given)</span>'
      : escapeHtml(entry.author);
    const messageBytes = new TextEncoder().encode(entry.message);
    const messageLength = messageBytes.length;
    const messageLabel = entry.message === ''
      ? '<span class="entry-empty">(no message — this signature covers 0 bytes)</span>'
      : '';
    div.innerHTML = `
      <div class="entry-header">
        <span class="entry-author">#${escapeHtml(String(entry.id))} — ${authorLabel} (unsigned label)</span>
        <span class="badge ${badgeClass}">${verdict}</span>
      </div>
      <div class="entry-message">${messageLabel}</div>
      <div class="entry-meta">
        ${escapeHtml(entry.timestamp)} (unsigned time) · ${escapeHtml(entry.paramSet)} · sig: ${entry.signature.length.toLocaleString()} B · ${bytesToHex(entry.signature).substring(0, 24)}…
        <br>Signature scope: ${messageLength} UTF-8 ${messageLength === 1 ? 'byte' : 'bytes'} under this entry's supplied public key; no trusted author binding.
      </div>
    `;
    if (entry.message !== '') {
      // HTML parsing drops U+0000. Insert the signed string as a text node.
      const message = div.querySelector('.entry-message')!;
      message.textContent = entry.message;
      if (entry.message.includes('\0')) {
        const details = document.createElement('details');
        details.className = 'entry-message-bytes';
        const summary = document.createElement('summary');
        summary.textContent = 'Inspect signed UTF-8 bytes (contains an invisible zero byte)';
        const code = document.createElement('code');
        code.textContent = bytesToHex(messageBytes);
        details.append(summary, code);
        message.after(details);
      }
    }
    ledgerEntryRows.appendChild(div);
  }
}

function escapeHtml(s: string): string {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}

renderLedger();

async function runLedgerAction(action: () => void | Promise<void>, explanation = ''): Promise<void> {
  if (ledgerBusy) return;
  const focusedButton = ledgerButtons.find(button => button === document.activeElement);
  ledgerBusy = true;
  showLedgerResult('');
  ledgerTamperExpl.textContent = '';
  ledgerTamperExpl.classList.add('hidden');
  ledgerSpinner.classList.remove('hidden');
  if (focusedButton) ledgerSpinner.focus();
  renderLedger();
  let result: Awaited<ReturnType<Ledger['verifyAll']>> | null = null;
  try {
    await action();
    result = await ledger.verifyAll();
    ledgerTamperExpl.textContent = explanation;
    ledgerTamperExpl.classList.toggle('hidden', !explanation);
  } catch {
    // An interrupted/failed action must not leave a stale green verdict.
    for (const entry of ledger.entries) entry.valid = null;
    ledgerTamperExpl.textContent = 'This action did not finish. Message signatures are not verified; no collection or identity assurance is established.';
    ledgerTamperExpl.classList.remove('hidden');
  } finally {
    const restoreFocus = focusedButton && document.activeElement === ledgerSpinner;
    ledgerBusy = false;
    renderLedger();
    if (restoreFocus) (focusedButton.disabled ? btnLedgerAdd : focusedButton).focus();
    ledgerSpinner.classList.add('hidden');
  }
  if (result) {
    showLedgerResult(`Message signatures checked: ${result.valid} valid, ${result.invalid} invalid out of ${result.entries.length} present entries. This does not verify author/time, order, completeness or trusted identity.`);
  }
}

btnLedgerAdd.addEventListener('click', async () => {
  // The input bytes go through unchanged.
  //
  // These two reads used to be `.value || '(empty)'` and `.value || 'Anonymous'`.
  // A blank message therefore had the seven-character string "(empty)"
  // substituted for it, and the entry then signed THAT and reported VALID
  // MESSAGE SIGNATURE — so a reader who signed nothing was shown a valid
  // signature over content they never wrote, indistinguishable from an entry
  // where someone had typed "(empty)" on purpose. An empty message is a
  // perfectly good thing to sign here (SLH-DSA signs a zero-length message
  // fine, and the Sign tab already demonstrates it), so the fix is to sign
  // what is actually in the field and let renderLedger show the absence as
  // UI chrome instead of as content.
  const author = (document.getElementById('ledger-author') as HTMLInputElement).value;
  const message = (document.getElementById('ledger-message') as HTMLTextAreaElement).value;
  const params = (document.getElementById('ledger-param') as HTMLSelectElement).value as SphincsParamSet;

  await runLedgerAction(async () => {
    await ledger.addEntry(author, message, params);
  });
});

btnLedgerVerify.addEventListener('click', async () => {
  await runLedgerAction(() => {});
});

btnLedgerTamper.addEventListener('click', async () => {
  const latest = ledger.entries[ledger.entries.length - 1];
  if (!latest) return;
  let explanation = '';
  await runLedgerAction(async () => {
    const valid = await ledger.tamperEntry(latest.id, latest.message + ' [TAMPERED]');
    explanation = valid === false
      ? 'The message content changed after signing. The demo ran SPHINCS+ verify() on the changed bytes and stored signature; verification returned false.'
      : 'Unexpected result: verification did not reject the changed entry.';
  });
  if (explanation && latest.valid !== null) {
    ledgerTamperExpl.textContent = explanation;
    ledgerTamperExpl.classList.remove('hidden');
  }
});

btnLedgerMetadata.addEventListener('click', async () => {
  await runLedgerAction(() => {
    const latest = ledger.entries.at(-1)!;
    latest.author = 'Mallory'; latest.timestamp = '1900-01-01';
  }, 'Only the unsigned label and timestamp changed. The author/time were never signed; the real message-signature check does not authenticate them.');
});

btnLedgerReverse.addEventListener('click', async () => {
  await runLedgerAction(() => { ledger.entries.reverse(); },
    'The entries were reordered. No signed sequence or predecessor commitment is checked; valid message signatures do not authenticate this order.');
});

btnLedgerRemove.addEventListener('click', async () => {
  await runLedgerAction(() => { ledger.entries.pop(); },
    'An entry was removed. The remaining signatures can still verify; there is no trusted checkpoint establishing completeness or detecting truncation.');
});

btnLedgerReplaceKey.addEventListener('click', async () => {
  await runLedgerAction(async () => {
    const latest = ledger.entries.at(-1)!;
    const replacement = await generateKeyPair(latest.paramSet);
    const signature = await sign(replacement.privateKey, new TextEncoder().encode(latest.message), latest.paramSet);
    latest.publicKey = replacement.publicKey; latest.signature = signature;
  }, 'This entry now supplies a newly generated key and signature over the same message. This is ordinary signing with a different private key, not a forgery under the original key. Without trusted key-to-author binding, verification does not establish the typed author.');
});

btnLedgerClear.addEventListener('click', () => {
  ledger.clearAll();
  ledgerTamperExpl.classList.add('hidden');
  renderLedger();
  showLedgerResult(ledger.storageWarning ? 'Ledger cleared on this page.' : 'Ledger cleared. No entries remain.');
});

// ─── TAB 5: Security Basis ───
document.getElementById('security-content')!.innerHTML = `
  <div class="security-section">
    <h3>The Hash-Only Security Argument</h3>
    <div class="highlight-box">
      <strong>Hash-based mathematical assumptions; implementation security matters too.</strong><br>
      SLH-DSA's security proofs rely on properties of its underlying hash construction:
      PRF security, second-preimage / target-collision resistance, and interleaved target-subset
      resilience. An arbitrary pair of colliding hash inputs does not by itself yield an SLH-DSA
      signature forgery. <a href="https://doi.org/10.6028/NIST.FIPS.205">FIPS 205 §11 and Table 2</a>
      classify the 128, 192 and 256 parameter families in NIST security categories 1, 3 and 5,
      respectively, for signature unforgeability when a key pair signs at most 2<sup>64</sup> messages.
    </div>
  </div>

  <div class="security-section" id="slh-dsa-leakage-note">
    <h3>Power Leakage Is a Separate Security Question</h3>
    <p>A sound hash function does not stop a device from leaking secret values while signing.
    <a href="https://eprint.iacr.org/2026/2584" target="_blank" rel="noopener noreferrer">SHAKEing SLH-DSA with Non-profiled SCAs</a>
    (received 21 October; approved 24 October 2026) is a <strong>preprint; attack-model-conditional</strong>.
    The authors report full secret-seed recovery using non-profiled correlation power analysis
    on SLH-DSA-SHAKE on a 32-bit microcontroller, enabling forgery. The attack requires
    <strong>physical power measurements</strong>; it is not a mathematical break of SLH-DSA or SHAKE.</p>
    <p><strong>This demo uses SHA-2 variants only.</strong> The SHAKE experiment above does not
    establish that the browser engine is vulnerable.</p>
    <p>A separate <a href="https://eprint.iacr.org/2026/2753" target="_blank" rel="noopener noreferrer">SHA-2 SLH-DSA power-analysis preprint</a>
    (published 4 November; revised 20 November 2026) studies all six SHA-2 parameter sets on an STM32F303 Cortex-M4.
    Its baseline reports <strong>conditional stage results</strong>, with preceding secret values supplied correctly.
    The revision also reports <strong>chained full-seed recovery</strong>: WOTS+ compression-round CPA recovered
    the seed in all nine seed–signature cases per parameter set (three seeds, three signatures each).
    These are <strong>individually measured PRF calls, not continuous signing traces</strong>;
    identifying and segmenting those calls in a complete signing trace remains unvalidated.
    This preprint requires physical power measurements and does not demonstrate a mathematical break
    or a vulnerability in this browser demo.</p>
  </div>

  <div class="security-section">
    <h3>Quantum Impact</h3>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Quantum impact comparison"><table>
      <thead>
        <tr><th>Scheme</th><th>Assumption</th><th>Quantum considerations</th><th>Design family</th></tr>
      </thead>
      <tbody>
        <tr><td>RSA</td><td>Integer factoring</td><td>Shor's algorithm on a sufficiently capable quantum computer</td><td>Classical</td></tr>
        <tr><td>ECDSA / Ed25519</td><td>Elliptic curve discrete logarithms</td><td>Shor's algorithm on a sufficiently capable quantum computer</td><td>Classical</td></tr>
        <tr><td>ML-DSA (Dilithium)</td><td>Module-lattice assumptions</td><td>No known efficient quantum attack</td><td>Post-quantum</td></tr>
        <tr><td>SLH-DSA (SPHINCS+)</td><td>Hash function only</td><td>Security category depends on the parameter set</td><td>Post-quantum</td></tr>
      </tbody>
    </table></div>
  </div>

  <div class="security-section">
    <h3>Grover's Algorithm Impact</h3>
    <p><a href="https://doi.org/10.48550/arXiv.quant-ph/9605043">Grover’s algorithm</a> gives a
    quadratic query speedup for unstructured search. Searching for a preimage of an ideal 256-bit
    hash therefore takes on the order of 2<sup>128</sup> quantum queries. That is a bound on queries in
    this model. Estimating SLH-DSA forgery costs also requires its construction, parameter set and
    an attack model.</p>
  </div>

  <div class="security-section">
    <h3>Assumption Maturity</h3>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Maturity of security assumptions"><table>
      <thead>
        <tr><th>Assumption</th><th>Years Studied</th><th>Used By</th></tr>
      </thead>
      <tbody>
        <tr><td>Integer factoring</td><td>~50 years</td><td>RSA</td></tr>
        <tr><td>Elliptic curve DLP</td><td>~35 years</td><td>ECDSA, Ed25519</td></tr>
        <tr><td>SHA-2 (SHA-256 and SHA-512)</td><td>~25 years</td><td>SLH-DSA (SHA-2 sets)</td></tr>
        <tr><td>LWE (lattices)</td><td>~20 years</td><td>ML-DSA (Dilithium), ML-KEM</td></tr>
      </tbody>
    </table></div>
  </div>

  <div class="security-section">
    <h3>When to Use SPHINCS+</h3>
    <div class="table-wrap" tabindex="0" role="region" aria-label="SLH-DSA use cases"><table>
      <thead>
        <tr><th>Use Case</th><th>Recommended?</th><th>Rationale</th></tr>
      </thead>
      <tbody>
        <tr><td>Long-lived archives</td><td class="text-success">Yes</td><td>Hash-based assumptions offer diversity. Long-term verification also depends on maintaining trust in the key and verification evidence.</td></tr>
        <tr><td>Legal documents</td><td class="text-success">Yes</td><td>Minimal attack surface; hash-only foundation is well-understood</td></tr>
        <tr><td>Software signing (offline)</td><td class="text-success">Yes</td><td>Large signatures acceptable; signing speed less critical</td></tr>
        <tr><td>High-frequency TLS handshakes</td><td class="text-danger">No</td><td>Large signatures (7–50 KB) add latency; ML-DSA preferred</td></tr>
        <tr><td>Bandwidth-constrained IoT</td><td class="text-danger">No</td><td>Signature sizes too large for constrained links</td></tr>
      </tbody>
    </table></div>
  </div>
`;

// ─── TAB 6: Comparison ───
document.getElementById('compare-content')!.innerHTML = `
  <div class="table-wrap" tabindex="0" role="region" aria-label="Signature and public-key sizes"><table>
    <thead>
      <tr>
        <th>Scheme</th>
        <th>Public Key</th>
        <th>Signature</th>
        <th>Design family</th>
        <th>Assumption</th>
      </tr>
    </thead>
    <tbody>
      <tr><td>RSA-2048</td><td>256 B modulus + public exponent</td><td>256 B</td><td class="text-danger">Classical</td><td>Factoring</td></tr>
      <tr><td>Ed25519</td><td>32 B</td><td>64 B</td><td class="text-danger">Classical</td><td>ECDLP</td></tr>
      <tr><td>ML-DSA-44</td><td>1,312 B</td><td>2,420 B</td><td class="text-success">Post-quantum</td><td>MLWE and SelfTargetMSIS</td></tr>
      <tr><td>SLH-DSA-SHA2-128s</td><td>32 B</td><td>7,856 B</td><td class="text-success">Post-quantum</td><td>Hash only</td></tr>
      <tr><td>SLH-DSA-SHA2-128f</td><td>32 B</td><td>17,088 B</td><td class="text-success">Post-quantum</td><td>Hash only</td></tr>
      <tr><td>SLH-DSA-SHA2-256s</td><td>64 B</td><td>29,792 B</td><td class="text-success">Post-quantum</td><td>Hash only</td></tr>
      <tr><td>SLH-DSA-SHA2-256f</td><td>64 B</td><td>49,856 B</td><td class="text-success">Post-quantum</td><td>Hash only</td></tr>
    </tbody>
  </table></div>
  <p class="muted">The four SLH-DSA rows are the sets you can run here. <a href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53">FIPS 205 Table 2</a> assigns the SHA2-128 rows to NIST Category 1 and the SHA2-256 rows to Category 5. The standard also includes two SHA2-192 sets and six SHAKE sets.</p>
  <p class="muted">Sizes exclude certificates and protocol framing. The RSA public-key length depends on encoding and includes both the modulus and exponent
    (<a href="https://www.rfc-editor.org/rfc/rfc8017.html#section-3.1">RFC 8017 §3.1</a>).
    See <a href="https://doi.org/10.6028/NIST.FIPS.204">FIPS 204 §3.2</a> for ML-DSA’s assumptions.</p>
`;

// ─── Speed chart ───
function renderSpeedChart() {
  const container = document.getElementById('speed-chart');
  if (!container) return;
  container.innerHTML = '';

  const rows = Object.entries(speedRecords).map(([paramSet, times]) => ({
    paramSet,
    count: times.length,
    mean: times.reduce((sum, time) => sum + time, 0) / times.length,
  }));
  if (rows.length === 0) {
    container.innerHTML = '<p class="muted">No signing operations recorded yet. Sign a message in Tab 1 to populate this chart.</p>';
    return;
  }
  const longestMean = Math.max(...rows.map(({ mean }) => mean));

  for (const { paramSet, count, mean } of rows) {
    const pct = longestMean === 0 ? 0 : (mean / longestMean) * 100;
    const div = document.createElement('div');
    div.className = 'speed-bar-container';
    div.innerHTML = `
      <div class="speed-bar-label">SLH-DSA-${paramSet.replace('sha2-', 'SHA2-')} (${count} run${count > 1 ? 's' : ''}) · ${mean.toFixed(1)} ms</div>
      <div class="speed-bar-track" aria-hidden="true">
        <div class="speed-bar-fill" style="width:${pct}%"></div>
      </div>`;
    container.appendChild(div);
  }
}

renderSpeedChart();

// ─── Challenge tab ───
// The panel is drawn once and never again, so a student's program survives a change of tab.
// #challenge, the two older names and #share= links open this tab, at load and on hashchange.
const challengeTab = document.getElementById('tab-challenge') as HTMLButtonElement | null;
const challenge = document.getElementById('challenge');
if (challengeTab && challenge) {
  const openChallengeFromAddress = (): boolean => {
    const shared = location.hash.startsWith('#share=');
    if (!shared && !CHALLENGE_HASHES.includes(location.hash)) return false;
    if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
      history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    }
    activateTab(challengeTab, false);
    return true;
  };
  const opened = openChallengeFromAddress();
  mountSphincsLedgerChallenge(challenge);
  if (opened) challenge.scrollIntoView({ block: 'start' });
  window.addEventListener('hashchange', () => {
    if (openChallengeFromAddress()) challenge.scrollIntoView({ block: 'start' });
  });
}
