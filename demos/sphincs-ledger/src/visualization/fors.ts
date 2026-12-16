// FORS visualization — digest split + k reduced trees with selected leaves.
// All structure here is the pedagogical model from crypto/fors.ts; real k/a/t
// values come from noble PARAMS. Reductions are labeled inline.

import { bytesToHex } from '../crypto/hash';
import type { ForsResult } from '../crypto/fors';

const SVGNS = 'http://www.w3.org/2000/svg';

function isLightTheme(): boolean {
  return document.documentElement.getAttribute('data-theme') === 'light';
}

// One reduced FORS tree as a small SVG glyph, selected leaf highlighted.
function renderTreeGlyph(tree: ForsResult['trees'][number], t: number): SVGSVGElement {
  const light = isLightTheme();
  const levels = tree.reducedHeight;          // aDisplay
  const leaves = 2 ** levels;
  const leafW = 14;
  const gap = 4;
  const width = leaves * (leafW + gap) + 10;
  const height = (levels + 1) * 22 + 34;

  const svg = document.createElementNS(SVGNS, 'svg');
  svg.setAttribute('width', String(width));
  svg.setAttribute('height', String(height));
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  // Decorative: the selected leaf index is conveyed textually by the chips and
  // the per-tree label, so hide the glyph from assistive tech to avoid noise.
  svg.setAttribute('aria-hidden', 'true');

  // node positions per level, bottom (leaves) at y = levels*22 + 6
  const yOf = (lvl: number) => 6 + (levels - lvl) * 22;
  const xOfLeaf = (j: number) => 5 + j * (leafW + gap) + leafW / 2;

  // edges
  for (let lvl = 0; lvl < levels; lvl++) {
    const count = 2 ** (levels - lvl);
    for (let j = 0; j < count; j += 2) {
      const px = (xAtLevel(lvl, j, leafW, gap) + xAtLevel(lvl, j + 1, leafW, gap)) / 2;
      const py = yOf(lvl + 1);
      for (const child of [j, j + 1]) {
        const line = document.createElementNS(SVGNS, 'line');
        line.setAttribute('x1', String(px));
        line.setAttribute('y1', String(py));
        line.setAttribute('x2', String(xAtLevel(lvl, child, leafW, gap)));
        line.setAttribute('y2', String(yOf(lvl)));
        line.setAttribute('stroke', light ? '#cbd5e1' : '#3a3a4f');
        line.setAttribute('stroke-width', '1');
        svg.appendChild(line);
      }
    }
  }

  // leaves
  for (let j = 0; j < leaves; j++) {
    const selected = j === tree.reducedLeafIndex;
    const rect = document.createElementNS(SVGNS, 'rect');
    rect.setAttribute('x', String(xOfLeaf(j) - leafW / 2));
    rect.setAttribute('y', String(yOf(0) - 6));
    rect.setAttribute('width', String(leafW));
    rect.setAttribute('height', '12');
    rect.setAttribute('rx', '2');
    rect.setAttribute('fill', selected ? '#f59e0b' : (light ? '#cbd5e1' : '#2d2d3f'));
    rect.setAttribute('stroke', light ? '#94a3b8' : '#555');
    rect.setAttribute('stroke-width', '0.75');
    if (selected) {
      const ttl = document.createElementNS(SVGNS, 'title');
      ttl.textContent = `Revealed teaching secret · reduced leaf ${tree.reducedLeafIndex}\n${bytesToHex(tree.secret)}`;
      rect.appendChild(ttl);
    }
    svg.appendChild(rect);
  }

  // internal + root nodes (small dots)
  for (let lvl = 1; lvl <= levels; lvl++) {
    const count = 2 ** (levels - lvl);
    for (let j = 0; j < count; j++) {
      const dot = document.createElementNS(SVGNS, 'circle');
      dot.setAttribute('cx', String(xAtLevel(lvl, j, leafW, gap)));
      dot.setAttribute('cy', String(yOf(lvl)));
      dot.setAttribute('r', lvl === levels ? '4' : '3');
      dot.setAttribute('fill', lvl === levels ? '#16a34a' : (light ? '#94a3b8' : '#555'));
      svg.appendChild(dot);
    }
  }

  // label
  const label = document.createElementNS(SVGNS, 'text');
  label.setAttribute('x', String(width / 2));
  label.setAttribute('y', String(height - 16));
  label.setAttribute('text-anchor', 'middle');
  label.setAttribute('font-size', '9');
  label.setAttribute('font-family', 'monospace');
  label.setAttribute('fill', light ? '#475569' : '#94a3b8');
  label.textContent = `T${tree.treeIndex}`;
  svg.appendChild(label);

  const idxLabel = document.createElementNS(SVGNS, 'text');
  idxLabel.setAttribute('x', String(width / 2));
  idxLabel.setAttribute('y', String(height - 4));
  idxLabel.setAttribute('text-anchor', 'middle');
  idxLabel.setAttribute('font-size', '8');
  idxLabel.setAttribute('font-family', 'monospace');
  idxLabel.setAttribute('fill', light ? '#b45309' : '#fcd34d');
  idxLabel.textContent = `${tree.leafIndex}/${t}`;
  svg.appendChild(idxLabel);

  return svg;
}

// x of a node at (level lvl, position j) in the reduced binary tree drawing
function xAtLevel(lvl: number, j: number, leafW: number, gap: number): number {
  const span = 2 ** lvl;
  const firstLeaf = j * span;
  const leafX = (k: number) => 5 + k * (leafW + gap) + leafW / 2;
  return (leafX(firstLeaf) + leafX(firstLeaf + span - 1)) / 2;
}

export function renderFors(
  container: HTMLElement,
  result: ForsResult,
  params: { k: number; a: number; t: number; forsMdBytes: number; set: string }
): void {
  container.innerHTML = '';
  const light = isLightTheme();

  // ── digest panel ──
  const digestPanel = document.createElement('div');
  digestPanel.className = 'output';
  digestPanel.style.whiteSpace = 'normal';
  const digestBits = params.forsMdBytes * 8;
  const indexBits = params.k * params.a;
  const remainingBits = digestBits - indexBits;
  const remainingText = remainingBits === 0
    ? 'This parameter set uses every bit of the teaching digest.'
    : `The final ${remainingBits} ${remainingBits === 1 ? 'bit is' : 'bits are'} outside these fields and do not select a leaf.`;
  digestPanel.innerHTML =
    `<strong>Step 1 — teaching digest with a fixed example randomizer</strong>\n` +
    `<span class="muted">SHA-256(R ‖ message) → MGF1-SHA-256 expands this to ${params.forsMdBytes} bytes ` +
    `(⌈k·a/8⌉ = ⌈${params.k}·${params.a}/8⌉):</span>\n` +
    `<code style="word-break:break-all">${bytesToHex(result.digest.mdBytes)}</code>\n\n` +
    `<strong>Step 2 — base_2b split (FIPS 205 Alg 4):</strong> ` +
    `<span class="muted">Read the first ${indexBits} of ${digestBits} bits, most-significant bit first, as ` +
    `${params.k} fields of ${params.a} bits. Each field gives one index in [0, ${params.t.toLocaleString()}). ` +
    `${remainingText}</span>`;
  container.appendChild(digestPanel);

  // index chips
  const chipWrap = document.createElement('div');
  chipWrap.style.display = 'flex';
  chipWrap.style.flexWrap = 'wrap';
  chipWrap.style.gap = '4px';
  chipWrap.style.margin = '10px 0';
  result.digest.indices.forEach((idx, i) => {
    const chip = document.createElement('span');
    chip.className = 'badge';
    chip.style.background = light ? '#fef3c7' : '#422006';
    chip.style.color = light ? '#92400e' : '#fcd34d';
    chip.style.fontFamily = 'monospace';
    chip.textContent = `T${i}: ${idx} → ${result.trees[i].reducedLeafIndex}`;
    chip.title = `Tree ${i}: full-size index ${idx} maps to reduced leaf ${result.trees[i].reducedLeafIndex}`;
    chipWrap.appendChild(chip);
  });
  container.appendChild(chipWrap);

  // ── trees ──
  const treesHeading = document.createElement('p');
  treesHeading.className = 'muted';
  treesHeading.style.marginTop = '8px';
  treesHeading.innerHTML =
    `<strong>Step 3 — select a leaf in each fixed teaching tree.</strong> ` +
    `These height-${result.reducedHeight} trees map each full-size index to its remainder modulo ` +
    `${2 ** result.reducedHeight}. A different digest can select a different leaf. The tree roots stay fixed.`;
  container.appendChild(treesHeading);

  const grid = document.createElement('div');
  grid.style.display = 'flex';
  grid.style.flexWrap = 'wrap';
  grid.style.gap = '10px';
  grid.style.margin = '10px 0';
  grid.style.justifyContent = 'center';
  grid.setAttribute('role', 'img');
  grid.setAttribute('aria-label',
    `${params.k} reduced teaching trees with ${2 ** result.reducedHeight} leaves each. The selected leaf in each tree is ` +
    `highlighted. Selected leaf indices are listed above as text.`);
  result.trees.forEach((tree) => grid.appendChild(renderTreeGlyph(tree, params.t)));
  container.appendChild(grid);

  // Show one full path before combining the reconstructed roots.
  const first = result.trees[0];
  const pkPanel = document.createElement('div');
  pkPanel.className = 'output';
  pkPanel.style.whiteSpace = 'normal';
  pkPanel.innerHTML =
    `<strong>Step 4 — Reconstruct the teaching roots.</strong> Hash each revealed teaching value to get a leaf. ` +
    `Use the selected leaf’s position to order each pair of nodes, then hash the pairs up to the root. ` +
    `All ${result.trees.length} reconstructed roots match their fixed teaching trees.\n` +
    `<details class="fors-path"><summary>Inspect the path for tree T0</summary>` +
    `<p>Teaching leaf index <strong data-testid="fors-path-index">${first.reducedLeafIndex}</strong></p>` +
    `<p>Revealed teaching value <code data-testid="fors-revealed-value">${bytesToHex(first.secret)}</code></p>` +
    `<p>Sibling hashes in order from the leaf upward</p>` +
    `<ol data-testid="fors-path-siblings">${first.authPath.map(sibling => `<li><code>${sibling}</code></li>`).join('')}</ol>` +
    `<p>Reconstructed root <code data-testid="fors-reconstructed-root">${bytesToHex(first.reconstructedRoot)}</code></p></details>\n` +
    `<strong>Step 5 — Teaching FORS public key</strong> = SHA-256(root₀ ‖ … ‖ root₍ₖ₋₁₎):\n` +
    `<code data-testid="teaching-fors-key" style="word-break:break-all">${bytesToHex(result.publicKey)}</code>\n\n` +
    `<span class="muted">This value stays fixed for this teaching seed and parameter set. In SLH-DSA, the FORS public key for the selected address feeds the bottom XMSS layer.</span>`;
  container.appendChild(pkPanel);
}
