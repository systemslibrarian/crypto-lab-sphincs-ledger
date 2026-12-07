# NOTES — Display-Scaled & Reconstructed Values

This file enumerates every value in the FORS / Hypertree / Collision / WOTS+-reuse
work that is **display-scaled**, **modeled**, or **pedagogically reconstructed**,
and why. Anything not listed here is either real (sourced from
`@noble/post-quantum`) or computed exactly per spec.

Each item is also surfaced in-UI (inline labels) and summarized in `README.md`
under "Honesty Notes / KNOWN-GAPS".

---

## Real (NOT scaled) — for contrast

- **`k, a, t, d, h, h′`** — read live from noble's exported `PARAMS`
  (`src/crypto/params.ts`). These are the genuine FIPS 205 Table 2 values used by
  the library that signs in Tab 1.
- **`base_2b` digest→index slicing** — implemented exactly per FIPS 205
  Algorithm 4 (`src/crypto/fors.ts`), unit-tested in `src/__tests__/fors.test.ts`
  (e.g. `base_2b([0x12,0x34,0x56], 12, 2) === [0x123, 0x456]`). The only
  deviation is an implementation detail: `total` is truncated to its unconsumed
  low bits each iteration to avoid BigInt — bit-for-bit equivalent to the spec.
- **WOTS+ chain exposure** — the derived value is a genuine `SHA-256`-forward
  computation from the lowest revealed point; it equals the honest chain value
  exactly and hashes to that chain's public endpoint. A complete-signature
  forgery is not modeled because the Winternitz checksum chains are omitted.

---

## Display-scaled / reconstructed values

### 1. FORS trees drawn & rooted at reduced height
- **What:** Each FORS tree is drawn and its root computed over a reduced height
  `aDisplay = min(a, 4)` (≤ 16 leaves) instead of the real `a` (6–14).
- **Why:** Real `t = 2^a` is 64–16,384 leaves per tree — too many to draw, and
  with `k` up to 35 trees, too many to hash on every click.
- **Labeled:** The amber selected leaf always prints its **real** index and `t`
  (e.g. `2847/4096`); the trees-heading states the reduced height and real `a`/`t`.
- **Where:** `src/crypto/fors.ts` (`buildFors`, `maxDrawHeight`), `src/visualization/fors.ts`.

### 2. FORS message digest modeled with SHA-256 + MGF1
- **What:** The FORS portion of the message digest is modeled as
  `MGF1-SHA-256(SHA-256(R ‖ message))`, expanded to `⌈k·a/8⌉` bytes.
- **Why real differs:** FIPS 205's `H_msg` is a longer transcript hash over
  `R ‖ PK.seed ‖ PK.root ‖ M`. Its MGF1 seed includes R, PK.seed, and the
  transcript hash. The FIPS 205 SHA-2 sets use SHA-256 for category 1 and
  SHA-512 for categories 3 and 5 here. The teaching model uses SHA-256 uniformly. The MGF1 step is genuinely
  needed because `k·a` can exceed one SHA-256 block (e.g. 256s: 22×14 = 308 bits
  = 39 bytes > 32).
- **Labeled:** The digest panel says "pedagogical H_msg = MGF1-SHA-256".
- **Where:** `src/crypto/fors.ts` (`computeForsIndices`, `mgf1Sha256`).

### 3. FORS secrets / leaves / public key modeled with SHA-256
- **What:** `sk[i][j] = SHA-256(skSeed ‖ i ‖ j)`, leaf `= SHA-256(sk)`, FORS
  public key `= SHA-256(root₀ ‖ … ‖ root₍ₖ₋₁₎)`.
- **Why real differs:** Real FORS uses keyed tweakable hashes (`PRF`, `F`,
  `T_k`) with domain-separating addresses (`ADRS`); we use plain SHA-256.
- **Labeled:** Tab intro states "parallel pedagogical reconstruction".
- **Where:** `src/crypto/fors.ts` (`buildFors`).

### 4. Hypertree XMSS trees drawn as schematic triangles
- **What:** Each of the `d` XMSS layers is a triangle glyph, not its `2^h′`
  leaves; one highlighted leaf→root path is illustrative (fixed fraction), not
  derived from a real signature.
- **Why:** `2^h′` counts the leaves in one XMSS tree. Except at the top,
  each layer contains multiple trees for the relevant addresses.
- **Labeled:** Tab intro + the "2^h′ = N leaves per XMSS tree" annotation print the
  real counts; the params card shows real `d`, `h`, `h′`.
- **Where:** `src/visualization/hypertree.ts`.

### 5. WOTS+ chain omits the Winternitz checksum
- **What:** The WOTS+ tab uses independent 16-step chains with no checksum chains.
- **Why it matters:** In real WOTS+, a checksum prevents forging *higher* digits
  by construction (forging up on one chain forces forging down on a checksum
  chain). Our simplified model deliberately omits this so the core hash-chain
  one-wayness — "reveal a low value → an attacker can derive any higher chain
  value" — is shown directly. That derivation is not labeled as a complete WOTS+
  signature forgery because the checksum chains are absent.
- **Where:** `src/crypto/wots.ts`, `src/visualization/wots-chain.ts`.
- **No longer the only WOTS+ model on the page:** the second panel in the same
  tab (item 5b) is checksum-complete, so the tab now shows both the isolated
  chain and the whole signature.

### 5b. Checksum-complete WOTS+ teaching model: reduced digest and simplified addressing
- **What:** `src/crypto/wotsplus.ts` implements the whole one-time signature —
  message chains *and* Winternitz checksum chains — but hashes the message to a
  **24-bit digest**: `len1 = 6` base-16 digits, `len2 = 2` checksum digits,
  **8 chains** total. FIPS 205's SHA2-128f/s use n=16 and a 128-bit WOTS+
  message (`len1 = 32`) plus `len2 = 3`, for **35 chains**. SHA2-256f/s use
  n=32, 256 bits and 64+3=67 chains. The UI derives the comparison from the
  selected signer's noble-backed n/w, not SHA-256's full output width.
- **Why:** The exhibit lets the learner *run the forgery search*. At full 128/256-bit widths the
  search space is fine but the honest-failure demonstration needs thousands of
  candidate hashes per attempt, and the two-signature success needs the digit
  vectors to overlap often enough to find a hit interactively. Narrowing the
  digest is what makes both finish in a browser.
- **What is demonstrated:** `w = 16`, the checksum formula
  `len2 = floor(log2(len1(w−1))/log2 w) + 1`, the signing rule
  (`sig[i] = chain^{d_i}(sk_i)`), and the verification rule
  (`chain^{w−1−d_i}(sig[i])` → endpoint → compressed public key) demonstrate
  the FIPS 205 §5 digit/checksum reasoning. Every model hash is SHA-256 via
  Web Crypto with 32-byte chain values and simplified domain separation
  (`pkSeed || tag || chain index || step`), rather than the full standard
  ADRS/hash construction. This model is not FIPS-conforming; the actual
  SLH-DSA signing path remains the separate noble implementation.
- **The honest consequence, reported rather than hidden:** a 24-bit digest is
  collision-findable within the search budget, and a collision would let a forgery
  through *without* beating the checksum. So `forgeAttempt` returns
  `collidesWithObserved`, and the page attributes such a hit to the collision
  explicitly instead of crediting the checksum break. Full-width collisions
  remain mathematically possible; the practical 24-bit search is a toy-scale
  effect, not a proof of collision impossibility at 128 or 256 bits.
- **Measured behaviour** (`src/__tests__/wotsplus-measure.test.ts`, 20 trials):
  with **one** signature observed, 0/20 forgeries within 3,000 candidates; with
  **two** signatures under the same key, 20/20 forgeries, median ~30 candidates.
  That gap is the exhibit.
- **Where:** `src/crypto/wotsplus.ts`, the "Forge it yourself" panel in the WOTS+
  tab, scale stated in-page in `#wp-scale-note`.

### 6. Collision-tolerance security margin
- **What:** `P(forgeable) ≈ [1 − (1 − 1/t)^N]^k`.
- **Why:** A rough independence-assuming estimate, **not** a proof. Real bounds
  are tighter and account for randomized `H_msg` and grafting.
- **Labeled:** The tab heading and output both say "illustrative … NOT a proof".
- **Where:** `src/crypto/fors.ts` (`illustrativeForgeryProbability`).

### 7. Collision tab uses a deterministic (empty) randomizer
- **What:** The two-message comparison uses `R = ∅` so identical messages map
  identically and the comparison is purely message-driven.
- **Why real differs:** Real SLH-DSA randomizes `R` per signature, which further
  frustrates collision-targeting.
- **Labeled:** A note in the comparison output states this.
- **Where:** `src/main.ts` (collision handler).

### 8. FORS/collision demo seeds are fixed
- **What:** `R` and `skSeed` in the FORS tab are derived from fixed demo strings
  for reproducibility (so the same message always yields the same picture).
- **Why:** Pedagogical determinism; not a security property.
- **Where:** `src/main.ts` (FORS handler).

---

## Spec discrepancy flagged during the build

The original build brief listed FORS parameters as "128f/128s: k=14, a=12" and
"256f/256s: k=22, a=14". That is correct **only for the `s` variants**. Per FIPS
205 Table 2 (and noble's `PARAMS`), the `f` variants differ sharply:

| Set | k | a | t |
|---|---|---|---|
| 128f | 33 | 6 | 64 |
| 256f | 35 | 9 | 512 |

The implementation uses the **real noble values** for all four sets, so the `f`
variants are correct, not the brief's grouped figures.
