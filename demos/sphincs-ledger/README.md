# crypto-lab-sphincs-ledger

Browser-based cryptographic demo for **SLH-DSA (SPHINCS+)** — the hash-based signature scheme standardized as [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

Part of the [crypto-compare](https://github.com/systemslibrarian/crypto-compare) portfolio.

**[Live Demo →](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)**

## What This Demo Shows

A **guided learning path** sits above the tabs and names the load-bearing narrative for a
newcomer: **1. One key, one signature (WOTS+) → 2. Reuse breaks it → 3. FORS leaf coverage
→ 4. Stack into a hypertree → 5. That's SLH-DSA.** Each step jumps to the tab that teaches it,
so the reference tabs (07 Ledger, 08 Security Basis, 09 Comparison, after the six lesson tabs in the numbered
exhibit strip) read as context rather than part of the core story. A collapsible **plain-English glossary**
introduces the load-bearing jargon (WOTS+, FORS, XMSS, hypertree, authentication path, nibble,
`base_2b`) before the FIPS references, and heavy terms carry a dotted-underline tooltip on first use.

The last tab, **10 Challenge**, turns the FORS leaf coverage lesson into an attack that you
write yourself in Python: collect signatures under one toy FORS key, then forge a signature on the one message the
signer refused to sign, and compare how often that works with the chance you calculate.

1. **Hash-based mathematical assumptions** — SPHINCS+ security proofs rely on properties of the hash construction (PRF security, second-preimage / target-collision resistance, interleaved target-subset resilience), without algebraic assumptions such as factoring, discrete log or lattice problems. Plain collision resistance alone does not set the security level. These proofs do not establish that an implementation protects secrets against physical leakage.

   **Implementation research — 24 October 2026:** [*SHAKEing SLH-DSA with Non-profiled SCAs*, ePrint 2026/2584](https://eprint.iacr.org/2026/2584), received 21 October and approved 24 October, is a **preprint; attack-model-conditional**. The authors report full secret-seed recovery using non-profiled correlation power analysis on SLH-DSA-SHAKE on a 32-bit microcontroller, enabling forgery. The attack requires physical power measurements; it is not a mathematical break of SLH-DSA or SHAKE. This lab uses SHA-2 variants only and does not reproduce the experiment; the paper does not establish that this browser engine is vulnerable. See the visible **Security Basis** note.
   **Implementation research — original 4 November 2026 version:** [*Correlation Power Analysis on SHA-2-Based SLH-DSA*, ePrint 2026/2753](https://eprint.iacr.org/2026/2753) is a **preprint; attack-model-conditional**. It reports non-profiled power analysis of all six SHA-2 sets on an STM32F303 Cortex-M4 using 5,000 traces per seed in the tested conditions. The reported recovery rates assume correctly supplied preceding secret values at each stage, **not** measured end-to-end full-seed recovery. Physical power access is required; this neither breaks the mathematical scheme nor demonstrates leakage in this browser demo. For the separately reported results in the 20 November revision, see the [repository overview](../../README.md#what-can-go-wrong) and the **Security Basis** tab.
2. **Merkle tree mechanics** — Real SHA-256 Merkle trees built and verified in the browser. Verifying a leaf now plays a **followable, narrated walk**: the tree stays static, one edge lights per level, and a synced caption shows `SHA-256(node ‖ sibling)` and the running computed hash climbing to the root — making "authentication path" self-explanatory. Open **Inspect complete proof hashes** after verification to recompute the root from the full leaf and sibling hashes in byte order.
3. **WOTS+ one-time property — two panels, with an honest boundary between them.** The first panel is an illustrative single-chain model: it accumulates revealed points and lets you derive a higher chain point by hashing the lowest reveal forward without the private seed. That animation proves genuine leakage on that chain, and it says plainly that it is *not* a complete signature forgery, because it omits the checksum chains that couple real WOTS+ digits. The second panel, **"Forge it yourself — complete WOTS+, checksum included"**, closes that gap: it implements the whole one-time signature (6 message chains + 2 Winternitz checksum chains) and lets you actually run the attack. The panel reports how many candidates it checked and how many the checksum blocked. A successful candidate is checked by `wotsPlusVerify()` against the original public key. Each outcome applies to that run. The digest is deliberately narrowed to 24 bits so the search finishes in a browser; the scale is stated in the panel itself and detailed in `NOTES-scaled-values.md` §5b.
4. **FORS (Forest Of Random Subsets), FIPS 205 §8** — The message digest is sliced into *k* fields of *a* bits via `base_2b` (implemented exactly per FIPS 205 Algorithm 4), each selecting one leaf per tree. The teaching verifier hashes each selected value and uses its sibling hashes to reconstruct the root before combining the *k* roots into the teaching public key. Expand **Inspect the path for tree T0** to check one reconstruction. Full-size digest indices map into the smaller trees by taking the remainder. A different message can select other leaves and paths while preserving the roots for the same teaching seed and parameter choice. FIPS 205 Algorithm 17 reconstructs the FORS public key at the selected address. The full verifier then checks it with the hypertree signature.
5. **Hypertree** — The *d* layers of XMSS trees, each root signed by a WOTS+ leaf one layer up, climbing to the top root, which is paired with the public seed to form the public key. The signature contains the randomizer R, the FORS signature and *d* layers of WOTS+ signatures with authentication paths. The Hypertree tab derives the byte count of each part from the selected parameters. The counts are structural and give no timing measurement. See [FIPS 205 §11, Table 2](https://doi.org/10.6028/NIST.FIPS.205) for exact sizes and security categories.
6. **FORS leaf coverage** — Compares two leaf-index vectors using a teaching digest. The chart shows expected matches against past independent uniform draws under one fixed FORS key. Changing the inputs clears the previous comparison or estimate. FIPS 205 also selects a FORS key by address and verifies a hypertree signature.
7. **Sign & Verify — with a "Peek inside" bridge** — Generate a keypair and sign with the real `@noble/post-quantum` SLH-DSA. The verdict identifies the number of message bytes verified with the generated public key. The mechanism shows the actual signature prefix R and explains that the digest uses R, both public key components, and the framed message. Identifying a signer requires an independently trusted binding to that key. The private key bytes are hidden. After signing, a **Peek inside** toggle expands a schematic of the fixed pipeline — FORS pubkey → bottom XMSS leaf → climb *d* layers to the root. Noble does not expose the signature's internal indices, so the amber route is explicitly illustrative rather than parsed from that signature.
8. **Independently signed messages** — The historical Ledger tab/API collects signatures over message bytes under fresh, self-supplied per-entry keys. Author/time are unsigned; ordering, completeness and trusted key-to-author binding are not verified. Metadata/reorder/remove/key-replacement exercises run the real verifier and explain why valid message signatures do not authenticate the collection or the typed author. A replaced key/signature is ordinary signing with a different key, not a forgery under the original key. Changed-message verification still fails. Reloaded records remain **NOT VERIFIED** until an actual verification runs; stored verdict flags are not trusted. An authenticated append-only protocol would additionally need signed sequence/predecessor commitments and an externally trusted checkpoint; a hash chain alone cannot detect arbitrary truncation.
9. **Parameter set comparison** — The four SHA-2 sets available in the lab (128f, 128s, 256f, 256s), with session signing times and size comparisons against RSA, Ed25519, and ML-DSA. FIPS 205 also defines two SHA2-192 sets and six SHAKE sets.
10. **Challenge — forge with a reused FORS key** — A Python workspace in the page (Pyodide) and a take-home kit. Each game makes a new teaching FORS key with 14 trees of 16 leaves; the student's program asks for up to 32 signatures, then searches the 256 values of a one-byte randomizer R for one that makes the target select only revealed leaves. The page measures the success rate over fresh games. See [Challenge](#challenge-forge-a-fors-signature-from-reused-leaves) below.

### Where the real parameters now come from

The FORS and Hypertree tabs surface the internal parameters (`k`, `a`, `t`, `d`, `h`, `h′`) that were previously invisible. **These values are read directly from `@noble/post-quantum`'s exported `PARAMS` table** — the same library that performs the actual signing — not re-typed by hand. The noble *signer* object only exposes `keygen`/`sign`/`verify`/`lengths`; the numeric parameters live in the separately-exported `PARAMS` record, which `src/crypto/params.ts` imports.

## Challenge: forge a FORS signature from reused leaves

The **Challenge** tab (also opened by `#challenge`, and by the older links `#student-adversary` and
`#attack-challenge`) runs the student's own Python against fresh games, judged by this lab's real functions
(`computeForsIndices`, `buildFors`, `verifyAuthPath`, SHA-256) in `src/challenge/fors-reuse.ts`.

- **The key.** Every game draws a new 32-byte seed for a FORS key in the lab's teaching model: k = 14 trees (the k of
  SLH-DSA-SHA2-128s), each of height a = 4, so t = 16 leaves, the reduced size that the FORS tab draws. The public key
  is SHA-256 of the 14 roots. The game also makes a new target message, `Transfer 99 tokens to Eve (entry …)`.
- **What the program receives.** `oracle.info()` returns `{"target": bytes, "public_key": bytes}` (free, at most 8 calls).
  `oracle.sign(message)` signs 1 to 256 bytes, never the target, with a fresh random one-byte R and returns the signature:
  R, then for each tree the secret of the selected leaf and its 4 sibling hashes, 1 + 14 × 160 = 2,241 bytes. At most 32 calls.
- **What it must return.** `def forge(oracle) -> tuple[bytes, bytes]:` returning `(target, signature)`.
- **Win rule.** The message is the target, and the signature verifies: SHA-256(R ‖ message) through MGF1 and `base_2b`
  selects one leaf per tree, each secret climbs its path to a root, and the hash of the 14 roots equals the public key.
  A wrong return type, a signature that is not 2,241 bytes, a 33rd signing request, a wrong argument or signing the target is
  an error, never a win.
- **Predicted results.** After N signatures one value of R works with chance p = [1 − (15/16)^N]^14 (the Collision
  Tolerance tab's formula with t = 16, k = 14), and a search over all 256 values of R wins with chance about
  1 − (1 − p)^256: 0 for N = 4 (p ≈ 1.0 × 10⁻⁹), about 0.4 for N = 16 (p ≈ 2.1 × 10⁻³), and 1 for N = 32 (p ≈ 0.15,
  about 38 working values). The worked solution uses 32 signatures and loses a game only when none of the 256 values works (about once in
  10⁸ games); the starter and the control
  (the same solution with 4 signatures) win none.
- **The kit.** `python/` holds the same game for a student's own computer (Python 3.10 or newer, standard library
  only): `oracle.py`, `run_game.py`, the starter and the worked solution, and `tests/` with a fixture computed by a
  separate script with Python's `hashlib` and checked with the OpenSSL command line. The page serves it as
  `sphincs-ledger-python-kit.zip`.

The one-byte R is the search budget of this toy: real SLH-DSA uses an R of 16 to 32 bytes, trees of 64 to 16,384 leaves,
and lets the digest choose which of at least 2^63 FORS keys signs, so one FORS key signs only a few messages.

## Run Locally

```bash
cd demos/sphincs-ledger
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

## Build

```bash
npm run build
```

Output goes to `dist/`. The demo runs fully offline — no external CDN dependencies at runtime.

## Tests

```bash
npm test        # Python kit tests, then vitest — crypto and Challenge unit tests (run once)
npm run test:a11y   # Playwright + axe-core WCAG A/AA gate, Challenge browser tests included
npm run test:challenge-mutations   # deliberate mistakes in the Challenge game; each must be caught
```

`npm test` runs a [vitest](https://vitest.dev) suite over the crypto layer and is
part of the CI build (it runs before `npm run build` in `.github/workflows/deploy.yml`,
so a broken crypto path fails the deploy). It covers:

- **Real SLH-DSA (`@noble/post-quantum`)** — keygen/sign/verify round-trip, exact
  FIPS 205 key/signature sizes, single-bit signature tamper rejection, message
  tamper rejection, and cross-key rejection across the four available SHA-2
  sets (128f/128s/256f/256s).
- **`base_2b` (FIPS 205 Algorithm 4)** — worked-example vectors, the real FORS
  `(k, a)` widths, and the too-few-bytes guard (must throw, never zero-pad).
- **MGF1-SHA-256** — exact output length across block boundaries, prefix-stability,
  and the reference first block `SHA-256(seed ‖ 0x00000000)`.
- **FORS model** (`computeForsIndices` / `buildFors`) — indices in range,
  determinism and randomizer sensitivity, plus fixed tree roots and a fixed
  teaching public key across different digest selections under the same seed.
- **WOTS+ one-chain exposure** — hash-forward derivation reconstructs the honest
  chain's higher value and reaches that chain's public endpoint, cannot go below
  the lowest reveal, rejects the non-signable endpoint step, and reuse detection
  fires only on a second distinct reveal. This is not a checksum-complete WOTS+
  signature forgery.
- **Complete WOTS+ with the Winternitz checksum** (`src/crypto/wotsplus.ts`) —
  `len2` matches the FIPS 205 formula and is wide enough for the maximum
  checksum; digits match independently computed SHA-256 nibbles; raising any
  message digit provably lowers the checksum; honest signatures verify, and
  verification rejects a changed message, *every* single-element tamper, a
  wrong-length signature, and a signature under a different key. The security
  claim is tested as a **theorem, not a statistic**: over thousands of
  candidates, any message forgeable from a *single* observed signature must be a
  digest collision — because all message digits ≥ forces the checksum down while
  all checksum digits ≥ forces it up, so both hold only when the digests are
  equal. And the break is tested for real: from *two* signatures under one key
  the search finds a message the signer never approved, whose forged signature
  `wotsPlusVerify()` accepts against the honest public key, with each forged
  element reached by hashing forward from a published value.
- **Forgery search cost** (`wotsplus-measure.test.ts`) — the measurement that
  sets the page's budget, kept as a gate: across 20 trials, one observed
  signature yields no non-collision forgery within 3,000 candidates, while two
  signatures under one key yield a verifying forgery every time, median ~30
  candidates. If either side of that gap ever closes, this fails.
- **Merkle auth paths** — every leaf verifies via its path (round-trip), and a
  tampered leaf, wrong index, or tampered path is rejected.
- **Challenge game** (`fors-reuse.test.ts`) — reproduces an independent fixture
  (roots, public key, indices, a full signature and a forgery) with the lab's own FORS
  functions; the reuse attack wins fresh games with 32 signatures and loses with 4; every
  game has a new key, target and randomizer; each win condition, explanation, limit and
  refusal is tested on its own.

The a11y suite (`test:a11y`) runs against the production build and asserts zero
WCAG 2.0/2.1 A + AA violations in the dark theme, the only one the page offers.

## Build & Verify

The downloadable [Python kit](python/README.md) runs files with your local account’s permissions.
Run only your own or trusted Python files.

Run these in `demos/sphincs-ledger`. The Pages workflow runs `npm test`, `npm run build` and `npm run test:a11y`.

| Command | What it checks | Count |
|---|---|---|
| `npm test` | Python kit tests (`python/tests`), then the vitest suite in `src/__tests__` | 16 kit tests, 109 unit tests in 12 files |
| `npm run build` | reading list check, publish-request check, `tsc`, Vite build | — |
| `npm run test:a11y` | Playwright against the production build: axe, keyboard, contrast, claims and the Challenge | 81 browser tests in 21 files |
| `npm run test:challenge-mutations` | each deliberate mistake in `scripts/challenge-mutations.mjs` must make its named test fail | 38 mistakes |

The Challenge part of the unit suite is `src/__tests__/fors-reuse.test.ts` (9 tests); its browser part is
`e2e/challenge.spec.ts` (13 tests) and one test in `e2e/a11y.spec.ts`.

## SPHINCS+ Implementation

- **Package:** [`@noble/post-quantum`](https://www.npmjs.com/package/@noble/post-quantum) v0.7.1 in the current lockfile, by Paul Miller
- **Import:** `@noble/post-quantum/slh-dsa.js`
- **Functions:** `keygen()`, `sign(msg, secretKey)`, `verify(sig, msg, publicKey)`

## Parameter Set Reference (NIST FIPS 205 Table 2)

| Parameter Set | Public Key | Private Key | Signature | NIST Category |
|---|---|---|---|---|
| SLH-DSA-SHA2-128f | 32 B | 64 B | 17,088 B | 1 |
| SLH-DSA-SHA2-128s | 32 B | 64 B | 7,856 B | 1 |
| SLH-DSA-SHA2-256f | 64 B | 128 B | 49,856 B | 5 |
| SLH-DSA-SHA2-256s | 64 B | 128 B | 29,792 B | 5 |

These are the categories [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) §11 claims for
each set: the `n = 16` sets are category 1 and the `n = 32` sets are category 5. The column is deliberately not
headed "128-bit"/"256-bit", because FIPS 205 says security strength for SLH-DSA "is not described by a single
number, such as '128 bits of security'" — each set is instead claimed to be at least as hard to break as a
generic block cipher with a prescribed key size. The sizes above are also Table 2's own figures.

- **f (fast):** Larger signatures, faster signing
- **s (small):** Smaller signatures, slower signing

### Internal Structural Parameters (FIPS 205 Table 2, surfaced in the FORS/Hypertree tabs)

Read live from `@noble/post-quantum`'s `PARAMS`. Note that the FORS parameters differ
substantially between the `f` and `s` variants — the `f` sets use **many short** FORS trees,
the `s` sets use **fewer tall** ones:

| Parameter Set | FORS k | FORS a | FORS t=2^a | Layers d | Height h | h′=h/d |
|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 14 | 12 | 4,096 | 7 | 63 | 9 |
| SLH-DSA-SHA2-128f | 33 | 6 | 64 | 22 | 66 | 3 |
| SLH-DSA-SHA2-256s | 22 | 14 | 16,384 | 8 | 64 | 8 |
| SLH-DSA-SHA2-256f | 35 | 9 | 512 | 17 | 68 | 4 |

## What Is Illustrative vs Production

| Component | Status |
|---|---|
| SPHINCS+ sign/verify (`@noble/post-quantum`) | **Production** — a real FIPS 205 implementation, but not an audited one: its own README states “The library has not been independently audited yet”, and records a self-audit at v0.6.1 (April 2026), earlier than the v0.7.1 pinned here |
| SHA-256 hashing (Web Crypto API) | **Production** — browser-native implementation |
| Parameter values `k, a, t, d, h, h′` | **Real** — read live from noble's exported `PARAMS` (FIPS 205 Table 2) |
| `base_2b` digest→index slicing (FORS) | **Spec-exact** — FIPS 205 Algorithm 4, unit-tested |
| Merkle tree visualization | **Illustrative** — real SHA-256, simplified structure (up to 16 leaves) |
| WOTS+ chain exposure (panel 1) | **Illustrative** — real SHA-256 chains; a genuine hash-forward derivation reaches one chain's public endpoint, but this is not a complete signature forgery because the Winternitz checksum chains are omitted |
| Complete WOTS+ forgery (panel 2) | **Checksum-complete teaching model** — 24-bit digest (6+2=8 chains), real SHA-256 and Winternitz checksum logic, 32-byte chain values and simplified addressing; not a FIPS-conforming WOTS+ implementation. The standard comparison follows the selected signer's n/w: SHA2-128f/s use 128-bit WOTS+ messages (32+3=35 chains); SHA2-256f/s use 256 bits (64+3=67). The verdict is the model's `wotsPlusVerify()` against the honest public key. Digest collisions are reported separately from checksum bypass |
| FORS trees + public key | **Parallel reconstruction** — our own model (noble exposes no FORS internals); trees drawn/rooted at reduced height, digest modeled with SHA-256 + MGF1 |
| Hypertree diagram | **Illustrative** — real `d`/`h`/`h′`; XMSS trees drawn as schematic triangles |
| FORS leaf coverage | **Illustrative estimate** — matches for one fixed key under independent uniform draws |
| Challenge FORS key | **Teaching model, reduced** — the lab's FORS model with k = 14 trees of 16 leaves and a one-byte R; real SHA-256, signatures from `buildFors`, checked with `verifyAuthPath`; not SLH-DSA, which also signs the FORS public key with the hypertree |
| Historical Ledger tab/API | **Independent message signatures** — sessionStorage persistence; unsigned metadata, no authenticated order/completeness, no trusted identity binding, consensus or networking |

## Honesty Notes / KNOWN-GAPS

- **Parameter internals are now surfaced, and they are real.** The FORS and Hypertree tabs read `k, a, t, d, h, h′` from `@noble/post-quantum`'s exported `PARAMS` — the same library that signs. They are not hand-typed constants.
- **FORS/Hypertree are a *parallel pedagogical reconstruction*, not an inspection of noble.** noble's public API exposes only `keygen`/`sign`/`verify`/`lengths` on the signer — never its internal FORS leaves, trees, or hypertree nodes. So those structures are an independent educational model in `src/crypto/fors.ts` and `src/visualization/`. Only the parameter *values* come from noble; the constructions do not.
- **SHA-2 only.** The SHA2-128f/s signers use SHA-256 throughout. In SHA2-256f/s, PRF and F use SHA-256, while H and Tℓ use SHA-512, PRF_msg uses HMAC-SHA-512, and H_msg uses SHA-512 with MGF1-SHA-512 ([FIPS 205 §§11.2.1–11.2.2](https://doi.org/10.6028/NIST.FIPS.205)). The teaching models use SHA-256 via Web Crypto.
- **Available families.** Tab 1 offers SHA2-128 (NIST Category 1) and SHA2-256 (NIST Category 5), each in `f` (fast) and `s` (small). The standard's Category 3 SHA2-192 sets are outside the demo.
- **Display-scaled / reconstructed values** are enumerated in `NOTES-scaled-values.md`. In short: FORS trees are drawn and rooted at a reduced height (real `t` = 64–16,384 leaves is too many to draw or hash literally — the real index/`t` is always printed on the amber leaf); the FORS digest is modeled with SHA-256 + MGF1 rather than the full FIPS 205 transcript hash; XMSS trees in the hypertree are schematic triangles; and the checksum-free WOTS+ model demonstrates derivation of higher values on one exposed chain, not a complete WOTS+ signature forgery. The checksum-complete WOTS+ panel keeps the digit/checksum mechanics, narrows the message digest to 24 bits, and uses 32-byte SHA-256 chain values and simplified addressing. Its standard-width comparison follows the selected signer; these model limits are stated on the page and detailed in §5b of that file.
- **The WOTS+ search has a finite candidate budget.** A failure records the candidates checked. Reusing a one-time key is unsafe regardless of how that search ends. Two different messages can share the same 24-bit digest, so the panel distinguishes a digest collision from a candidate that satisfies the checksum for a different digest.
- **The leaf coverage counter** uses `[1 − (1 − 1/t)^N]^k` for the chance that every fresh leaf was selected in an earlier draw. The chart shows the expected number of matching trees. Both calculations assume independent, uniform choices under one fixed FORS key. SLH-DSA selects a FORS key by address and also verifies the hypertree signature.

## Stack

| Layer | Choice |
|---|---|
| Frontend | Vite + TypeScript |
| SPHINCS+ | `@noble/post-quantum` (FIPS 205) |
| Teaching model hash function | SHA-256 via Web Crypto API |
| Visualization | SVG — vanilla TypeScript |
| UI | Vanilla TypeScript — no framework |

## Specification References

- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) — SLH-DSA standard
- [SPHINCS+ specification v3.1](https://sphincs.org/data/sphincs+-r3.1-specification.pdf)
- [sphincs.org](https://sphincs.org)

## Cross-References

- **[ratchet-wire](https://github.com/systemslibrarian/crypto-compare):** SPHINCS+ could sign the initial X3DH pre-keys for a fully post-quantum messaging handshake.
- **[quantum-vault-kpqc](https://github.com/systemslibrarian/crypto-compare):** Korean KpqC (HAETAE) is a lattice-based alternative occupying a similar role to ML-DSA, while SPHINCS+ occupies a distinct hash-only niche.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **SLH-DSA standard.** National Institute of Standards and Technology (US). Stateless Hash-Based Digital Signature Standard. FIPS 205, NIST, 2024. [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205). The defining standard for the stateless hash-based signature scheme.
- **Original SPHINCS+ paper.** Daniel J. Bernstein, Andreas Hülsing, Stefan Kölbl, Ruben Niederhagen, Joost Rijneveld, Peter Schwabe. The SPHINCS+ Signature Framework. Proceedings of the 2019 ACM SIGSAC Conference on Computer and Communications Security (CCS ’19), pp. 2129–2146, ACM, 2019. [doi:10.1145/3319535.3363229](https://doi.org/10.1145/3319535.3363229). Introduces SPHINCS+, on which FIPS 205 bases SLH-DSA, with its new few-time scheme FORS and a security reduction through tweakable hash functions from which its parameters are derived: the source of the FORS tab and of the few-time key that the Challenge forges from.
- **SHA-2 functions.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash standard for the SHA-256 Merkle and WOTS teaching exhibits.
- **SHA-3 and SHAKE functions.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, National Institute of Standards and Technology (U.S.), 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). The hash and extendable-output-function standard used by the SHAKE-based SLH-DSA parameter sets.
- **Merkle hash-tree foundation.** Ralph C. Merkle. A Digital Signature Based on a Conventional Encryption Function. Advances in Cryptology — CRYPTO ’87, LNCS 293, pp. 369–378, 1988. [doi:10.1007/3-540-48184-2_32](https://doi.org/10.1007/3-540-48184-2_32). Merkle’s original hash-tree signature construction supplies the historical foundation for authenticating leaves with compact tree paths. The lab’s WOTS and Merkle visualizations are teaching components; FIPS 205 defines the distinct production SLH-DSA signing path.
- **Security after one-time key reuse.** Leon Groot Bruinderink, Andreas Hülsing. “Oops, I Did It Again” – Security of One-Time Signatures Under Two-Message Attacks. Selected Areas in Cryptography – SAC 2017, pp. 299–322, Springer, 2017. [doi:10.1007/978-3-319-72565-9_15](https://doi.org/10.1007/978-3-319-72565-9_15). Studies how much security a one-time signature keeps when one key signs two messages: the reuse that the WOTS+ Chains tab turns into a forgery once two signatures share one key.
- **Forgery attack on category five SPHINCS+ with SHA-256.** Ray Perlner, John Kelsey, David Cooper. Breaking Category Five SPHINCS+ with SHA-256. Post-Quantum Cryptography – PQCrypto 2022, pp. 501–522, Springer, 2022. [doi:10.1007/978-3-031-17234-2_23](https://doi.org/10.1007/978-3-031-17234-2_23). A forgery attack on the category five SPHINCS+ parameter sets instantiated with SHA-256; compare the hero’s note that this lab’s SHA2-256s/f sets use SHA-512 for their internal tree-node hashes.
- **Fault attack on SPHINCS+ signing.** Aymeric Genêt. On Protecting SPHINCS+ Against Fault Attacks. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2023(2), pp. 80–114, 2023. [doi:10.46586/tches.v2023.i2.80-114](https://doi.org/10.46586/tches.v2023.i2.80-114). Adapts to SPHINCS+ the fault attack in which one fault while the signer builds a non-top subtree leads to a universal forgery, shows that a single random bit flip during signing can sharply lower its security without the verifier noticing, and recommends redundancy checks: an implementation attack on the subtrees that the Hypertree tab draws.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [LMS Ledger](https://systemslibrarian.github.io/crypto-lab-lms-ledger/)
- [LMS/XMSS](https://systemslibrarian.github.io/crypto-lab-lms-xmss/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)

<!-- END GENERATED RELATED DEMOS -->
