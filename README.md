# crypto-lab-sphincs-ledger

## What It Is

This project is a browser demo of SLH-DSA (SPHINCS+), with supporting SHA-256 Merkle tree and WOTS+ visualizations that make the signing flow easier to inspect. SLH-DSA solves the digital-signature problem: a signer produces a public verifiable proof that a message came from the holder of the private key and was not modified. The scheme is an asymmetric, hash-based, post-quantum signature system standardized in NIST FIPS 205. In this demo, the security story is presented honestly: the production signing path is SLH-DSA, while the Merkle tree and WOTS+ tabs are educational views of the primitives beneath it.

## When to Use It

- Use it for long-lived software releases or archive signatures when conservative post-quantum assurances matter more than compact signatures.
- Use it for offline or low-frequency signing workflows because SLH-DSA trades very large signatures for a hash-only security foundation.
- Use it for teaching or internal reviews when you need to show how SHA-256 Merkle trees, WOTS+, and SLH-DSA fit together in one place.
- Do not use it for bandwidth-sensitive or latency-sensitive protocols because the signature sizes in the implemented parameter sets are much larger than RSA, Ed25519, or ML-DSA.
- Do not use it as a production signing implementation — it is a teaching demo for SLH-DSA and its underlying primitives, not an audited library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-sphincs-ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)**

The demo lets you generate keys, sign messages, verify signatures, inspect a SHA-256 Merkle tree authentication path, experiment with a WOTS+ chain reveal, and collect independently signed message bytes. Sign & Verify checks the exact UTF-8 message bytes under the generated public key and hides the private key bytes. Identifying a signer requires an independently trusted public-key binding. The collection is not an append-only authenticated ledger: author/time are unsigned, order and completeness are unprotected, and a fresh self-supplied key does not establish the typed author's identity. The reference tab demonstrates metadata edits, reordering, removal and replacement with a new key/signature alongside real changed-message rejection. Ledger message entry preserves line breaks in the signed UTF-8 text. Reloaded signatures remain unverified until the verifier runs. The main controls are the Parameter set selector, Message to sign textarea, Number of leaves selector, Message nibble input, and Chain index input.

## What Can Go Wrong

- **Very large signatures** — SLH-DSA signatures are far larger than RSA, Ed25519, or ML-DSA; dropping them into bandwidth- or latency-sensitive protocols can break those protocols.
- **Slow signing** — the conservative hash-based construction makes signature generation comparatively expensive, a poor fit for high-throughput signing.
- **Parameter-set tradeoffs** — the "fast" vs "small" SLH-DSA variants trade signature size against speed; choosing the wrong profile for the workload hurts either bandwidth or latency.
- **Embedded verification depends on the hash driver.** In [Valerii Matkivskyi’s 8 December 2026 preprint](https://opencryptology.org/2026/3265), SLH-DSA-SHA2-128s verification on an ESP32-C3 took 45.7 ms with the study’s baseline and 12.0 ms with lower overhead access to the device’s SHA-256 accelerator using documented behavior. The many short hash calls make per-call overhead matter. This measures embedded verification, separate from the lab’s browser signing timings; it does not change FIPS 205 or establish a ranking across devices.
- **Security strength depends on the parameter set.** [FIPS 205 §11 and Table 2](https://doi.org/10.6028/NIST.FIPS.205) assign categories 1, 3 and 5 to the 128, 192 and 256 families, respectively. This lesson offers SHA-2 sets from categories 1 and 5. FIPS 205 scopes the category claim to signature unforgeability when a key pair signs at most 2⁶⁴ messages. The limited-use 2²⁴ lifetime cap belongs to the separate SP 800-230 draft sets. A generic hash-preimage query estimate describes a different problem.
- **Mathematical assumptions are hash-based** — SLH-DSA has no number-theoretic assumption, but its implementation must also protect secret values against leakage. Use the standardized parameter sets and a reviewed implementation.
- **Power leakage can bypass mathematical hardness** — [*SHAKEing SLH-DSA with Non-profiled SCAs*, ePrint 2026/2584](https://eprint.iacr.org/2026/2584), received 21 October and approved 24 October 2026, is a **preprint; attack-model-conditional**. The authors report non-profiled correlation power analysis recovering a full secret seed in SLH-DSA-SHAKE experiments on a 32-bit microcontroller, enabling forgery. This requires physical power measurements; it is not a mathematical break of SLH-DSA or SHAKE. This browser demo implements SHA-2 variants only, does not reproduce the power experiment, and is not shown vulnerable by that result. The visible **Security Basis** tab explains this distinction.
- **SHA-2 power leakage — revised 20 November 2026.** [Chang et al., *Correlation Power Analysis on SHA-2-Based SLH-DSA*, ePrint 2026/2753](https://eprint.iacr.org/2026/2753) is a preprint reporting physical measurements on an STM32F303 Cortex-M4. The paper reports two distinct results: the baseline measures conditional stage-wise recovery with preceding secrets supplied correctly; the revision also chains recovered values to recover the full seed in all nine WOTS+ compression-round seed–signature cases per parameter set (three seeds with three signatures each). These measurements use individual PRF calls, not continuous signing traces; call identification and segmentation in a full signing trace remain unvalidated. This is not a mathematical break or evidence that the browser demo is vulnerable. Find the visible note in **Security Basis — Implementation leakage**.
- **Misreading the educational tabs** — the Merkle-tree and WOTS+ views are simplified pedagogical primitives, not the full SLH-DSA hypertree; only the SLH-DSA path is the real signing scheme.

## Real-World Usage

- **Long-lived software and firmware signing** — conservative post-quantum assurance for artifacts that must remain verifiable for decades.
- **NIST FIPS 205** — SLH-DSA is the standardized stateless hash-based signature, recommended where a non-lattice PQ signature is wanted as a hedge.
- **Code, release, and archive signing** — offline, low-frequency signing where large signatures are acceptable in exchange for hash-only security.
- **Root-of-trust and PKI hedges** — hash-based signatures back trust anchors that are hard to rotate and need quantum-resistant longevity.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-sphincs-ledger
cd crypto-lab-sphincs-ledger/demos/sphincs-ledger
npm install
npm run dev
```

## Project Layout

The demo source lives under `demos/sphincs-ledger/` in the repository, so after
cloning, run the dev server from that subdirectory:

```bash
cd crypto-lab-sphincs-ledger/demos/sphincs-ledger
npm install
npm run dev
```

No environment variables are required.

## Limited-use SLH-DSA draft

The live demo includes a dated [SP 800-230 initial-public-draft reference](https://csrc.nist.gov/pubs/sp/800/230/ipd) (13 April 2026), with its 2²⁴-signature per-key limit and explicit non-final, non-general-purpose scope. SPHINCS Ledger provides a workload budget model, not a durable signing counter; PQ Chooser keeps the draft variants unranked and outside measured exports. Existing FIPS 205 executable parameter sets remain the ones these labs sign and measure.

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

The page and this list share `demos/sphincs-ledger/src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](demos/sphincs-ledger/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [LMS Ledger](https://systemslibrarian.github.io/crypto-lab-lms-ledger/)
- [LMS/XMSS](https://systemslibrarian.github.io/crypto-lab-lms-xmss/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
