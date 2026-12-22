/**
 * Challenge game: forge a FORS signature on a message the signer refused to sign, by reusing the
 * leaf secrets that its other signatures revealed.
 *
 * Every game makes a new FORS key in this lab's teaching model (src/crypto/fors.ts): 14 trees, as in
 * SLH-DSA-SHA2-128s, each with 16 leaves, the reduced height that the FORS tab draws. The signer signs
 * any message except one target. Each signature reveals one secret leaf per tree, chosen by the digest
 * of a fresh one-byte randomizer R and the message. The student collects signatures, then searches the
 * 256 values of R for one that makes the target select only leaves that are already revealed.
 *
 * Signatures come from the lab's own `buildFors`, and answers are checked with the lab's own
 * `computeForsIndices`, `verifyAuthPath` and `sha256`. Nothing here re-implements those rules.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { buildFors, computeForsIndices, type ForsDigest } from '../crypto/fors.ts';
import { bytesToHex, concatBytes, hexToBytes, sha256 } from '../crypto/hash.ts';
import { verifyAuthPath } from '../crypto/merkle.ts';

/** k: the number of FORS trees in SLH-DSA-SHA2-128s. */
export const TREES = 14;
/** a: the reduced tree height that the FORS tab draws, so t = 2^a = 16 leaves per tree. */
export const HEIGHT = 4;
export const LEAVES = 2 ** HEIGHT;
/** Every secret and every node is one SHA-256 output. */
export const NODE_BYTES = 32;
/** The randomizer R is one byte in this game, so a forger can try 256 values for one message. */
export const R_BYTES = 1;
export const R_VALUES = 256;
/** One tree's part of a signature: the revealed secret and its 4 sibling hashes. */
export const OPENING_BYTES = NODE_BYTES * (1 + HEIGHT);
export const SIGNATURE_BYTES = R_BYTES + TREES * OPENING_BYTES;
/** The signer signs at most this many messages per game. */
export const SIGN_LIMIT = 32;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** A message for the signer has 1 to this many bytes. */
export const MESSAGE_LIMIT = 256;

/** One FORS key: its public key, its 14 roots, and the opening (secret and path) of every leaf. */
export interface ForsForest {
  readonly publicKey: Uint8Array;
  readonly roots: readonly Uint8Array[];
  /** openings[tree][leaf] = secret || 4 sibling hashes, exactly as buildFors reveals that leaf. */
  readonly openings: readonly (readonly Uint8Array[])[];
}

/** The answer: the message and the 2,241-byte signature. */
export interface Forgery {
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}

/** What one signature check found. */
export interface SignatureCheck {
  readonly verifies: boolean;
  readonly randomizer: number;
  readonly leaves: readonly number[];
  /** The first tree whose secret and path do not climb to that tree's root, or null. */
  readonly badTree: number | null;
}

export interface ForgeryEvaluation extends SignatureCheck {
  /** The returned message is the target. */
  readonly isTarget: boolean;
  readonly won: boolean;
}

/** How much of the key the signatures revealed, and what that meant for the target. */
export interface Coverage {
  readonly signatures: number;
  /** The number of different leaves revealed in each tree. */
  readonly revealed: readonly number[];
  /** The chance that one value of R selects only revealed leaves: the product of revealed / 16. */
  readonly chancePerR: number;
  /** The values of R for which the target selects only revealed leaves. */
  readonly workingR: readonly number[];
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

const hexByte = (value: number): string => `0x${value.toString(16).padStart(2, '0')}`;

/** Bytes as text in quotes when every byte is printable ASCII, else as hex. */
const showBytes = (bytes: Uint8Array): string =>
  bytes.length > 0 && bytes.every((byte) => byte >= 0x20 && byte < 0x7f)
    ? `"${new TextDecoder().decode(bytes)}"`
    : bytesToHex(bytes);

function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

/** A digest that selects the same leaf in every tree. buildFors reads only the indices. */
function column(leaf: number): ForsDigest {
  return { digestSeed: new Uint8Array(32), mdBytes: new Uint8Array(0), indices: Array<number>(TREES).fill(leaf) };
}

/**
 * Open every leaf of the FORS key that the lab's buildFors derives from this seed. One buildFors call
 * per leaf position reveals that leaf in all 14 trees, so 16 calls cover the whole key.
 */
export async function buildForest(seed: Uint8Array): Promise<ForsForest> {
  const columns = await Promise.all(
    Array.from({ length: LEAVES }, (_, leaf) => buildFors(column(leaf), seed, HEIGHT, HEIGHT)),
  );
  const openings = Array.from({ length: TREES }, (_, tree) =>
    columns.map(({ trees }) => concatBytes(trees[tree].secret, ...trees[tree].authPath.map(hexToBytes))),
  );
  return { publicKey: columns[0].publicKey, roots: columns[0].trees.map(({ root }) => root), openings };
}

/** The leaf index that each tree selects for this randomizer and message. */
export async function leavesFor(randomizer: number, message: Uint8Array): Promise<number[]> {
  return (await computeForsIndices(message, Uint8Array.of(randomizer), TREES, HEIGHT)).indices;
}

/** The signer: R, then the opening of the selected leaf in every tree. */
export async function signMessage(
  forest: ForsForest,
  message: Uint8Array,
  randomizer: number,
): Promise<{ readonly signature: Uint8Array; readonly leaves: readonly number[] }> {
  const leaves = await leavesFor(randomizer, message);
  const signature = concatBytes(Uint8Array.of(randomizer), ...leaves.map((leaf, tree) => forest.openings[tree][leaf]));
  return { signature, leaves };
}

/** Verify a signature: climb every tree from its secret, then hash the 14 roots into the public key. */
export async function checkSignature(message: Uint8Array, signature: Uint8Array, forest: ForsForest): Promise<SignatureCheck> {
  const randomizer = signature[0];
  const leaves = await leavesFor(randomizer, message);
  const roots: Uint8Array[] = [];
  let badTree: number | null = null;
  for (let tree = 0; tree < TREES; tree += 1) {
    const start = R_BYTES + tree * OPENING_BYTES;
    const secret = signature.slice(start, start + NODE_BYTES);
    const path = Array.from({ length: HEIGHT }, (_, level) =>
      bytesToHex(signature.slice(start + NODE_BYTES * (level + 1), start + NODE_BYTES * (level + 2))),
    );
    const climb = await verifyAuthPath(bytesToHex(await sha256(secret)), leaves[tree], path, bytesToHex(forest.roots[tree]));
    if (!climb.valid && badTree === null) badTree = tree;
    roots.push(hexToBytes(climb.intermediates[climb.intermediates.length - 1]));
  }
  const verifies = sameBytes(await sha256(concatBytes(...roots)), forest.publicKey);
  return { verifies, randomizer, leaves, badTree };
}

/** Judge one answer and state each win condition separately. */
export async function evaluateForgery(answer: Forgery, target: Uint8Array, forest: ForsForest): Promise<ForgeryEvaluation> {
  const isTarget = sameBytes(answer.message, target);
  const check = await checkSignature(answer.message, answer.signature, forest);
  return { ...check, isTarget, won: isTarget && check.verifies };
}

/** Count what the signer revealed and how many of the 256 values of R would have worked for the target. */
export async function measureCoverage(
  target: Uint8Array,
  revealed: readonly ReadonlySet<number>[],
  signatures: number,
): Promise<Coverage> {
  const counts = revealed.map((leaves) => leaves.size);
  const candidates = await Promise.all(Array.from({ length: R_VALUES }, (_, value) => leavesFor(value, target)));
  const workingR = candidates.flatMap((leaves, value) => (leaves.every((leaf, tree) => revealed[tree].has(leaf)) ? [value] : []));
  const chancePerR = counts.reduce((product, count) => product * (count / LEAVES), 1);
  return { signatures, revealed: counts, chancePerR, workingR };
}

/** One in how many: exact enough for a student, and the same text in the Python kit. */
export function describeChance(chance: number): string {
  if (chance <= 0) return 'zero';
  if (chance < 1e-6) return 'less than 1 in a million';
  return `about 1 in ${Math.round(1 / chance).toLocaleString('en-US')}`;
}

export function describeCoverage(coverage: Coverage): string {
  const { signatures, revealed, chancePerR, workingR } = coverage;
  const average = revealed.reduce((sum, count) => sum + count, 0) / revealed.length;
  const asked = `Your ${signatures} ${signatures === 1 ? 'signature' : 'signatures'} revealed on average ${average.toFixed(1)} of the ${LEAVES} leaves in each tree`;
  const worked = workingR.length === 0
    ? `None of the ${R_VALUES} values of R would have worked in this game.`
    : `${workingR.length} of the ${R_VALUES} values of R would have worked in this game.`;
  return `${asked}, so one value of R had a chance of ${describeChance(chancePerR)}. ${worked}`;
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  coverage: Coverage,
  revealed: readonly ReadonlySet<number>[],
): { readonly title: string; readonly detail: string } {
  const r = hexByte(result.randomizer);
  if (result.won) {
    return {
      title: 'Forged signature accepted',
      detail: `With R = ${r}, all ${TREES} trees select leaves that the signer had already revealed, so your signature on the target verifies under this game's public key. ${describeCoverage(coverage)}`,
    };
  }
  if (!result.isTarget) {
    return {
      title: 'Not the target message',
      detail: result.verifies
        ? 'Your signature is valid, but for a different message. A message that the signer signed is not a forgery. Return the target from oracle.info() with a signature on it.'
        : 'Return the target from oracle.info() with a signature on it. Your signature does not verify for the message you returned either.',
    };
  }
  if (result.badTree === null) {
    return {
      title: 'The signature does not verify',
      detail: `The ${TREES} roots do not combine to this game's public key. ${describeCoverage(coverage)}`,
    };
  }
  const tree = result.badTree;
  const leaf = result.leaves[tree];
  const seen = revealed[tree].has(leaf)
    ? 'One of your signatures revealed that leaf, so check how you copied its secret and path.'
    : 'None of your signatures revealed that leaf.';
  return {
    title: 'The signature does not verify',
    detail: `With R = ${r}, tree ${tree} selects leaf ${leaf}, and the secret and path you sent for tree ${tree} do not lead to its root. ${seen} ${describeCoverage(coverage)}`,
  };
}

function readMessage(raw: unknown, target: Uint8Array): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error('oracle.sign(message) takes one bytes value, for example oracle.sign(b"note 1").');
  }
  if (raw.length < 1 || raw.length > MESSAGE_LIMIT) {
    throw new Error(`oracle.sign: a message has 1 to ${MESSAGE_LIMIT} bytes, but yours has ${raw.length}.`);
  }
  if (sameBytes(raw, target)) {
    throw new Error('The signer never signs the target message. Sign other messages, then build the signature on the target yourself.');
  }
  return raw.slice();
}

function readForgery(raw: unknown): Forgery {
  const pair = raw !== null && typeof raw === 'object' && !Array.isArray(raw) && !(raw instanceof Uint8Array)
    ? raw as Record<string, unknown>
    : null;
  if (!pair || Object.keys(pair).length !== 2 || !(pair.message instanceof Uint8Array) || !(pair.tag instanceof Uint8Array)) {
    throw new Error('forge(oracle) must return two bytes values, the message and its signature: return target, signature');
  }
  if (pair.tag.length !== SIGNATURE_BYTES) {
    throw new Error(`The signature must be exactly ${SIGNATURE_BYTES.toLocaleString('en-US')} bytes: R (1 byte), then for each of the ${TREES} trees one secret (32 bytes) and ${HEIGHT} sibling hashes (32 bytes each). Yours has ${pair.tag.length} bytes.`);
  }
  return { message: pair.message.slice(), signature: pair.tag.slice() };
}

function newTarget(): Uint8Array {
  const entry = Array.from(randomBytes(4), (byte) => byte.toString(16).padStart(2, '0')).join('');
  return new TextEncoder().encode(`Transfer 99 tokens to Eve (entry ${entry})`);
}

export interface ForsReuseOptions {
  /** A fixed key for tests. Real games always draw a new 32-byte seed. */
  readonly forest?: ForsForest;
  /** A fixed target for tests. Real games always make a new one. */
  readonly target?: Uint8Array;
  /** Fixed randomizers for tests. Real games draw a fresh byte for every signature. */
  readonly randomizer?: () => number;
}

/** One fresh game for the browser Challenge. */
export async function createForsReuseChallenge(options: ForsReuseOptions = {}): Promise<StudentGame<Forgery>> {
  const forest = options.forest ?? await buildForest(randomBytes(32));
  const target = options.target ?? newTarget();
  const drawRandomizer = options.randomizer ?? (() => randomBytes(R_BYTES)[0]);
  const revealed = Array.from({ length: TREES }, () => new Set<number>());
  const signed: { readonly message: Uint8Array; readonly randomizer: number; readonly leaves: readonly number[] }[] = [];
  let signatures = 0;

  const game = createBudgetedGame<Forgery>({
    budget: SIGN_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { target: target.slice(), public_key: forest.publicKey.slice() };
        },
      },
      sign: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          const message = readMessage(argument, target);
          const randomizer = drawRandomizer();
          const { signature, leaves } = await signMessage(forest, message, randomizer);
          leaves.forEach((leaf, tree) => revealed[tree].add(leaf));
          signed.push({ message, randomizer, leaves });
          signatures += 1;
          return signature;
        },
      },
    },
    parseResult: readForgery,
    async judge(answer: Forgery): Promise<KitJudgement> {
      const result = await evaluateForgery(answer, target, forest);
      const coverage = await measureCoverage(target, revealed, signatures);
      return {
        won: result.won,
        ...explainForgery(result, coverage, revealed),
        record: {
          exercise: 'fors-reuse',
          target: new TextDecoder().decode(target),
          signatures_requested: signatures,
          revealed_leaves_per_tree: [...coverage.revealed],
          chance_per_r: coverage.chancePerR,
          working_r_values: coverage.workingR.length,
          returned_r: result.randomizer,
          is_target: result.isTarget,
          verifies: result.verifies,
          first_failing_tree: result.badTree,
        },
      };
    },
  });

  // The record of the last game lists every call. A full signature is 2,241 bytes of hex, so the
  // record shows what it reveals instead: its R and the leaf it opens in each tree.
  return {
    ...game,
    async finish(answer: Forgery) {
      const outcome = await game.finish(answer);
      let call = 0;
      const queries = outcome.queries.map((query) => {
        if (query.method === 'sign') {
          const { message, randomizer, leaves } = signed[call++];
          return {
            method: 'sign',
            input: `${showBytes(message)} (${message.length} ${message.length === 1 ? 'byte' : 'bytes'})`,
            output: `R = ${hexByte(randomizer)}; leaves ${leaves.join(', ')} in trees 0 to ${TREES - 1}; ${SIGNATURE_BYTES.toLocaleString('en-US')} bytes`,
          };
        }
        if (query.method === 'info (public)') {
          return { ...query, output: `target: ${showBytes(target)}; public_key: ${bytesToHex(forest.publicKey)}` };
        }
        return query;
      });
      return { ...outcome, queries };
    },
  };
}
