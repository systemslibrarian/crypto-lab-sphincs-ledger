// FORS-reuse Challenge (vitest) — the game in src/challenge/fors-reuse.ts:
//   • the toy sizes, the limits and what oracle.info() discloses
//   • the independent fixture (python/fixtures/fors-reuse.json), reproduced with the lab's FORS functions
//   • the reuse attack wins fresh games; the same attack with four signatures loses
//   • a new key, target and randomizer in every game, and each win condition on its own
//   • explanations, refusals, limits and the post-game record

import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { beforeAll, describe, expect, it } from 'vitest';

import { getStructuralParams } from '../crypto/params.js';
import { illustrativeForgeryProbability } from '../crypto/fors.js';
import { bytesToHex, concatBytes, hexToBytes, sha256 } from '../crypto/hash.js';
import {
  HEIGHT,
  INFO_LIMIT,
  LEAVES,
  MESSAGE_LIMIT,
  OPENING_BYTES,
  R_BYTES,
  R_VALUES,
  SIGNATURE_BYTES,
  SIGN_LIMIT,
  TREES,
  buildForest,
  checkSignature,
  createForsReuseChallenge,
  describeChance,
  evaluateForgery,
  explainForgery,
  leavesFor,
  measureCoverage,
  signMessage,
  type Forgery,
  type ForsForest,
} from '../challenge/fors-reuse.js';

interface Signed { message: string; r: string }
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/fors-reuse.json', import.meta.url), 'utf8'),
) as {
  k: number; a: number; t: number; r_bytes: number; signature_bytes: number;
  sha256_abc: string; seed: string; secret_3_9: string; roots: string[]; public_key: string;
  indices: { r: string; message: string; indices: number[] }[];
  signature: { r: string; message: string; signature: string };
  target: string;
  many: { signed: Signed[]; revealed: number[]; working_r: number[]; first_r: number; forged_signature: string };
  few: { signed: Signed[]; revealed: number[]; working_r: number[] };
};

const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const TARGET = text(fixture.target);
const sequence = (signed: Signed[]): (() => number) => {
  let next = 0;
  return () => parseInt(signed[next++].r, 16);
};

let forest: ForsForest;
beforeAll(async () => {
  forest = await buildForest(hexToBytes(fixture.seed));
});

type Info = { target: Uint8Array; public_key: Uint8Array };
const info = async (game: StudentGame<Forgery>): Promise<Info> => await game.oracles.info(null) as unknown as Info;
const sign = async (game: StudentGame<Forgery>, message: Uint8Array): Promise<Uint8Array> =>
  await game.oracles.sign(message) as unknown as Uint8Array;

/** The attack in TypeScript: collect signatures, then try the 256 values of R for the target. */
async function reuseAttack(game: StudentGame<Forgery>, signatures: number): Promise<Forgery> {
  const { target } = await info(game);
  const known = Array.from({ length: TREES }, () => new Map<number, Uint8Array>());
  for (let index = 0; index < signatures; index += 1) {
    const message = text(`note ${index}`);
    const signature = await sign(game, message);
    (await leavesFor(signature[0], message)).forEach((leaf, tree) => {
      known[tree].set(leaf, signature.slice(R_BYTES + tree * OPENING_BYTES, R_BYTES + (tree + 1) * OPENING_BYTES));
    });
  }
  for (let value = 0; value < R_VALUES; value += 1) {
    const leaves = await leavesFor(value, target);
    if (leaves.every((leaf, tree) => known[tree].has(leaf))) {
      return { message: target, signature: concatBytes(Uint8Array.of(value), ...leaves.map((leaf, tree) => known[tree].get(leaf)!)) };
    }
  }
  return { message: target, signature: new Uint8Array(SIGNATURE_BYTES) };
}

const play = async (game: StudentGame<Forgery>, answer: Forgery) =>
  await game.finish(game.parseResult({ message: answer.message, tag: answer.signature }));

/** A fixture game in which the signer has already signed the given messages. */
async function signedGame(signed: Signed[]): Promise<StudentGame<Forgery>> {
  const game = await createForsReuseChallenge({ forest, target: TARGET, randomizer: sequence(signed) });
  for (const { message } of signed) await sign(game, text(message));
  return game;
}

const revealedBy = async (signed: Signed[]): Promise<Set<number>[]> => {
  const revealed = Array.from({ length: TREES }, () => new Set<number>());
  for (const { message, r } of signed) {
    (await leavesFor(parseInt(r, 16), text(message))).forEach((leaf, tree) => revealed[tree].add(leaf));
  }
  return revealed;
};

const forged = (): Forgery => ({ message: TARGET, signature: hexToBytes(fixture.many.forged_signature) });

describe('FORS-reuse Challenge', () => {
  it('pins the toy sizes, the limits and what info() discloses', async () => {
    expect(TREES).toBe(getStructuralParams('sha2-128s').k);
    expect([TREES, HEIGHT, LEAVES, R_BYTES, R_VALUES]).toEqual([14, 4, 16, 1, 256]);
    expect([SIGNATURE_BYTES, OPENING_BYTES]).toEqual([2241, 160]);
    expect([SIGN_LIMIT, INFO_LIMIT, MESSAGE_LIMIT]).toEqual([32, 8, 256]);
    const given = await info(await createForsReuseChallenge({ forest, target: TARGET }));
    expect(Object.keys(given).sort()).toEqual(['public_key', 'target']);
    expect(bytesToHex(given.target)).toBe(bytesToHex(TARGET));
    expect(bytesToHex(given.public_key)).toBe(fixture.public_key);
  });

  it("reproduces the independent fixture with the lab's FORS functions", async () => {
    expect(bytesToHex(await sha256(text('abc')))).toBe(fixture.sha256_abc);
    expect([fixture.k, fixture.a, fixture.t, fixture.r_bytes, fixture.signature_bytes])
      .toEqual([TREES, HEIGHT, LEAVES, R_BYTES, SIGNATURE_BYTES]);
    expect(forest.roots.map(bytesToHex)).toEqual(fixture.roots);
    expect(bytesToHex(forest.publicKey)).toBe(fixture.public_key);
    expect(bytesToHex(forest.openings[3][9].slice(0, 32))).toBe(fixture.secret_3_9);
    for (const { r, message, indices } of fixture.indices) {
      expect(await leavesFor(parseInt(r, 16), text(message))).toEqual(indices);
    }
    const { signature } = await signMessage(forest, text(fixture.signature.message), parseInt(fixture.signature.r, 16));
    expect(bytesToHex(signature)).toBe(fixture.signature.signature);

    // 32 signatures reveal enough leaves; 4 do not.
    for (const scenario of [fixture.many, fixture.few]) {
      const revealed = await revealedBy(scenario.signed);
      const coverage = await measureCoverage(TARGET, revealed, scenario.signed.length);
      expect(coverage.revealed).toEqual(scenario.revealed);
      expect(coverage.workingR).toEqual(scenario.working_r);
    }
    const won = await evaluateForgery(forged(), TARGET, forest);
    expect(won).toMatchObject({ isTarget: true, verifies: true, won: true, randomizer: fixture.many.first_r, badTree: null });
  });

  it('is won by the reuse attack in fresh games and lost with only four signatures', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = await createForsReuseChallenge();
      const outcome = await play(game, await reuseAttack(game, SIGN_LIMIT));
      expect(outcome).toMatchObject({ won: true, title: 'Forged signature accepted' });
    }
    const control = await createForsReuseChallenge();
    const lost = await play(control, await reuseAttack(control, 4));
    expect(lost).toMatchObject({ won: false, title: 'The signature does not verify' });
  });

  it('matches the coverage chance of the Collision Tolerance tab on average', async () => {
    // Not a deliberate-mistake owner: a statistical check that the game's per-R chance is the
    // lab's own [1 - (1 - 1/t)^N]^k on average, for the 16 signatures of the fixture key.
    let total = 0;
    const rounds = 40;
    for (let round = 0; round < rounds; round += 1) {
      const signed = Array.from({ length: 16 }, (_, index) => ({ message: `round ${round} note ${index}`, r: '00' }));
      total += (await measureCoverage(TARGET, await revealedBy(signed), 16)).chancePerR;
    }
    const expected = illustrativeForgeryProbability(16, LEAVES, TREES);
    expect(total / rounds).toBeGreaterThan(expected / 3);
    expect(total / rounds).toBeLessThan(expected * 3);
  });

  it('draws a new key, a new target and a new R for every signature', async () => {
    const [first, second] = [await createForsReuseChallenge(), await createForsReuseChallenge()];
    const [one, two] = [await info(first), await info(second)];
    expect(bytesToHex(one.public_key)).not.toBe(bytesToHex(two.public_key));
    expect(bytesToHex(one.public_key)).not.toBe(fixture.public_key);
    expect(new TextDecoder().decode(one.target)).toMatch(/^Transfer 99 tokens to Eve \(entry [0-9a-f]{8}\)$/);
    expect(bytesToHex(one.target)).not.toBe(bytesToHex(two.target));
    const randomizers = new Set<number>();
    for (let call = 0; call < SIGN_LIMIT; call += 1) randomizers.add((await sign(first, text('same message')))[0]);
    expect(randomizers.size).toBeGreaterThan(8);
  });

  it('needs the target message and a verifying signature, each on its own', async () => {
    const conditions = async (answer: Forgery): Promise<unknown> => {
      const { isTarget, verifies, won } = await evaluateForgery(answer, TARGET, forest);
      return { isTarget, verifies, won };
    };
    const genuine = await signMessage(forest, text('note 0'), 0x2a);
    expect(await conditions(forged())).toEqual({ isTarget: true, verifies: true, won: true });
    expect(await conditions({ message: text('note 0'), signature: genuine.signature })).toEqual({ isTarget: false, verifies: true, won: false });
    expect(await conditions({ message: TARGET, signature: genuine.signature })).toEqual({ isTarget: true, verifies: false, won: false });
    const broken = forged().signature;
    broken[R_BYTES + 5 * OPENING_BYTES] ^= 1;
    expect(await conditions({ message: TARGET, signature: broken })).toEqual({ isTarget: true, verifies: false, won: false });
    expect((await checkSignature(TARGET, broken, forest)).badTree).toBe(5);
  });

  it('names the first thing that went wrong in plain words', async () => {
    const many = await revealedBy(fixture.many.signed);
    const few = await revealedBy(fixture.few.signed);
    const explain = async (answer: Forgery, revealed: Set<number>[], count: number, key = forest): Promise<string> => {
      const result = await evaluateForgery(answer, TARGET, key);
      const { title, detail } = explainForgery(result, await measureCoverage(TARGET, revealed, count), revealed);
      return `${title}: ${detail}`;
    };
    const won = await explain(forged(), many, 32);
    expect(won).toContain('Forged signature accepted: With R = 0x00, all 14 trees select leaves');
    expect(won).toContain('Your 32 signatures revealed on average 14.1 of the 16 leaves in each tree');
    expect(won).toContain('52 of the 256 values of R would have worked in this game.');

    const genuine = await signMessage(forest, text('note 0'), 0x2a);
    expect(await explain({ message: text('note 0'), signature: genuine.signature }, many, 32))
      .toContain('Not the target message: Your signature is valid, but for a different message.');
    expect(await explain({ message: text('note 1'), signature: genuine.signature }, many, 32))
      .toContain('does not verify for the message you returned either');

    const control = await explain({ message: TARGET, signature: new Uint8Array(SIGNATURE_BYTES) }, few, 4);
    expect(control).toContain('The signature does not verify: With R = 0x00, tree 0 selects leaf 0,');
    expect(control).toContain('None of your signatures revealed that leaf.');
    expect(control).toContain('None of the 256 values of R would have worked in this game.');

    const broken = forged().signature;
    broken[R_BYTES + 5 * OPENING_BYTES] ^= 1;
    expect(await explain({ message: TARGET, signature: broken }, many, 32))
      .toContain('tree 5 selects leaf 2, and the secret and path you sent for tree 5 do not lead to its root. One of your signatures revealed that leaf');

    const otherKey = { ...forest, publicKey: new Uint8Array(32) };
    expect(await explain(forged(), many, 32, otherKey)).toContain("The 14 roots do not combine to this game's public key.");

    expect([describeChance(0), describeChance(3e-9), describeChance(0.15), describeChance(2.107e-3)])
      .toEqual(['zero', 'less than 1 in a million', 'about 1 in 7', 'about 1 in 475']);
  });

  it('stops the game on a wrong return type, a wrong argument or too many calls', async () => {
    const game = await createForsReuseChallenge({ forest, target: TARGET });
    const pair = { message: TARGET, tag: forged().signature };
    expect(game.parseResult(pair)).toEqual({ message: TARGET, signature: forged().signature });
    for (const wrong of [7, null, TARGET, [TARGET, forged().signature], { message: TARGET }, { message: 'text', tag: forged().signature }, { message: TARGET, tag: 'x'.repeat(SIGNATURE_BYTES) }, { ...pair, extra: TARGET }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return two bytes values/);
    }
    for (const length of [0, SIGNATURE_BYTES - 1, SIGNATURE_BYTES + 1]) {
      expect(() => game.parseResult({ message: TARGET, tag: new Uint8Array(length) }))
        .toThrow(new RegExp(`exactly 2,241 bytes: R \\(1 byte\\).*Yours has ${length} bytes`));
    }

    const refusals: [unknown, RegExp][] = [
      ['note 1', /takes one bytes value/],
      [[text('a'), text('b')], /takes one bytes value/],
      [new Uint8Array(0), /1 to 256 bytes, but yours has 0/],
      [new Uint8Array(MESSAGE_LIMIT + 1), /1 to 256 bytes, but yours has 257/],
      [TARGET, /never signs the target message/],
    ];
    for (const [argument, says] of refusals) {
      const fresh = await createForsReuseChallenge({ forest, target: TARGET });
      await expect(fresh.oracles.sign(argument as Uint8Array)).rejects.toThrow(says);
      await expect(fresh.oracles.info(null)).rejects.toThrow(/ended/);
    }
    const longest = await createForsReuseChallenge({ forest, target: TARGET });
    expect((await sign(longest, new Uint8Array(MESSAGE_LIMIT).fill(7))).length).toBe(SIGNATURE_BYTES);
    expect((await sign(longest, Uint8Array.of(7))).length).toBe(SIGNATURE_BYTES);

    const asking = await createForsReuseChallenge({ forest, target: TARGET });
    await expect(asking.oracles.info('target')).rejects.toThrow(/nothing between the parentheses/);

    const busy = await createForsReuseChallenge({ forest, target: TARGET });
    for (let call = 0; call < SIGN_LIMIT; call += 1) await sign(busy, text(`note ${call}`));
    await expect(busy.oracles.sign(text('one more'))).rejects.toThrow(/allows 32 oracle calls, and your program made call number 33 \(oracle.sign\)/);

    const curious = await createForsReuseChallenge({ forest, target: TARGET });
    for (let call = 0; call < INFO_LIMIT; call += 1) await info(curious);
    await expect(curious.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records the coverage and both conditions with the result', async () => {
    const game = await signedGame(fixture.many.signed);
    const outcome = await play(game, forged());
    expect(outcome.won).toBe(true);
    expect(outcome.record).toMatchObject({
      exercise: 'fors-reuse',
      target: fixture.target,
      signatures_requested: 32,
      revealed_leaves_per_tree: fixture.many.revealed,
      working_r_values: fixture.many.working_r.length,
      returned_r: fixture.many.first_r,
      is_target: true,
      verifies: true,
      first_failing_tree: null,
    });
    const chance = fixture.many.revealed.reduce((product, count) => product * count / 16, 1);
    expect((outcome.record as { chance_per_r: number }).chance_per_r).toBeCloseTo(chance, 12);

    // The record of calls shows each signature's R and leaves instead of 2,241 bytes of hex.
    expect(outcome.queries).toHaveLength(32);
    expect(outcome.queries[0]).toEqual({
      method: 'sign',
      input: '"note 0" (6 bytes)',
      output: `R = 0x${fixture.many.signed[0].r}; leaves ${(await leavesFor(parseInt(fixture.many.signed[0].r, 16), text('note 0'))).join(', ')} in trees 0 to 13; 2,241 bytes`,
    });

    const few = await signedGame(fixture.few.signed);
    const lost = await play(few, { message: TARGET, signature: new Uint8Array(SIGNATURE_BYTES) });
    expect(lost.record).toMatchObject({ signatures_requested: 4, revealed_leaves_per_tree: fixture.few.revealed, working_r_values: 0, is_target: true, verifies: false, first_failing_tree: 0 });

    const looking = await createForsReuseChallenge({ forest, target: TARGET, randomizer: () => 0x2a });
    await info(looking);
    await sign(looking, Uint8Array.of(0, 255));
    const looked = await play(looking, forged());
    expect(looked.queries.map(({ method, input }) => `${method}: ${input}`)).toEqual(['info (public): null', 'sign: 00ff (2 bytes)']);
    expect(looked.queries[0].output).toBe(`target: "${fixture.target}"; public_key: ${fixture.public_key}`);
  });
});
