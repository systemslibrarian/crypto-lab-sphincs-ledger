/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/fors-reuse.ts';
export const testFile = 'src/__tests__/fors-reuse.test.ts';

const contract = 'pins the toy sizes, the limits and what info() discloses';
const fixture = "reproduces the independent fixture with the lab's FORS functions";
const newGame = 'draws a new key, a new target and a new R for every signature';
const conditions = 'needs the target message and a verifying signature, each on its own';
const explain = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong return type, a wrong argument or too many calls';
const record = 'records the coverage and both conditions with the result';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'any message counts as the target', owner: conditions,
    before: 'const isTarget = sameBytes(answer.message, target);',
    after: 'const isTarget = true;' },
  { name: 'the public key is not compared', owner: conditions,
    before: 'const verifies = sameBytes(await sha256(concatBytes(...roots)), forest.publicKey);',
    after: 'const verifies = true;' },
  { name: 'the target is dropped from the win', owner: conditions,
    before: 'won: isTarget && check.verifies',
    after: 'won: check.verifies' },
  { name: 'verification is dropped from the win', owner: conditions,
    before: 'won: isTarget && check.verifies',
    after: 'won: isTarget' },
  { name: 'the verifier reads R from the wrong byte', owner: fixture,
    before: 'const randomizer = signature[0];',
    after: 'const randomizer = signature[1];' },
  { name: 'every tree climbs from the leaf that tree 0 selects', owner: fixture,
    before: 'bytesToHex(await sha256(secret)), leaves[tree],',
    after: 'bytesToHex(await sha256(secret)), leaves[0],' },
  { name: 'the last failing tree is named instead of the first', owner: explain,
    before: 'if (!climb.valid && badTree === null) badTree = tree;',
    after: 'if (!climb.valid) badTree = tree;' },
  { name: 'a leaf is taken without hashing its secret', owner: fixture,
    before: 'bytesToHex(await sha256(secret))',
    after: 'bytesToHex(secret)' },

  // The toy sizes and the limits.
  { name: 'fewer trees than the card says', owner: contract,
    before: 'export const TREES = 14;',
    after: 'export const TREES = 13;' },
  { name: 'lower trees than the card says', owner: contract,
    before: 'export const HEIGHT = 4;',
    after: 'export const HEIGHT = 3;' },
  { name: 'R has two bytes', owner: contract,
    before: 'export const R_BYTES = 1;',
    after: 'export const R_BYTES = 2;' },
  { name: 'more values of R than one byte holds', owner: contract,
    before: 'export const R_VALUES = 256;',
    after: 'export const R_VALUES = 512;' },
  { name: 'one more signature than the page says', owner: contract,
    before: 'export const SIGN_LIMIT = 32;',
    after: 'export const SIGN_LIMIT = 33;' },
  { name: 'the signing limit is not enforced', owner: errors,
    before: 'budget: SIGN_LIMIT,',
    after: 'budget: SIGN_LIMIT + 1,' },
  { name: 'more free info calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the info limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'longer messages than the page says', owner: contract,
    before: 'export const MESSAGE_LIMIT = 256;',
    after: 'export const MESSAGE_LIMIT = 257;' },
  { name: 'the signer takes a message that is too long', owner: errors,
    before: 'raw.length > MESSAGE_LIMIT',
    after: 'raw.length > MESSAGE_LIMIT + 1' },
  { name: 'the signer takes an empty message', owner: errors,
    before: 'raw.length < 1',
    after: 'raw.length < 0' },
  { name: 'the signer signs the target', owner: errors,
    before: 'if (sameBytes(raw, target)) {',
    after: 'if (false && sameBytes(raw, target)) {' },
  { name: 'the signer takes text', owner: errors,
    before: "if (!(raw instanceof Uint8Array)) {\n    throw new Error('oracle.sign(message)",
    after: "if (typeof raw !== 'string' && !(raw instanceof Uint8Array)) {\n    throw new Error('oracle.sign(message)" },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },

  // How the answer is read.
  { name: 'a signature of the wrong length is read', owner: errors,
    before: 'if (pair.tag.length !== SIGNATURE_BYTES) {',
    after: 'if (pair.tag.length > SIGNATURE_BYTES) {' },
  { name: 'the message may be text', owner: errors,
    before: '!(pair.message instanceof Uint8Array)',
    after: 'false' },
  { name: 'the signature may be text', owner: errors,
    before: '!(pair.tag instanceof Uint8Array)',
    after: 'false' },
  { name: 'an extra item in the answer is ignored', owner: errors,
    before: 'Object.keys(pair).length !== 2 || ',
    after: '' },

  // What info() discloses.
  { name: 'info() hands out a root instead of the public key', owner: contract,
    before: 'public_key: forest.publicKey.slice() };',
    after: 'public_key: forest.roots[0].slice() };' },
  { name: 'info() also discloses a leaf secret', owner: contract,
    before: 'return { target: target.slice(), public_key: forest.publicKey.slice() };',
    after: 'return { target: target.slice(), public_key: forest.publicKey.slice(), secret: forest.openings[0][0].slice() };' },
  { name: 'info() withholds the target', owner: contract,
    before: 'return { target: target.slice(),',
    after: 'return { target: new Uint8Array(0),' },

  // What every game draws afresh.
  { name: 'every game has the same key', owner: newGame,
    before: 'options.forest ?? await buildForest(randomBytes(32))',
    after: 'options.forest ?? await buildForest(new Uint8Array(32))' },
  { name: 'every game has the same target', owner: newGame,
    before: 'const entry = Array.from(randomBytes(4),',
    after: 'const entry = Array.from(new Uint8Array(4),' },
  { name: 'the signer always uses the same R', owner: newGame,
    before: 'options.randomizer ?? (() => randomBytes(R_BYTES)[0])',
    after: 'options.randomizer ?? (() => 7)' },

  // The signer and the bookkeeping behind the explanations.
  { name: 'the signer reveals the neighbouring leaf', owner: fixture,
    before: 'forest.openings[tree][leaf])',
    after: 'forest.openings[tree][leaf ^ 1])' },
  { name: 'a revealed leaf counts in any tree', owner: fixture,
    before: 'leaves.every((leaf, tree) => revealed[tree].has(leaf))',
    after: 'leaves.every((leaf) => revealed.some((set) => set.has(leaf)))' },
  { name: 'revealed leaves are not tracked', owner: record,
    before: 'leaves.forEach((leaf, tree) => revealed[tree].add(leaf));',
    after: '' },
  { name: 'signatures are not counted', owner: record,
    before: 'signatures += 1;',
    after: '' },
  { name: 'the chance for one R skips a tree', owner: record,
    before: 'counts.reduce((product, count) => product * (count / LEAVES), 1)',
    after: 'counts.slice(1).reduce((product, count) => product * (count / LEAVES), 1)' },
  { name: 'a failing leaf is always called unrevealed', owner: explain,
    before: 'const seen = revealed[tree].has(leaf)',
    after: 'const seen = false' },
];
