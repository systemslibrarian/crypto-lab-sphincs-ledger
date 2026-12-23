import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import forsReuseSolution from '../python/solutions/fors_reuse.py?raw';
import forsReuseStarter from '../python/starters/fors_reuse.py?raw';
import {
  INFO_LIMIT,
  LEAVES,
  MESSAGE_LIMIT,
  R_VALUES,
  SIGNATURE_BYTES,
  SIGN_LIMIT,
  TREES,
  createForsReuseChallenge,
  type Forgery,
} from './challenge/fors-reuse.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return {}; }';

const SIZE = SIGNATURE_BYTES.toLocaleString('en-US');

const API_HINT =
  `def forge(oracle) -> tuple[bytes, bytes]. oracle.info() returns a dictionary with "target", the message to forge, and "public_key", 32 bytes. oracle.sign(message) signs 1 to ${MESSAGE_LIMIT} bytes, never the target, and returns a ${SIZE}-byte signature. Return target, signature.`;

const FORGERY_SUCCESS = `Success is the share of fresh games you won. A game counts as won only when the message you return is the target and your signature on it verifies under that game's public key. The result is about this lab's teaching FORS key with ${TREES} trees of ${LEAVES} leaves and a one-byte R. It says nothing about the real SLH-DSA parameter sets.`;

export const forsReuse: StudentExercise<Forgery> = {
  id: 'fors-reuse',
  label: 'Forge with a reused FORS key',
  description:
    `Each signature reveals one secret leaf in each of the ${TREES} trees. After enough signatures, some values of R make the target select only leaves that are already revealed.`,
  inputHint:
    `Return the target and a ${SIZE}-byte signature: R (1 byte), then for each of the ${TREES} trees the secret of the selected leaf (32 bytes) and its 4 sibling hashes (32 bytes each, the lowest first).`,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      `A FORS key in this lab's teaching model: ${TREES} trees, as in SLH-DSA-SHA2-128s, each with ${LEAVES} leaves, the size that the FORS tab draws. Every leaf has a secret, and the public key is the SHA-256 of the ${TREES} roots. To sign, the signer picks a randomizer R. A hash of R and the message is cut into ${TREES} groups of 4 bits, and each group selects one leaf. The signature shows the secret of each selected leaf and the path from it to its root.`,
    game:
      `You receive the target message and the public key. Ask the signer to sign other messages, then return a signature on the target that verifies. In your signature you choose R yourself. In this game R is only one byte, so you can try all ${R_VALUES} values of R for the target.`,
    budget: `Up to ${SIGN_LIMIT} signatures per game with oracle.sign. Reading the target and the public key is free, up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      `Before you run anything: after N signatures, what share of the ${LEAVES} leaves in one tree is revealed? What is the chance that one value of R selects revealed leaves in all ${TREES} trees? How many of the ${R_VALUES} values of R do you expect to work after 4, 16 and 32 signatures?`,
    notes: [`The signer picks a fresh random R for every signature, so you cannot choose which leaves it reveals. You choose only how many signatures you ask for and which R your forgery uses.`],
    links: [{ href: 'https://doi.org/10.6028/NIST.FIPS.205', label: 'FIPS 205, the SLH-DSA standard, which defines FORS' }],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: forsReuseStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: forsReuseSolution,
    title: 'Collect revealed leaves, then try every R',
    prediction:
      'After 32 signatures about 87% of the leaves in each tree are revealed: 1 − (15/16)^32 = 0.873. One value of R then works with a chance of about 0.873^14 = 0.15, so about 38 of the 256 values work. A game is then lost only when none of the 256 values works, about once in 100 million games. After 4 signatures the chance for one value of R is about 1 in a billion, and no game is won.',
    explanation:
      'Every signature shows one leaf secret per tree together with its path, and that part is valid wherever a later digest selects the same leaf. After 32 signatures most leaves are known. The program tries the 256 values of R until the target selects only known leaves, then copies those 14 parts into a new signature, which the verifier cannot tell from a real one. In real SLH-DSA a forger may try as many values of R as they like, but each try has a tiny chance: the trees have 64 to 16,384 leaves, and the digest also chooses which of at least 2^63 FORS keys signs, so each FORS key signs only a few messages.',
  },
  createGame: () => createForsReuseChallenge(),
};

export function mountSphincsLedgerChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [forsReuse],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Sign the one message that the signer refuses to sign, using leaf secrets that its other signatures revealed.',
    intro:
      'The FORS and Collision Tolerance tabs showed that every FORS signature reveals one secret leaf in each tree, and that more signatures reveal more leaves. Now you use those leaves. Your program asks the signer for signatures, then looks for a value of the randomizer R that makes every tree select a leaf that is already revealed. You then compare how often this works with the chance you calculate.',
    rules:
      `Every game makes a new FORS key with ${TREES} trees of ${LEAVES} leaves and a new target message. The signer signs up to ${SIGN_LIMIT} messages of your choice, each with a fresh random one-byte R, but it never signs the target. You win a game when your signature on the target verifies under that game's public key. An exception, a wrong return type, a signature that is not ${SIZE} bytes, a wrong argument, a request to sign the target, a call to oracle.sign after the first ${SIGN_LIMIT} or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and a new target. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls your program made and how the game judged its answer. Leaf secrets that no signature revealed are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict how many of the 256 values of R work after 4, 16 and 32 signatures.',
        'Run the starter. Explain why a signature made for another message does not verify for the target.',
        'Write the attack with 32 signatures and measure its success rate.',
        'Change the number of signatures to 16 and run 20 games. Compare the measured success rate with 1 − (1 − p)^256, where p is your chance for one value of R.',
        'Explain in two sentences why real SLH-DSA does not let one FORS key sign many messages.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to steps 1, 4 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'sphincs-ledger-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'sphincs-ledger-challenge.json',
    onMount: (mounted) => {
      const download = mounted.querySelector('#student-python-kit');
      if (!download) return;
      const notice = document.createElement('p');
      notice.id = 'student-native-kit-notice';
      notice.className = 'field-hint';
      notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.';
      download.before(notice);
      mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
        const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? [];
        link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '));
      });
    },
  });
}
