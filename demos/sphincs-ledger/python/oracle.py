"""The SPHINCS+ Ledger game: forge a FORS signature by reusing leaves that other signatures revealed.

Every game makes a new FORS key with 14 trees of 16 leaves and a new target message. The signer signs
up to 32 messages of your choice, but never the target. Each signature reveals one secret leaf in
every tree. Your job is to return a signature on the target that verifies under the game's public key.

This file is a separate Python version of the lab's teaching FORS model (src/crypto/fors.ts) and of
the game on the page. It uses only the Python standard library.
"""

import hashlib
import secrets
from collections import namedtuple

EXERCISES = ("fors-reuse",)

TREES = 14  # k: the number of FORS trees in SLH-DSA-SHA2-128s
HEIGHT = 4  # a: the reduced height that the FORS tab draws
LEAVES = 2**HEIGHT  # t = 16 leaves per tree
NODE_BYTES = 32  # every secret and every node is one SHA-256 output
R_BYTES = 1  # the randomizer R is one byte, so there are 256 values of R for one message
R_VALUES = 256
OPENING_BYTES = NODE_BYTES * (1 + HEIGHT)  # one tree: the secret and 4 sibling hashes
SIGNATURE_BYTES = R_BYTES + TREES * OPENING_BYTES  # 2,241
SIGN_LIMIT = 32
INFO_LIMIT = 8
MESSAGE_LIMIT = 256
BYTES_LIMIT = 16_384  # the page sends at most this many bytes in one value

Forest = namedtuple("Forest", "public_key roots openings")
Check = namedtuple("Check", "verifies randomizer leaves bad_tree")
Evaluation = namedtuple("Evaluation", "is_target verifies won randomizer leaves bad_tree")
Coverage = namedtuple("Coverage", "signatures revealed chance_per_r working_r")
Result = namedtuple("Result", "won title detail record")


def sha256(data):
    return hashlib.sha256(data).digest()


def build_forest(seed):
    """All 224 leaf secrets, the 14 roots and the public key of the FORS key made from this seed."""
    openings, roots = [], []
    for tree in range(TREES):
        secret_list = [sha256(seed + tree.to_bytes(4, "big") + leaf.to_bytes(4, "big")) for leaf in range(LEAVES)]
        levels = [[sha256(secret) for secret in secret_list]]
        while len(levels[-1]) > 1:
            below = levels[-1]
            levels.append([sha256(below[i] + below[i + 1]) for i in range(0, len(below), 2)])
        roots.append(levels[-1][0])
        row = []
        for leaf in range(LEAVES):
            path = [levels[height][(leaf >> height) ^ 1] for height in range(HEIGHT)]
            row.append(secret_list[leaf] + b"".join(path))
        openings.append(row)
    return Forest(sha256(b"".join(roots)), roots, openings)


def mgf1_sha256(seed, length):
    out, counter = b"", 0
    while len(out) < length:
        out += sha256(seed + counter.to_bytes(4, "big"))
        counter += 1
    return out[:length]


def leaves_for(randomizer, message):
    """The leaf index that each tree selects: SHA-256(R || message), MGF1, then 4-bit groups (base_2b)."""
    md = mgf1_sha256(sha256(bytes([randomizer]) + message), (TREES * HEIGHT + 7) // 8)
    bits, width = int.from_bytes(md, "big"), len(md) * 8
    return [(bits >> (width - HEIGHT * (tree + 1))) & (LEAVES - 1) for tree in range(TREES)]


def sign_message(forest, message, randomizer):
    leaves = leaves_for(randomizer, message)
    return bytes([randomizer]) + b"".join(forest.openings[tree][leaf] for tree, leaf in enumerate(leaves)), leaves


def check_signature(message, signature, forest):
    """Climb every tree from its secret, then hash the 14 roots into the public key."""
    randomizer = signature[0]
    leaves = leaves_for(randomizer, message)
    roots, bad_tree = [], None
    for tree, leaf in enumerate(leaves):
        start = R_BYTES + tree * OPENING_BYTES
        node = sha256(signature[start:start + NODE_BYTES])
        for height in range(HEIGHT):
            sibling = signature[start + NODE_BYTES * (height + 1):start + NODE_BYTES * (height + 2)]
            node = sha256(sibling + node) if (leaf >> height) & 1 else sha256(node + sibling)
        if node != forest.roots[tree] and bad_tree is None:
            bad_tree = tree
        roots.append(node)
    return Check(sha256(b"".join(roots)) == forest.public_key, randomizer, leaves, bad_tree)


def evaluate(message, signature, target, forest):
    """Judge one answer and state each win condition separately."""
    is_target = message == target
    check = check_signature(message, signature, forest)
    return Evaluation(is_target, check.verifies, is_target and check.verifies, check.randomizer, check.leaves, check.bad_tree)


def measure_coverage(target, revealed, signatures):
    counts = [len(leaves) for leaves in revealed]
    working = [value for value in range(R_VALUES)
               if all(leaf in revealed[tree] for tree, leaf in enumerate(leaves_for(value, target)))]
    chance = 1.0
    for count in counts:
        chance *= count / LEAVES
    return Coverage(signatures, counts, chance, working)


def describe_chance(chance):
    if chance <= 0:
        return "zero"
    if chance < 1e-6:
        return "less than 1 in a million"
    return f"about 1 in {round(1 / chance):,}"


def describe_coverage(coverage):
    average = sum(coverage.revealed) / len(coverage.revealed)
    noun = "signature" if coverage.signatures == 1 else "signatures"
    asked = f"Your {coverage.signatures} {noun} revealed on average {average:.1f} of the {LEAVES} leaves in each tree"
    if coverage.working_r:
        worked = f"{len(coverage.working_r)} of the {R_VALUES} values of R would have worked in this game."
    else:
        worked = f"None of the {R_VALUES} values of R would have worked in this game."
    return f"{asked}, so one value of R had a chance of {describe_chance(coverage.chance_per_r)}. {worked}"


def explain(result, coverage, revealed):
    """Name the first condition that failed, in the same words as the page."""
    r = f"0x{result.randomizer:02x}"
    if result.won:
        return ("Forged signature accepted",
                f"With R = {r}, all {TREES} trees select leaves that the signer had already revealed, so your signature "
                f"on the target verifies under this game's public key. {describe_coverage(coverage)}")
    if not result.is_target:
        if result.verifies:
            return ("Not the target message",
                    "Your signature is valid, but for a different message. A message that the signer signed is not a "
                    "forgery. Return the target from oracle.info() with a signature on it.")
        return ("Not the target message",
                "Return the target from oracle.info() with a signature on it. Your signature does not verify for the "
                "message you returned either.")
    if result.bad_tree is None:
        return ("The signature does not verify",
                f"The {TREES} roots do not combine to this game's public key. {describe_coverage(coverage)}")
    tree = result.bad_tree
    leaf = result.leaves[tree]
    if leaf in revealed[tree]:
        seen = "One of your signatures revealed that leaf, so check how you copied its secret and path."
    else:
        seen = "None of your signatures revealed that leaf."
    return ("The signature does not verify",
            f"With R = {r}, tree {tree} selects leaf {leaf}, and the secret and path you sent for tree {tree} do not "
            f"lead to its root. {seen} {describe_coverage(coverage)}")


def read_forgery(answer):
    """The same rules as the page: two bytes values, and a signature of exactly 2,241 bytes."""
    if isinstance(answer, tuple) and len(answer) == 2:
        if not all(isinstance(value, bytes) for value in answer):
            raise TypeError("forge(oracle) must return tuple[bytes, bytes]: (message, tag).")
        answer = {"message": answer[0], "tag": answer[1]}
    if (not isinstance(answer, dict) or set(answer) != {"message", "tag"}
            or not isinstance(answer["message"], bytes) or not isinstance(answer["tag"], bytes)):
        raise TypeError("forge(oracle) must return two bytes values, the message and its signature: return target, signature")
    message, signature = answer["message"], answer["tag"]
    if len(message) > BYTES_LIMIT or len(signature) > BYTES_LIMIT:
        raise ValueError(f"A bytes value may have at most {BYTES_LIMIT:,} bytes, as on the page.")
    if len(signature) != SIGNATURE_BYTES:
        raise ValueError(
            f"The signature must be exactly {SIGNATURE_BYTES:,} bytes: R (1 byte), then for each of the {TREES} trees "
            f"one secret (32 bytes) and {HEIGHT} sibling hashes (32 bytes each). Yours has {len(signature)} bytes.")
    return message, signature


def _one_argument(arguments):
    """The page receives one argument as itself and several as a list."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, forest=None, target=None, randomizer=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._forest = forest or build_forest(secrets.token_bytes(32))
        self._target = target or f"Transfer 99 tokens to Eve (entry {secrets.token_hex(4)})".encode()
        self._randomizer = randomizer or (lambda: secrets.randbelow(R_VALUES))
        self._revealed = [set() for _ in range(TREES)]
        self._signatures = 0
        self._sign_calls = 0
        self._info_calls = 0
        self._over = False

    def _open(self):
        if self._over:
            raise RuntimeError("This game has ended. Start a fresh game.")

    def info(self, *arguments):
        """The public facts: {"target": the message to forge, "public_key": the 32-byte FORS public key}."""
        self._open()
        try:
            self._info_calls += 1
            if self._info_calls > INFO_LIMIT:
                raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
            argument = _one_argument(arguments)
            # The page sends an empty tuple as an empty list, so both mean "nothing".
            if not (argument is None or (isinstance(argument, (list, tuple)) and len(argument) == 0)):
                raise ValueError("Call oracle.info() with nothing between the parentheses.")
            return {"target": self._target, "public_key": self._forest.public_key}
        except Exception:
            self._over = True
            raise

    def sign(self, *arguments):
        """Sign one message of 1 to 256 bytes (never the target). Returns R and one opening per tree."""
        self._open()
        try:
            self._sign_calls += 1
            if self._sign_calls > SIGN_LIMIT:
                raise RuntimeError(
                    f"Over budget: this game allows {SIGN_LIMIT} oracle calls, and your program made call number "
                    f"{self._sign_calls} (oracle.sign). The game ends as an error, never a win.")
            message = _one_argument(arguments)
            if not isinstance(message, bytes):
                raise TypeError('oracle.sign(message) takes one bytes value, for example oracle.sign(b"note 1").')
            if not 1 <= len(message) <= MESSAGE_LIMIT:
                raise ValueError(f"oracle.sign: a message has 1 to {MESSAGE_LIMIT} bytes, but yours has {len(message)}.")
            if message == self._target:
                raise ValueError("The signer never signs the target message. Sign other messages, then build the signature on the target yourself.")
            signature, leaves = sign_message(self._forest, message, self._randomizer())
            for tree, leaf in enumerate(leaves):
                self._revealed[tree].add(leaf)
            self._signatures += 1
            return signature
        except Exception:
            self._over = True
            raise

    def finish(self, answer):
        self._open()
        self._over = True
        message, signature = read_forgery(answer)
        result = evaluate(message, signature, self._target, self._forest)
        coverage = measure_coverage(self._target, self._revealed, self._signatures)
        title, detail = explain(result, coverage, self._revealed)
        record = {
            "exercise": "fors-reuse",
            "target": self._target.decode(),
            "signatures_requested": self._signatures,
            "revealed_leaves_per_tree": coverage.revealed,
            "chance_per_r": coverage.chance_per_r,
            "working_r_values": len(coverage.working_r),
            "returned_r": result.randomizer,
            "is_target": result.is_target,
            "verifies": result.verifies,
            "first_failing_tree": result.bad_tree,
        }
        return Result(result.won, title, detail, record)


def create_game(exercise):
    return Game(exercise)
