import hashlib

TREES = 14        # k: FORS trees in this key
HEIGHT = 4        # a: each tree has 2**4 = 16 leaves
NODE = 32         # bytes in one secret and in one hash
PART = NODE * (1 + HEIGHT)  # one tree's part of a signature: 160 bytes


def leaves_for(r: bytes, message: bytes) -> list[int]:
    """The leaf that each tree selects for this R and message (the lab's teaching digest)."""
    seed = hashlib.sha256(r + message).digest()
    md = hashlib.sha256(seed + bytes(4)).digest()[:7]  # MGF1-SHA-256: 7 bytes = 14 groups of 4 bits
    return [md[i // 2] >> 4 if i % 2 == 0 else md[i // 2] & 0x0F for i in range(TREES)]


def split_signature(signature: bytes) -> tuple[bytes, list[bytes]]:
    """R (1 byte), then one 160-byte part per tree: the secret, then 4 sibling hashes from the bottom up."""
    r, rest = signature[:1], signature[1:]
    return r, [rest[tree * PART:(tree + 1) * PART] for tree in range(TREES)]


def join_signature(r: bytes, parts: list[bytes]) -> bytes:
    """The inverse of split_signature: 1 + 14 * 160 = 2241 bytes."""
    return r + b"".join(parts)


def forge(oracle) -> tuple[bytes, bytes]:
    target = oracle.info()["target"]

    # 1. Collect signatures. Each one reveals one leaf per tree, with the secret and
    #    the path that proves it. A revealed part is valid wherever that leaf is selected.
    known = [{} for _ in range(TREES)]  # known[tree][leaf] = that tree's 160-byte part
    for i in range(32):
        message = b"note %d" % i
        r, parts = split_signature(oracle.sign(message))
        for tree, leaf in enumerate(leaves_for(r, message)):
            known[tree][leaf] = parts[tree]

    # 2. The forger chooses R, so try all 256 values. With R fixed, the target selects
    #    one leaf per tree. When every selected leaf is known, the signature is complete.
    for value in range(256):
        r = bytes([value])
        leaves = leaves_for(r, target)
        if all(leaf in known[tree] for tree, leaf in enumerate(leaves)):
            return target, join_signature(r, [known[tree][leaf] for tree, leaf in enumerate(leaves)])

    # 3. No value of R works with these signatures, so this signature cannot verify.
    return target, bytes(1 + TREES * PART)
