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
    print("target:", target)

    message = b"note 0"
    signature = oracle.sign(message)  # you may ask for up to 32 signatures
    r, parts = split_signature(signature)
    print("R =", r.hex(), "selected leaves:", leaves_for(r, message))

    # TODO: return a signature on the target that verifies.
    # Each signature shows you one secret leaf per tree. Which leaves does the
    # target select for a given R, and how many values of R can you try?
    # For now this returns the target with a signature made for another message.
    return target, signature
