# SPHINCS+ Ledger Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

1. Open `starters/fors_reuse.py` and read it. It already reads signatures and computes which leaf
   each tree selects.
2. Run it. It returns the target with a signature made for another message, so it wins no games yet.

   ```sh
   python3 run_game.py starters/fors_reuse.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The game

FORS is the few-time signature inside SLH-DSA. A FORS key has 14 trees. In this game each tree has
16 leaves (height 4), the reduced size that the lab's FORS tab draws. Every leaf has a secret of
32 bytes. A tree's root is built from its 16 leaves with SHA-256, and the public key is the SHA-256 of
the 14 roots.

To sign a message, the signer picks a randomizer R. In this game R is one byte, so it has 256 values.
The digest SHA-256(R || message), stretched with MGF1-SHA-256 to 7 bytes, is cut into 14 groups of
4 bits. Group i selects one leaf in tree i. The signature is R followed by, for each tree, the secret
of the selected leaf and the 4 sibling hashes that lead from that leaf to the root: 1 + 14 x 160 =
2,241 bytes. To verify, you recompute the selected leaves from R and the message, climb from each
secret to a root, and compare the hash of the 14 roots with the public key.

Every game makes a new key and a new target message. Your program receives `oracle` with two methods:

| Method | What it does | Limit |
| --- | --- | --- |
| `oracle.info()` | returns `{"target": bytes, "public_key": bytes}` | free, at most 8 calls |
| `oracle.sign(message)` | signs one message of 1 to 256 bytes with a fresh random R and returns the 2,241-byte signature | at most 32 calls; never the target |

`forge(oracle)` must return `(message, signature)`, two bytes values. You win a game when the message
is the target and the signature verifies under the game's public key. A wrong return type, a signature
that is not exactly 2,241 bytes, a 33rd call to `oracle.sign`, a call with the wrong argument or a
request to sign the target stops the game as an error. An error never counts as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games. After each game it also says how many leaves your signatures
revealed and how many of the 256 values of R would have worked, so you can compare your measured
success rate with the chance that you calculate.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the FORS key, the signer, the verifier and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This FORS key is a small teaching model with a one-byte R. Real SLH-DSA uses trees of 64 to 16,384
leaves, an R of 16 to 32 bytes, and a different FORS key for almost every signature.
