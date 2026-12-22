"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "fors-reuse.json").read_text(encoding="utf-8"))
FOREST = oracle.build_forest(bytes.fromhex(FIXTURE["seed"]))
TARGET = FIXTURE["target"].encode()
FORGED = bytes.fromhex(FIXTURE["many"]["forged_signature"])


def replay(signed):
    """A fixture game in which the signer used the fixture's R values, in order."""
    values = iter(int(entry["r"], 16) for entry in signed)
    return oracle.Game("fors-reuse", FOREST, TARGET, lambda: next(values))


def signed_game(signed):
    game = replay(signed)
    for entry in signed:
        game.sign(entry["message"].encode())
    return game


def revealed_by(signed):
    revealed = [set() for _ in range(oracle.TREES)]
    for entry in signed:
        for tree, leaf in enumerate(oracle.leaves_for(int(entry["r"], 16), entry["message"].encode())):
            revealed[tree].add(leaf)
    return revealed


class FixtureTests(unittest.TestCase):
    def test_the_independent_fixture_is_reproduced(self):
        self.assertEqual(hashlib.sha256(b"abc").hexdigest(), FIXTURE["sha256_abc"])
        self.assertEqual(
            [FIXTURE[name] for name in ("k", "a", "t", "r_bytes", "signature_bytes")],
            [oracle.TREES, oracle.HEIGHT, oracle.LEAVES, oracle.R_BYTES, oracle.SIGNATURE_BYTES],
        )
        self.assertEqual([root.hex() for root in FOREST.roots], FIXTURE["roots"])
        self.assertEqual(FOREST.public_key.hex(), FIXTURE["public_key"])
        self.assertEqual(FOREST.openings[3][9][:32].hex(), FIXTURE["secret_3_9"])
        for example in FIXTURE["indices"]:
            self.assertEqual(oracle.leaves_for(int(example["r"], 16), example["message"].encode()), example["indices"])
        signature, _ = oracle.sign_message(FOREST, FIXTURE["signature"]["message"].encode(), int(FIXTURE["signature"]["r"], 16))
        self.assertEqual(signature.hex(), FIXTURE["signature"]["signature"])

    def test_thirty_two_signatures_cover_the_target_and_four_do_not(self):
        for name in ("many", "few"):
            scenario = FIXTURE[name]
            coverage = oracle.measure_coverage(TARGET, revealed_by(scenario["signed"]), len(scenario["signed"]))
            self.assertEqual(coverage.revealed, scenario["revealed"], name)
            self.assertEqual(coverage.working_r, scenario["working_r"], name)
        result = oracle.evaluate(TARGET, FORGED, TARGET, FOREST)
        self.assertEqual((result.is_target, result.verifies, result.won, result.randomizer, result.bad_tree),
                         (True, True, True, FIXTURE["many"]["first_r"], None))


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        genuine, _ = oracle.sign_message(FOREST, b"note 0", 0x2A)

        def conditions(message, signature):
            result = oracle.evaluate(message, signature, TARGET, FOREST)
            return result.is_target, result.verifies, result.won

        self.assertEqual(conditions(TARGET, FORGED), (True, True, True))
        self.assertEqual(conditions(b"note 0", genuine), (False, True, False))
        self.assertEqual(conditions(TARGET, genuine), (True, False, False))
        broken = bytearray(FORGED)
        broken[oracle.R_BYTES + 5 * oracle.OPENING_BYTES] ^= 1
        self.assertEqual(conditions(TARGET, bytes(broken)), (True, False, False))
        self.assertEqual(oracle.check_signature(TARGET, bytes(broken), FOREST).bad_tree, 5)

    def test_titles_and_explanations_match_the_page(self):
        won = signed_game(FIXTURE["many"]["signed"]).finish((TARGET, FORGED))
        self.assertTrue(won.won)
        self.assertEqual(won.title, "Forged signature accepted")
        self.assertIn("Your 32 signatures revealed on average 14.1 of the 16 leaves in each tree", won.detail)
        self.assertIn("52 of the 256 values of R would have worked in this game.", won.detail)
        genuine, _ = oracle.sign_message(FOREST, b"note 0", 0x2A)
        other = signed_game(FIXTURE["many"]["signed"]).finish((b"note 0", genuine))
        self.assertEqual((other.won, other.title), (False, "Not the target message"))
        self.assertIn("valid, but for a different message", other.detail)
        lost = signed_game(FIXTURE["few"]["signed"]).finish((TARGET, bytes(oracle.SIGNATURE_BYTES)))
        self.assertEqual((lost.won, lost.title), (False, "The signature does not verify"))
        self.assertIn("With R = 0x00, tree 0 selects leaf 0,", lost.detail)
        self.assertIn("None of the 256 values of R would have worked in this game.", lost.detail)
        self.assertIn("None of your signatures revealed that leaf.", lost.detail)
        broken = bytearray(FORGED)
        broken[oracle.R_BYTES + 5 * oracle.OPENING_BYTES] ^= 1
        copied = signed_game(FIXTURE["many"]["signed"]).finish((TARGET, bytes(broken)))
        self.assertIn("tree 5 selects leaf 2, and the secret and path you sent for tree 5 do not lead to its root. "
                      "One of your signatures revealed that leaf", copied.detail)
        self.assertIn("so one value of R had a chance of about 1 in 6.", won.detail)
        self.assertEqual(
            [oracle.describe_chance(c) for c in (0, 3e-9, 0.15, 2.107e-3)],
            ["zero", "less than 1 in a million", "about 1 in 7", "about 1 in 475"],
        )

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        first, second = oracle.create_game("fors-reuse"), oracle.create_game("fors-reuse")
        facts = first.info()
        self.assertEqual(set(facts), {"target", "public_key"})
        self.assertEqual(len(facts["public_key"]), 32)
        self.assertRegex(facts["target"].decode(), r"^Transfer 99 tokens to Eve \(entry [0-9a-f]{8}\)$")
        self.assertNotEqual(facts["public_key"], second.info()["public_key"])
        self.assertNotEqual(facts["target"], second.info()["target"])
        self.assertNotEqual(facts["public_key"].hex(), FIXTURE["public_key"])
        randomizers = {first.sign(b"same message")[0] for _ in range(oracle.SIGN_LIMIT)}
        self.assertGreater(len(randomizers), 8)

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        for wrong in (None, 7, TARGET, [TARGET, FORGED], {"message": TARGET}, {"message": "text", "tag": FORGED},
                      {"message": TARGET, "tag": "x" * oracle.SIGNATURE_BYTES}, {"message": TARGET, "tag": FORGED, "extra": TARGET}):
            with self.assertRaisesRegex(TypeError, "must return two bytes values"):
                replay([]).finish(wrong)
        with self.assertRaisesRegex(TypeError, r"tuple\[bytes, bytes\]"):
            replay([]).finish(("text", FORGED))
        for length in (0, oracle.SIGNATURE_BYTES - 1, oracle.SIGNATURE_BYTES + 1):
            with self.assertRaisesRegex(ValueError, rf"exactly 2,241 bytes: R \(1 byte\).*Yours has {length} bytes"):
                replay([]).finish((TARGET, bytes(length)))
        self.assertTrue(replay([]).finish({"message": TARGET, "tag": FORGED}).won)

        refusals = (
            (("note 1",), "takes one bytes value"),
            ((b"a", b"b"), "takes one bytes value"),
            ((b"",), "1 to 256 bytes, but yours has 0"),
            ((bytes(oracle.MESSAGE_LIMIT + 1),), "1 to 256 bytes, but yours has 257"),
            ((TARGET,), "never signs the target message"),
        )
        for arguments, says in refusals:
            game = replay([])
            with self.assertRaisesRegex(Exception, says):
                game.sign(*arguments)
            with self.assertRaisesRegex(RuntimeError, "ended"):
                game.info()
        longest = oracle.Game("fors-reuse", FOREST, TARGET)
        self.assertEqual(len(longest.sign(bytes(oracle.MESSAGE_LIMIT))), oracle.SIGNATURE_BYTES)
        self.assertEqual(len(longest.sign(b"x")), oracle.SIGNATURE_BYTES)
        # The page sends () as an empty list, so it accepts info(()) as well.
        for empty in ((), (None,), ([],), ((),)):
            self.assertEqual(set(oracle.Game("fors-reuse", FOREST, TARGET).info(*empty)), {"target", "public_key"})
        for wrong in (("target",), (0,), ([None],), (None, None)):
            asking = oracle.Game("fors-reuse", FOREST, TARGET)
            with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
                asking.info(*wrong)
            with self.assertRaisesRegex(RuntimeError, "ended"):
                asking.info()

        busy = oracle.Game("fors-reuse", FOREST, TARGET)
        for call in range(oracle.SIGN_LIMIT):
            busy.sign(b"note %d" % call)
        with self.assertRaisesRegex(RuntimeError, r"allows 32 oracle calls, and your program made call number 33 \(oracle.sign\)"):
            busy.sign(b"one more")
        curious = oracle.Game("fors-reuse", FOREST, TARGET)
        for _ in range(oracle.INFO_LIMIT):
            curious.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            curious.info()

    def test_the_record_holds_the_coverage_and_both_conditions(self):
        record = signed_game(FIXTURE["many"]["signed"]).finish((TARGET, FORGED)).record
        self.assertEqual(
            {key: record[key] for key in ("exercise", "target", "signatures_requested", "revealed_leaves_per_tree",
                                          "working_r_values", "returned_r", "is_target", "verifies", "first_failing_tree")},
            {"exercise": "fors-reuse", "target": FIXTURE["target"], "signatures_requested": 32,
             "revealed_leaves_per_tree": FIXTURE["many"]["revealed"], "working_r_values": len(FIXTURE["many"]["working_r"]),
             "returned_r": FIXTURE["many"]["first_r"], "is_target": True, "verifies": True, "first_failing_tree": None},
        )
        chance = 1.0
        for count in FIXTURE["many"]["revealed"]:
            chance *= count / 16
        self.assertAlmostEqual(record["chance_per_r"], chance, places=12)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_the_control_and_starter_do_not(self):
        source = (ROOT / "solutions" / "fors_reuse.py").read_text(encoding="utf-8")
        control = source.replace("for i in range(32):", "for i in range(4):")
        self.assertNotEqual(control, source)
        start = run_game.load_program(ROOT / "solutions" / "fors_reuse.py")
        for _ in range(3):
            self.assertTrue(run_game.play(start(), "fors-reuse").won)
        namespace = {}
        exec(compile(control, "control.py", "exec"), namespace)
        for _ in range(3):
            result = run_game.play(namespace["forge"], "fors-reuse")
            self.assertEqual((result.won, result.title), (False, "The signature does not verify"))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, line in (("solutions", "fors-reuse: 2/2 wins"), ("starters", "fors-reuse: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "fors_reuse.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
