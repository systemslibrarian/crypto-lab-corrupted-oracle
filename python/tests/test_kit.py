import gc
import json
import secrets
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
from oracle import BLOCK_BYTES, INFO_LIMIT, MISSING_BITS, PREFIX_BELOW, GameError, create_game  # noqa: E402
from run_game import GameStopped, Runner  # noqa: E402

SOLUTION = (ROOT / "solutions/trapdoor_prediction.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters/predict.py").read_text(encoding="utf-8")
CONTROL = SOLUTION.replace("mul(d, R)[0]", "R[0]")


def program(body):
    return "def predict(scenario) -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/prediction-game.json").read_text(encoding="utf-8"))
        seed = cls.fixture["seed"]
        state_1 = oracle.scalar_mult(seed, oracle.G)[0]
        cls.point = oracle.scalar_mult(state_1, oracle.Q)  # the first round's output point R1 = s1·Q
        cls.right = bytes.fromhex(cls.fixture["next_output_hex"])

    def game(self):
        return create_game(output_point=self.point)

    def play(self, source, games=None, time_limit=4.0):
        with Runner(source, time_limit=time_limit) as runner:
            return [runner.play(game) for game in (games or [create_game()])]

    def test_fixture_and_real_generator_are_reproduced(self):
        scenario = oracle.scenario_from_point(self.point)
        self.assertEqual(scenario["output_1"].hex(), self.fixture["output_1_hex"])
        self.assertEqual(scenario["output_2"].hex(), self.fixture["output_2_hex"])
        self.assertEqual(scenario["next"].hex(), self.fixture["next_output_hex"])
        self.assertEqual(scenario["hidden_prefix"], self.fixture["hidden_prefix"])
        # The generator itself, round by round, gives the same blocks.
        out_1, state = oracle.output_round(self.fixture["seed"])
        out_2, state = oracle.output_round(state)
        out_3, state = oracle.output_round(state)
        out_4, _ = oracle.output_round(state)
        self.assertEqual([out_1, out_2, out_3, out_4],
                         [scenario["output_1"], scenario["output_2"], scenario["next"], scenario["after"]])
        public = self.game().info([])
        for name in ("p_x", "p_y", "q_x", "q_y"):
            self.assertEqual(public[name].hex(), self.fixture[f"{name}_hex"])
        self.assertEqual(public["d"].hex(), self.fixture["inverse_trapdoor_d_hex"])
        self.assertEqual(oracle.scalar_mult(oracle.D, oracle.Q), oracle.G)  # d·Q = P

    def test_info_discloses_exactly_the_public_values(self):
        public = self.game().info([])
        self.assertEqual(sorted(public), ["d", "missing_bits", "output_1", "output_2", "p_x", "p_y", "prefix_below", "q_x", "q_y"])
        self.assertEqual((public["missing_bits"], public["prefix_below"]), (MISSING_BITS, PREFIX_BELOW))
        self.assertEqual((MISSING_BITS, PREFIX_BELOW, BLOCK_BYTES, INFO_LIMIT), (16, 16, 30, 8))
        self.assertEqual([len(public[name]) for name in ("output_1", "output_2", "d")], [30, 30, 32])

    def test_only_the_third_block_wins_and_losses_are_explained(self):
        scenario = oracle.scenario_from_point(self.point)
        outcome = self.game().finish(self.right)
        self.assertTrue(outcome.won)
        self.assertEqual(outcome.title, "Third block predicted")
        self.assertEqual(outcome.record, {"hidden_prefix": 0, "matched": True})
        details = {
            scenario["output_2"]: "You returned block 2, which the game showed you. Return the block that comes after it.",
            scenario["output_1"]: "You returned block 1, which the game showed you. Return the third block.",
            scenario["after"]: "You returned the block after the third one: your program ran the generator one round too many.",
            bytes(30): "Your 30 bytes are not the third block. Check each step: the 16 missing bits, the point on the curve, d\u00b7R, the check against block 2, and one more round.",
        }
        for answer, detail in details.items():
            outcome = self.game().finish(answer)
            self.assertFalse(outcome.won)
            self.assertEqual((outcome.title, outcome.detail), ("Prediction did not match", detail))

    def test_answers_must_be_exactly_30_bytes(self):
        for answer in (list(self.right), bytearray(self.right), self.right.hex(), 30, None, True, {"block": self.right}):
            with self.assertRaisesRegex(GameError, r"^predict\(scenario\) must return bytes \(30 of them\), not a list, text or number\.$"):
                self.game().finish(answer)
        for answer, size in ((self.right[:29], 29), (self.right + b"\x00", 31), (b"", 0)):
            with self.assertRaisesRegex(GameError, rf"exactly 30 bytes, but it returned {size}\.$"):
                self.game().finish(answer)

    def test_info_takes_no_arguments_and_a_refused_call_ends_the_game(self):
        for argument in (None, 1, [0], "info", b""):
            game = self.game()
            with self.assertRaisesRegex(GameError, r"^Call scenario\.info\(\) with no arguments\.$"):
                game.info(argument)
            with self.assertRaisesRegex(GameError, "game has ended"):
                game.finish(self.right)

    def test_at_most_8_info_calls(self):
        game = self.game()
        for _ in range(INFO_LIMIT):
            game.info([])
        with self.assertRaisesRegex(GameError, "at most 8 calls"):
            game.info([])
        with self.assertRaisesRegex(GameError, "game has ended"):
            game.finish(self.right)

    def test_fresh_games_draw_fresh_points_with_hidden_bits_below_16(self):
        points = [oracle.draw_output_point() for _ in range(20)]
        self.assertEqual(len({x for x, _ in points}), 20)
        self.assertTrue(all(x >> 240 < PREFIX_BELOW and oracle.recover_y(x) in (y, oracle.FIELD - y) for x, y in points))
        self.assertGreaterEqual(len({x >> 240 for x, _ in points}), 4)
        for _ in range(6):  # whatever the top two random bytes are, the hidden bits stay below 16
            high = oracle.draw_output_point(lambda size: b"\xff\xff" + secrets.token_bytes(size - 2))
            self.assertEqual(high[0] >> 240, 15)
        self.assertNotEqual(create_game().info([])["output_1"], create_game().info([])["output_1"])
        for prefix in (16, 255):  # a point whose hidden bits are 16 or more is refused
            low = next(low for low in range(1, 1000) if oracle.recover_y((prefix << 240) | low) is not None)
            x = (prefix << 240) | low
            with self.assertRaisesRegex(GameError, "not below 16"):
                create_game(output_point=(x, oracle.recover_y(x)))

    def test_solution_wins_starter_and_control_do_not(self):
        outcomes = self.play(SOLUTION, [create_game(), create_game(), self.game()])
        self.assertTrue(all(outcome.won for outcome in outcomes))
        self.assertFalse(self.play(STARTER)[0].won)
        self.assertNotEqual(CONTROL, SOLUTION)
        with self.assertRaisesRegex(GameStopped, "no value of the missing bits gave block 2"):
            self.play(CONTROL)

    def test_page_rules_for_returned_values_and_calls(self):
        # bytearray is sent as bytes, as on the page; a tuple argument is sent as a list.
        self.assertFalse(self.play(program('return bytearray(scenario.info()["output_2"])'))[0].won)
        cases = {
            program("return list(bytes(30))"): "must return bytes",
            program("return bytes(29)"): "exactly 30 bytes, but it returned 29",
            program("scenario.info(None)\nreturn bytes(30)"): "no arguments",
            program("for _ in range(9):\n    scenario.info()\nreturn bytes(30)"): "at most 8 calls",
            program("try:\n    scenario.info(1)\nexcept Exception:\n    pass\nreturn bytes(30)"): "no arguments",
            program("scenario.scan_prefixes(list(range(4096)))\nreturn bytes(30)"): "has no method 'scan_prefixes'",
            program("return 2 ** 240"): "too large to send",
            program("pass"): "finished without returning anything",
        }
        for source, message in cases.items():
            with self.assertRaisesRegex(GameStopped, message):
                self.play(source)

    def test_the_program_cannot_reach_the_game(self):
        search = program(
            'import gc\n'
            'games = [o for o in gc.get_objects() if type(o).__name__ == "PredictionGame"]\n'
            'print(len(games))\n'
            'return games[0]._scenario["next"] if games else bytes(30)'
        )
        game = self.game()
        self.assertGreaterEqual(sum(type(o).__name__ == "PredictionGame" for o in gc.get_objects()), 1)  # the search works here
        self.assertFalse(self.play(search, [game])[0].won)
        self.assertFalse(self.play(program("return getattr(scenario, '_scenario', {}).get('next', bytes(30))"))[0].won)

    def test_time_limit_stops_the_game(self):
        with self.assertRaisesRegex(GameStopped, "longer than 0.5 seconds"):
            self.play(program("while True:\n    pass"), time_limit=0.5)

    def test_run_game_as_a_command(self):
        result = subprocess.run([sys.executable, "run_game.py", "solutions/trapdoor_prediction.py", "--trials", "2"],
                                cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2/2 wins", result.stdout)
        result = subprocess.run([sys.executable, "run_game.py", "starters/predict.py", "--trials", "51"],
                                cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--trials must be from 1 to 50", result.stderr)


if __name__ == "__main__":
    unittest.main()
