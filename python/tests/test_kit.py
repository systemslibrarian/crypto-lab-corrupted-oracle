import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import FAST_SCENARIO_SEEDS, GameError, create_game
from run_game import load_program


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/prediction-game.json").read_text(encoding="utf-8"))

    def test_independent_fixture_matches_native_oracle(self):
        game = create_game(self.fixture["seed"])
        public = game.info(None)
        self.assertEqual(public["output_1"].hex(), self.fixture["output_1_hex"])
        self.assertEqual(public["output_2"].hex(), self.fixture["output_2_hex"])
        self.assertEqual(public["p_x"].hex(), self.fixture["p_x_hex"])
        self.assertEqual(public["p_y"].hex(), self.fixture["p_y_hex"])
        self.assertEqual(public["q_x"].hex(), self.fixture["q_x_hex"])
        self.assertEqual(public["q_y"].hex(), self.fixture["q_y_hex"])
        self.assertEqual(public["inverse_trapdoor_d"].hex(), self.fixture["inverse_trapdoor_d_hex"])

    def test_solution_predicts_the_fixture_exactly(self):
        game = create_game(self.fixture["seed"])
        program = load_program(ROOT / "solutions/enumerate_prefixes.py")(game)
        answer = program()
        self.assertEqual(answer.hex(), self.fixture["next_output_hex"])
        self.assertTrue(game.finish(answer))

    def test_starter_and_blind_answer_lose(self):
        game = create_game(self.fixture["seed"])
        program = load_program(ROOT / "starters/predict.py")(game)
        self.assertFalse(game.finish(program()))

    def test_all_fast_seeds_have_a_matching_prefix_below_sixteen(self):
        self.assertEqual(len(FAST_SCENARIO_SEEDS), 64)
        self.assertEqual(len(set(FAST_SCENARIO_SEEDS)), 64)
        for seed in FAST_SCENARIO_SEEDS:
            self.assertLess(create_game(seed).hidden_prefix, 16)

    def test_limits_schema_and_sticky_errors_fail_closed(self):
        partial = create_game(self.fixture["seed"])
        partial.info(None)
        with self.assertRaisesRegex(GameError, "4,096"):
            partial.scan_prefixes(list(range(10)))
        with self.assertRaises(GameError):
            partial.finish(bytes.fromhex(self.fixture["next_output_hex"]))
        for answer in (self.fixture["next_output_hex"], bytearray(30), b"", b"\x00" * 31):
            fresh = create_game(self.fixture["seed"])
            with self.assertRaises(GameError):
                fresh.finish(answer)


if __name__ == "__main__":
    unittest.main()
