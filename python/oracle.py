"""The Corrupted Oracle Challenge game, for your own computer.

This is an independent Python copy of the page's game. It has the same rules,
limits and messages. It is a classroom model of a Dual_EC-style generator on
P-256 with a demonstration point Q whose trapdoor d is known. It is not a
conforming DRBG and not production cryptography.

One round of the generator, from state s:
    s = x(s·P)                       the new state
    block = x(s·Q) without its top 16 bits (30 bytes)
"""

import secrets

EXERCISES = ("dual-ec-next-block",)
BLOCK_BYTES = 30
MISSING_BITS = 16
PREFIX_BELOW = 16  # every game's first block has its 16 missing bits below 16
INFO_LIMIT = 8

FIELD = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = FIELD - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
E = 0xDEADBEEFCAFEBABE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
D = pow(E, -1, N)


class GameError(Exception):
    """A broken rule. The game ends as an error, never as a win."""


class Outcome:
    def __init__(self, won, title, detail, record):
        self.won = won
        self.title = title
        self.detail = detail
        self.record = record


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % FIELD == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, FIELD) % FIELD
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, FIELD) % FIELD
    x3 = (slope * slope - x1 - x2) % FIELD
    return x3, (slope * (x1 - x3) - y1) % FIELD


def scalar_mult(scalar, point):
    scalar %= N
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


Q = scalar_mult(E, G)


def recover_y(x):
    if not 0 <= x < FIELD:
        return None
    rhs = (pow(x, 3, FIELD) + A * x + B) % FIELD
    y = pow(rhs, (FIELD + 1) // 4, FIELD)
    return y if y * y % FIELD == rhs else None


def truncated(x):
    return x.to_bytes(32, "big")[2:]


def output_round(state):
    """One round: (block, new state)."""
    new_state = scalar_mult(state, G)[0]
    return truncated(scalar_mult(new_state, Q)[0]), new_state


def scenario_from_point(r1):
    """Blocks 1 to 4 when the first block comes from the output point r1 = s1·Q.
    The next state is x(s1·P) = x(D·r1), because D·Q = P."""
    state_2 = scalar_mult(D, r1)[0]
    third, state_3 = output_round(state_2)
    fourth, _ = output_round(state_3)
    return {
        "output_1": truncated(r1[0]),
        "output_2": truncated(scalar_mult(state_2, Q)[0]),
        "next": third,
        "after": fourth,
        "hidden_prefix": r1[0] >> 240,
    }


def draw_output_point(random_bytes=secrets.token_bytes):
    """A random point whose 16 hidden bits are below 16, with a random y."""
    for _ in range(256):
        data = bytearray(random_bytes(33))
        data[0] = 0
        data[1] &= 0x0F
        x = int.from_bytes(data[:32], "big")
        y = recover_y(x)
        if y is not None:
            return (x, FIELD - y if data[32] & 1 else y)
    raise GameError("no random x-coordinate was on the curve in 256 tries")


class PredictionGame:
    def __init__(self, output_point=None):
        self._scenario = scenario_from_point(output_point or draw_output_point())
        if not 0 <= self._scenario["hidden_prefix"] < PREFIX_BELOW:
            raise GameError("the first block's hidden bits are not below 16")
        self._info_calls = 0
        self._failure = None
        self._closed = False

    def _check(self):
        if self._failure is not None or self._closed:
            raise GameError("This game has ended. Start a fresh game.")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def info(self, argument):
        """The public values of this game. Call it as scenario.info() with no arguments."""
        self._check()
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            self._fail(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if type(argument) is not list or argument:
            self._fail("Call scenario.info() with no arguments.")
        return {
            "output_1": self._scenario["output_1"],
            "output_2": self._scenario["output_2"],
            "p_x": G[0].to_bytes(32, "big"),
            "p_y": G[1].to_bytes(32, "big"),
            "q_x": Q[0].to_bytes(32, "big"),
            "q_y": Q[1].to_bytes(32, "big"),
            "d": D.to_bytes(32, "big"),
            "missing_bits": MISSING_BITS,
            "prefix_below": PREFIX_BELOW,
        }

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("predict(scenario) must return bytes (30 of them), not a list, text or number.")
        if len(answer) != BLOCK_BYTES:
            self._fail(f"predict(scenario) must return exactly 30 bytes, but it returned {len(answer)}.")
        self._closed = True
        scenario = self._scenario
        won = answer == scenario["next"]
        if won:
            detail = "Your 30 bytes are the hidden third block. You used d to turn block 1 into the generator\u2019s next state."
        elif answer == scenario["output_2"]:
            detail = "You returned block 2, which the game showed you. Return the block that comes after it."
        elif answer == scenario["output_1"]:
            detail = "You returned block 1, which the game showed you. Return the third block."
        elif answer == scenario["after"]:
            detail = "You returned the block after the third one: your program ran the generator one round too many."
        else:
            detail = ("Your 30 bytes are not the third block. Check each step: the 16 missing bits, "
                      "the point on the curve, d\u00b7R, the check against block 2, and one more round.")
        return Outcome(
            won,
            "Third block predicted" if won else "Prediction did not match",
            detail,
            {"hidden_prefix": scenario["hidden_prefix"], "matched": won},
        )


def create_game(exercise=EXERCISES[0], output_point=None):
    if exercise not in EXERCISES:
        raise GameError(f"unknown exercise {exercise!r}")
    return PredictionGame(output_point)
