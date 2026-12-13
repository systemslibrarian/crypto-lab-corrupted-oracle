"""Native mirror of Corrupted Oracle's continuous Dual_EC-style Predict game."""

import secrets

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
E = 0xDEADBEEFCAFEBABE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
D = pow(E, -1, N)

FAST_SCENARIO_SEEDS = (
    4312, 6700, 9659, 10549, 16854, 20611, 23504, 25483,
    25830, 28613, 33888, 38891, 44457, 56112, 61155, 77738,
    79673, 82317, 82760, 94748, 97369, 105576, 109890, 110661,
    119825, 122147, 128501, 131703, 135019, 145885, 149076, 149858,
    151891, 158353, 159461, 163768, 165431, 169880, 176088, 178644,
    188400, 195808, 211875, 216660, 218821, 228648, 232657, 232789,
    239013, 239439, 250167, 251641, 254933, 258078, 261285, 264600,
    266039, 274969, 279150, 280828, 281244, 281678, 282499, 286010,
)


class GameError(Exception):
    pass


def _inverse(value):
    return pow(value % P, P - 2, P)


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + A) * _inverse(2 * y1) % P
    else:
        slope = (y2 - y1) * _inverse(x2 - x1) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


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


def _recover_y(x):
    if not 0 <= x < P:
        return None
    rhs = (pow(x, 3, P) + A * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)
    return y if y * y % P == rhs else None


def output_round(state):
    state_point = scalar_mult(state, G)
    if state_point is None:
        raise GameError("state reached infinity")
    next_state = state_point[0]
    output_point = scalar_mult(next_state, Q)
    if output_point is None:
        raise GameError("output reached infinity")
    full = output_point[0].to_bytes(32, "big")
    return full[2:], next_state, output_point[0] >> 240


class PredictionGame:
    def __init__(self, seed=None):
        if seed is None:
            seed = secrets.choice(FAST_SCENARIO_SEEDS)
        if type(seed) is not int or seed not in FAST_SCENARIO_SEEDS:
            raise GameError("seed must name an eligible teaching scenario")
        self._first, state_1, self.hidden_prefix = output_round(seed)
        self._second, state_2, _ = output_round(state_1)
        self._next, _, _ = output_round(state_2)
        if self.hidden_prefix >= 16:
            raise GameError("eligible teaching scenario has an invalid prefix")
        self._public_calls = 0
        self._scan_calls = 0
        self._next_prefix = 0
        self._prediction = None
        self._failure = None
        self._closed = False

    def _check(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("this game has ended")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def info(self, argument):
        self._check()
        if argument is not None:
            self._fail("call info(None)")
        self._public_calls += 1
        if self._public_calls > 1:
            self._fail("info may be called once")
        return {
            "output_1": self._first,
            "output_2": self._second,
            "missing_prefix_bits": 16,
            "candidate_count": 1 << 16,
            "prefix_chunk_size": 1 << 12,
            "p_x": G[0].to_bytes(32, "big"),
            "p_y": G[1].to_bytes(32, "big"),
            "q_x": Q[0].to_bytes(32, "big"),
            "q_y": Q[1].to_bytes(32, "big"),
            "inverse_trapdoor_d": D.to_bytes(32, "big"),
        }

    def scan_prefixes(self, prefixes):
        self._check()
        self._scan_calls += 1
        if self._scan_calls > 16:
            self._fail("scan_prefixes may be called sixteen times")
        if type(prefixes) is not list or len(prefixes) != 1 << 12:
            self._fail("scan_prefixes requires the next 4,096-prefix chunk")
        if any(type(value) is not int or value != self._next_prefix + index for index, value in enumerate(prefixes)):
            self._fail("scan_prefixes requires consecutive chunks covering zero through 65,535 in order")
        if self._next_prefix == 0:
            observed = int.from_bytes(self._first, "big")
            for prefix in prefixes:
                x = (prefix << 240) | observed
                y = _recover_y(x)
                if y is None:
                    continue
                recovered_point = scalar_mult(D, (x, y))
                if recovered_point is None:
                    continue
                candidate_state = recovered_point[0]
                check_point = scalar_mult(candidate_state, Q)
                if check_point is not None and check_point[0].to_bytes(32, "big")[2:] == self._second:
                    self._prediction, _, _ = output_round(candidate_state)
                    break
            if self._prediction is None:
                self._fail("the authoritative completion scan found no matching state")
        self._next_prefix += 1 << 12
        return self._prediction if self._next_prefix == 1 << 16 else None

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("predict(scenario) must return bytes")
        if len(answer) != 30:
            self._fail("predict(scenario) must return exactly 30 bytes")
        self._closed = True
        return answer == self._next


def create_game(seed=None):
    return PredictionGame(seed)
