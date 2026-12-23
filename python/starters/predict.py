def predict(scenario) -> bytes:
    info = scenario.info()
    block_1 = info["output_1"]  # 30 bytes: the x-coordinate of R = s·Q without its top 16 bits
    block_2 = info["output_2"]  # 30 bytes: the next block
    P = point(info["p_x"], info["p_y"])
    Q = point(info["q_x"], info["q_y"])
    d = int.from_bytes(info["d"], "big")  # the trapdoor: d·Q = P
    # The 16 missing bits of block 1 are a number below info["prefix_below"] (16).
    # One round of the generator: state = mul(state, P)[0], then its block is block(mul(state, Q)).
    # TODO: find the generator's state after block 1, check it with block 2,
    # and return the third block (30 bytes).
    return bytes(30)


# ---- P-256 helpers. You can use them as they are. ----------------------------

prime = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF  # the field prime p
curve_b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B  # y^2 = x^3 - 3x + b


def point(x_bytes, y_bytes):
    """A curve point from its two 32-byte coordinates."""
    return (int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big"))


def lift_x(x):
    """A point (x, y) on P-256 with this x-coordinate, or None if no point has it."""
    if not 0 <= x < prime:
        return None
    right_side = (x * x * x - 3 * x + curve_b) % prime
    y = pow(right_side, (prime + 1) // 4, prime)  # a square root, because prime % 4 == 3
    return (x, y) if y * y % prime == right_side else None


def add(A, B):
    """A + B on the curve. None stands for the point at infinity."""
    if A is None:
        return B
    if B is None:
        return A
    (x1, y1), (x2, y2) = A, B
    if x1 == x2 and (y1 + y2) % prime == 0:
        return None
    if A == B:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, prime) % prime
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, prime) % prime
    x3 = (slope * slope - x1 - x2) % prime
    return (x3, (slope * (x1 - x3) - y1) % prime)


def mul(k, A):
    """k·A: the point A added to itself k times (double-and-add)."""
    result = None
    for bit in bin(k)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, A)
    return result


def block(A):
    """The 30-byte block that the generator gives out for the point A:
    the x-coordinate as 32 bytes, without its first 2 bytes (16 bits)."""
    return A[0].to_bytes(32, "big")[2:]
