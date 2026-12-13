def predict(scenario) -> bytes:
    public = scenario.info(None)
    output_1 = public["output_1"]
    output_2 = public["output_2"]
    # TODO: enumerate every missing 16-bit prefix in ordered chunks of 4,096
    # and ask the authoritative P-256 helper to identify and advance the match.
    _ = (output_1, output_2)
    return b"\x00" * 30
