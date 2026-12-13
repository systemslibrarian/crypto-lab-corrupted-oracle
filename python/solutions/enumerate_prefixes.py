def predict(scenario) -> bytes:
    public = scenario.info(None)
    if public["missing_prefix_bits"] != 16 or public["candidate_count"] != 1 << 16:
        raise ValueError("unexpected Dual_EC-style teaching scenario")
    chunk_size = public["prefix_chunk_size"]
    prediction = None
    for start in range(0, 1 << 16, chunk_size):
        prediction = scenario.scan_prefixes(list(range(start, start + chunk_size)))
    return prediction
