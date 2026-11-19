import json
import random
from pathlib import Path

COUNTER = 1

def make_case(case_id, key, nonce):
    return {"id": case_id, "key": key.hex(), "nonce": nonce.hex(), "counter": COUNTER}

def generate_test_cases():
    cases = [
        make_case("rfc8439_block", bytes(range(32)),
                  bytes.fromhex("000000090000004a00000000")),
        make_case("zero_test", bytes(32), bytes(12)),
        make_case("ones_test", bytes([255]) * 32, bytes([255]) * 12),
    ]
    rng = random.Random()
    for i in range(10):
        key = bytes(rng.getrandbits(8) for _ in range(32))
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        cases.append(make_case(f"random_test_{i+1}", key, nonce))
    return cases

if __name__ == "__main__":
    output = Path(__file__).parent / "test_vectors" / "chacha20_test_inputs.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    cases = generate_test_cases()
    output.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(cases)} test cases: {output}")
