
import random
from pathlib import Path

COUNTER = 1

def make_case(case_id, key, nonce, latency, block_num, rng):
    plaintext_blocks = []

    for i in range(block_num):
        if case_id == "rfc8439_block":
            plaintext = bytes(64)
        else:
            plaintext = bytes(rng.getrandbits(8) for _ in range(64))

        plaintext_blocks.append(plaintext.hex())

    return {
        "id": f"{case_id}_{latency.lower()}_{block_num}blocks",
        "key": key.hex(),
        "nonce": nonce.hex(),
        "counter": COUNTER,
        "latency": latency,
        "block_num": block_num,
        "plaintext_blocks": plaintext_blocks
    }


def generate_test_cases():
    rng = random.Random()

    cases = [
        ("rfc8439_block", bytes(range(32)),
         bytes.fromhex("000000090000004a00000000")),
        ("zero_test", bytes(32), bytes(12)),
        ("random_test_1",
         bytes(rng.getrandbits(8) for _ in range(32)),
         bytes(rng.getrandbits(8) for _ in range(12))),
        ("random_test_2",
         bytes(rng.getrandbits(8) for _ in range(32)),
         bytes(rng.getrandbits(8) for _ in range(12)))
    ]

    test_cases = []

    for case_id, key, nonce in cases:
        for latency in ["Low", "Medium", "High"]:
            for block_num in [1, 2]:
                test_cases.append(
                    make_case(
                        case_id, key, nonce,
                        latency, block_num, rng
                    )
                )

    return test_cases


if __name__ == "__main__":
    output = Path(__file__).parent / "test_vectors" / "chacha20_test_inputs.txt"
    output.parent.mkdir(parents=True, exist_ok=True)

    cases = generate_test_cases()

    with open(output, "w", encoding="utf-8") as file:
        for case in cases:
            file.write("=" * 60 + "\n")
            file.write(f"Test ID: {case['id']}\n")
            file.write(f"Key: {case['key']}\n")
            file.write(f"Nonce: {case['nonce']}\n")
            file.write(f"Counter: {case['counter']}\n")
            file.write(f"Latency: {case['latency']}\n")
            file.write(f"Block Number: {case['block_num']}\n")

            for i, block in enumerate(case["plaintext_blocks"]):
                file.write(f"Plaintext Block {i + 1}: {block}\n")

            file.write("\n")

    print(f"Generated {len(cases)} test cases: {output}")
