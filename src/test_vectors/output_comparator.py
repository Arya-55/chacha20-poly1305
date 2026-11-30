
from pathlib import Path
import re

base = Path(__file__).parent

c_file = (base / "golden_model/chacha20_golden_results.txt").read_text()
top_file = (base / "test_results/chacha20_top_outputs.txt").read_text()


def read_c():
    results = {}
    test_id = None
    block = None

    for line in c_file.splitlines():
        if line.startswith("TEST ID:"):
            test_id = line.split(":", 1)[1].strip()

        match = re.search(r"CIPHERTEXT BLOCK (\d+):", line)

        if match:
            block = int(match.group(1))
            continue

        if test_id and block is not None and line.strip():
            results[(test_id, block)] = line.strip().lower()
            block = None

    return results


def read_hardware():
    results = {}
    test_id = None

    for line in top_file.splitlines():
        if line.startswith("Test ID:"):
            test_id = line.split(":", 1)[1].strip()

        match = re.search(
            r"Block (\d+) Ciphertext:\s*([0-9a-fA-F]+)", line
        )

        if test_id and match:
            results[(test_id, int(match.group(1)))] = match.group(2).lower()

    return results


expected = read_c()
actual = read_hardware()

passed = 0
failed = 0

if expected.keys() != actual.keys():
    print("ERROR: C and hardware test IDs or block numbers do not match.")
    print("Missing from hardware:", expected.keys() - actual.keys())
    print("Extra in hardware:", actual.keys() - expected.keys())
    raise SystemExit(1)

for key in sorted(expected):
    test_id, block = key

    if expected[key] == actual[key]:
        print(f"PASS: {test_id}, Block {block}")
        passed += 1
    else:
        print(f"FAIL: {test_id}, Block {block}")
        print("Expected:", expected[key])
        print("Actual:  ", actual[key])
        failed += 1

print("\n FINAL RESULTS ")
print("Passed:", passed)
print("Failed:", failed)
print("Total:", passed + failed)

print("\nALL TESTS PASSED!" if failed == 0 else "\nSOME TESTS FAILED!")
