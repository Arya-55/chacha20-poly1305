
from pathlib import Path
import re
import sys

# Input result files
BASE_DIR = Path(__file__).parent

C_FILE = BASE_DIR / "golden_model" / "poly1305_golden_results.txt"

HARDWARE_FILE = (
    BASE_DIR / "test_results" / "poly1305_hardware_results.txt"
)


def read_results(filename):
    """Read test IDs and authentication tags from a result file."""

    results = {}

    current_id = None

    with open(filename, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            # Read test ID
            if line.startswith("TEST ID:") or line.startswith("Test ID:"):

                current_id = line.split(":", 1)[1].strip()

                if current_id in results:
                    raise ValueError(
                        f"Duplicate test ID: {current_id}"
                    )

            # Read authentication tag
            elif line.startswith("TAG:"):

                if current_id is None:
                    raise ValueError(
                        f"TAG found without Test ID in {filename}"
                    )

                tag = line.split(":", 1)[1].strip().lower()

                if not re.fullmatch(r"[0-9a-f]{32}", tag):
                    raise ValueError(
                        f"Invalid 128-bit tag for {current_id}: {tag}"
                    )

                results[current_id] = tag

    return results


def compare_results():

    print("\n======================================")
    print("       POLY1305 OUTPUT COMPARISON")
    print("======================================")

    # Check whether both files exist
    if not C_FILE.exists():
        print(f"ERROR: C result file not found: {C_FILE}")
        return 1

    if not HARDWARE_FILE.exists():
        print(f"ERROR: Hardware result file not found: {HARDWARE_FILE}")
        return 1

    # Read both result files
    c_results = read_results(C_FILE)
    hardware_results = read_results(HARDWARE_FILE)

    if not c_results or not hardware_results:
        print("ERROR: One or both result files contain no results.")
        return 1

    passed = 0
    failed = 0

    print("\nTEST RESULTS\n")

    # Compare each C result against the hardware result
    for test_id, expected_tag in c_results.items():

        actual_tag = hardware_results.get(test_id)

        if actual_tag is None:

            print(f"[FAIL] {test_id}")
            print("       Hardware result missing\n")
            failed += 1
            continue

        if expected_tag == actual_tag:

            print(f"[PASS] {test_id}")
            passed += 1

        else:

            print(f"[FAIL] {test_id}")
            print(f"       C        : {expected_tag}")
            print(f"       Hardware : {actual_tag}\n")
            failed += 1

    # Check for unexpected hardware test IDs
    extra_ids = set(hardware_results) - set(c_results)

    for test_id in sorted(extra_ids):

        print(f"[FAIL] Unexpected hardware test: {test_id}")
        failed += 1

    total = passed + failed

    print("\n======================================")
    print("          FINAL SUMMARY")
    print("======================================")

    print(f"Total comparisons : {total}")
    print(f"Passed            : {passed}")
    print(f"Failed            : {failed}")

    if failed == 0:
        print("\nALL TEST CASES PASSED!")
    else:
        print("\nSOME TEST CASES FAILED!")

    print("======================================")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(compare_results())

    except (OSError, ValueError) as error:
        print(f"\nERROR: {error}")
        sys.exit(1)
