
from pathlib import Path


# Official RFC 8439 Poly1305 test vector

RFC_KEY = bytes.fromhex(
    "85d6be7857556d337f4452fe42d506a8"
    "0103808afb0db2fd4abff6af4149f51b"
)

RFC_MESSAGE = b"Cryptographic Forum Research Group"

#  Convert message into 32-bit little-endian words

def make_message_words(message):

    words = []

    for i in range(0, len(message), 4):

        chunk = message[i:i + 4]

        data = int.from_bytes(
            chunk,
            byteorder="little"
        )

        words.append({
            "data": f"{data:08x}",
            "valid_bytes": len(chunk),
            "last": i + 4 >= len(message)
        })

    return words

# 3. Create one test case

def create_case(case_id, key, message):

    return {
        "id": case_id,
        "key": key,
        "message": message
    }

#  Generate all test cases

def generate_test_cases():

    zero_key = bytes(32)

    sequential_key = bytes(range(32))

    cases = [

        # Official RFC 8439 test
        create_case(
            "rfc8439",
            RFC_KEY,
            RFC_MESSAGE
        ),

        # All-zero key and message
        create_case(
            "all_zeros",
            zero_key,
            bytes(16)
        )
    ]

    # Boundary lengths around 4-byte words
    # and 16-byte Poly1305 blocks

    boundary_lengths = [
        1, 3, 4, 5,
        15, 16, 17,
        31, 32, 33,
        64
    ]

    for length in boundary_lengths:

        # Deterministic sequential message
        message = bytes(
            i % 256 for i in range(length)
        )

        cases.append(
            create_case(
                f"boundary_{length}_bytes",
                sequential_key,
                message
            )
        )

    return cases

# 5. Write test cases to output file

if __name__ == "__main__":

    output = (
        Path(__file__).parent
        / "test_vectors"
        / "poly1305_test_inputs.txt"
    )

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    cases = generate_test_cases()

    with open(
        output,
        "w",
        encoding="utf-8"
    ) as file:

        for case in cases:

            words = make_message_words(
                case["message"]
            )

            file.write("=" * 60 + "\n")

            file.write(
                f"Test ID: {case['id']}\n"
            )

            file.write(
                f"Key: {case['key'].hex()}\n"
            )

            file.write(
                f"Message Length: {len(case['message'])}\n"
            )

            file.write(
                f"Message: {case['message'].hex()}\n"
            )

            file.write(
                f"Word Count: {len(words)}\n"
            )

            for i, word in enumerate(words, 1):

                file.write(
                    f"Message Word {i}: {word['data']} "
                    f"Valid Bytes: {word['valid_bytes']} "
                    f"Last: {word['last']}\n"
                )

            file.write("\n")

    print(f"Generated {len(cases)} test cases.")
    print(f"Output file: {output}")
