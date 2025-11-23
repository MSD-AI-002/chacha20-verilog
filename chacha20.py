import struct


# --- ChaCha20 core implementation (Python version of your Verilog logic) ---
def rotl32(x, n):
    return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))


def quarter_round(a, b, c, d):
    a = (a + b) & 0xFFFFFFFF
    d ^= a
    d = rotl32(d, 16)
    c = (c + d) & 0xFFFFFFFF
    b ^= c
    b = rotl32(b, 12)
    a = (a + b) & 0xFFFFFFFF
    d ^= a
    d = rotl32(d, 8)
    c = (c + d) & 0xFFFFFFFF
    b ^= c
    b = rotl32(b, 7)
    return a, b, c, d


def chacha20_block(key, counter, nonce):
    """Generate one 512-bit ChaCha20 keystream block."""
    # Constants
    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]

    # Key (32 bytes = 8 words)
    key_words = list(struct.unpack("<8I", key))
    nonce_words = list(struct.unpack("<3I", nonce))
    state = constants + key_words + [counter] + nonce_words

    working_state = state.copy()

    for _ in range(10):  # 20 rounds (10 double rounds)
        # Column round
        working_state[0], working_state[4], working_state[8], working_state[12] = (
            quarter_round(
                working_state[0], working_state[4], working_state[8], working_state[12]
            )
        )
        working_state[1], working_state[5], working_state[9], working_state[13] = (
            quarter_round(
                working_state[1], working_state[5], working_state[9], working_state[13]
            )
        )
        working_state[2], working_state[6], working_state[10], working_state[14] = (
            quarter_round(
                working_state[2], working_state[6], working_state[10], working_state[14]
            )
        )
        working_state[3], working_state[7], working_state[11], working_state[15] = (
            quarter_round(
                working_state[3], working_state[7], working_state[11], working_state[15]
            )
        )
        # Diagonal round
        working_state[0], working_state[5], working_state[10], working_state[15] = (
            quarter_round(
                working_state[0], working_state[5], working_state[10], working_state[15]
            )
        )
        working_state[1], working_state[6], working_state[11], working_state[12] = (
            quarter_round(
                working_state[1], working_state[6], working_state[11], working_state[12]
            )
        )
        working_state[2], working_state[7], working_state[8], working_state[13] = (
            quarter_round(
                working_state[2], working_state[7], working_state[8], working_state[13]
            )
        )
        working_state[3], working_state[4], working_state[9], working_state[14] = (
            quarter_round(
                working_state[3], working_state[4], working_state[9], working_state[14]
            )
        )

    out_state = [(working_state[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out_state)  # 64 байта (512 бит)


def chacha20_encrypt(key, nonce, counter, plaintext: bytes) -> bytes:
    """Encrypt or decrypt (same operation)."""
    out = bytearray()
    for block_counter in range(0, len(plaintext) // 64 + 1):
        block = chacha20_block(key, counter + block_counter, nonce)
        for i in range(64):
            if 64 * block_counter + i >= len(plaintext):
                break
            out.append(plaintext[64 * block_counter + i] ^ block[i])
    return bytes(out)


# --- Testbench equivalent ---
if __name__ == "__main__":
    key = bytes(range(32))  # 256-bit key: 0x00..0x1f
    nonce = bytes.fromhex("000000090000004a00000000")  # 96-bit nonce
    counter = 1

    # Загружаем plaintext из файла (аналогично $fgetc в Verilog)
    try:
        with open("plaintext.txt", "r", encoding="utf-8") as f:
            plaintext = f.read().encode("utf-8")
    except FileNotFoundError:
        plaintext = b"HELLO WORLD"

    ciphertext = chacha20_encrypt(key, nonce, counter, plaintext)
    decrypted = chacha20_encrypt(key, nonce, counter, ciphertext)

    print("==== ChaCha20 Python Test ====")
    print("Plaintext:", plaintext.decode("utf-8", errors="ignore"))
    print("Ciphertext (hex):", ciphertext.hex())
    print("Decrypted:", decrypted.decode("utf-8", errors="ignore"))

    if plaintext == decrypted:
        print("PASS: Decryption matches plaintext ✅")
    else:
        print("FAIL: Mismatch ❌")
