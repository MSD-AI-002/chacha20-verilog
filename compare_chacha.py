from Crypto.Cipher import ChaCha20
import binascii

def reverse_bytes_per_word(data: bytes, word_size=4) -> bytes:
    """Меняет порядок байт внутри 32-битных слов."""
    return b''.join(data[i:i+word_size][::-1] for i in range(0, len(data), word_size))

plaintext = b"HELLO WORLD TEST"

# === Исходные параметры, как в твоём Verilog ===
key_be = bytes.fromhex("000102030405060708090a0b0c0d0e0f"
                       "101112131415161718191a1b1c1d1e1f")
nonce_be = bytes.fromhex("000000090000004a00000000")
counter = (1).to_bytes(4, "little")  # RFC 8439 — счётчик 4 байта little-endian

# === Формируем IV (16 байт): counter + nonce ===
iv_be = counter + nonce_be  # big-endian порядок (как в твоём Verilog)

# === Little-endian вариант (RFC) ===
key_le = reverse_bytes_per_word(key_be)
nonce_le = reverse_bytes_per_word(nonce_be)
iv_le = counter + nonce_le

# --- Big-endian ---
cipher_be = ChaCha20.new(key=key_be, nonce=iv_be)
ciphertext_be = cipher_be.encrypt(plaintext)

# --- Little-endian ---
cipher_le = ChaCha20.new(key=key_le, nonce=iv_le)
ciphertext_le = cipher_le.encrypt(plaintext)

print("==== ChaCha20 Endian Comparison ====")
print(f"Plaintext: {plaintext.decode()}")
print("\n--- Big-endian (как в Verilog) ---")
print(binascii.hexlify(ciphertext_be).decode())

print("\n--- Little-endian (RFC 8439) ---")
print(binascii.hexlify(ciphertext_le).decode())

print("\n👉 Сравни это с Verilog выводом (2d3d3c2d2144777c60612659...).")
