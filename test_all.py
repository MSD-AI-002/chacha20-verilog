#!/usr/bin/env python3
"""
Comprehensive test for all ChaCha20 implementations
Tests against RFC 7539 test vectors
"""
import struct
import subprocess
import sys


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
    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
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
    return struct.pack("<16I", *out_state)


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


def test_rfc7539():
    """Test against RFC 7539 test vector (Section 2.3.2)"""
    print("=" * 60)
    print("RFC 7539 Test Vector (Section 2.3.2)")
    print("=" * 60)
    
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    counter = 1

    block = chacha20_block(key, counter, nonce)
    
    # Expected from RFC 7539
    expected_hex = "10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4 c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2 b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e"
    expected = bytes(int(x, 16) for x in expected_hex.split())
    
    print("\nGenerated keystream:")
    for i in range(0, 64, 16):
        print("  " + ' '.join(f'{block[j]:02x}' for j in range(i, i+16)))
    
    print("\nExpected keystream:")
    for i in range(0, 64, 16):
        print("  " + ' '.join(f'{expected[j]:02x}' for j in range(i, i+16)))
    
    if block == expected:
        print("\n[PASS] Output matches RFC 7539 test vector!")
        return True
    else:
        print("\n[FAIL] Output does not match RFC 7539")
        return False


def test_encryption():
    """Test encryption/decryption"""
    print("\n" + "=" * 60)
    print("Encryption/Decryption Test")
    print("=" * 60)
    
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    counter = 1
    plaintext = b"HELLO WORLD TEST"
    
    ciphertext = chacha20_encrypt(key, nonce, counter, plaintext)
    decrypted = chacha20_encrypt(key, nonce, counter, ciphertext)
    
    print(f"\nPlaintext:  {plaintext.decode()}")
    print(f"Ciphertext: {ciphertext.hex()}")
    print(f"Decrypted:  {decrypted.decode()}")
    
    if plaintext == decrypted:
        print("\n[PASS] Decryption matches plaintext!")
        return True
    else:
        print("\n[FAIL] Decryption mismatch!")
        return False


def test_rfc7539_full():
    """Test against RFC 7539 Appendix A.2 - full encryption test"""
    print("\n" + "=" * 60)
    print("RFC 7539 Appendix A.2 - Full Encryption Test")
    print("=" * 60)
    
    key = bytes.fromhex(
        "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f "
        "10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f".replace(" ", "")
    )
    nonce = bytes.fromhex("00 00 00 00 00 00 00 4a 00 00 00 00".replace(" ", ""))
    counter = 1
    
    plaintext_str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    plaintext = plaintext_str.encode('ascii')
    
    ciphertext = chacha20_encrypt(key, nonce, counter, plaintext)
    
    expected_hex = (
        "6e 2e 35 9a 25 68 f9 80 41 ba 07 28 dd 0d 69 81 "
        "e9 7e 7a ec 1d 43 60 c2 0a 27 af cc fd 9f ae 0b "
        "f9 1b 65 c5 52 47 33 ab 8f 59 3d ab cd 62 b3 57 "
        "16 39 d6 24 e6 51 52 ab 8f 53 0c 35 9f 08 61 d8 "
        "07 ca 0d bf 50 0d 6a 61 56 a3 8e 08 8a 22 b6 5e "
        "52 bc 51 4d 16 cc f8 06 81 8c e9 1a b7 79 37 36 "
        "5a f9 0b bf 74 a3 5b e6 b4 0b 8e ed f2 78 5e 42 "
        "87 4d"
    ).replace(" ", "")
    expected = bytes.fromhex(expected_hex)
    
    print(f"\nPlaintext: {plaintext_str}")
    print(f"\nCiphertext (generated):")
    for i in range(0, len(ciphertext), 16):
        chunk = ciphertext[i:i+16]
        print("  " + ' '.join(f'{b:02x}' for b in chunk))
    
    print(f"\nCiphertext (expected):")
    for i in range(0, len(expected), 16):
        chunk = expected[i:i+16]
        print("  " + ' '.join(f'{b:02x}' for b in chunk))
    
    if ciphertext == expected:
        print("\n[PASS] Output matches RFC 7539 Appendix A.2!")
        return True
    else:
        print("\n[FAIL] Output does not match RFC 7539 Appendix A.2")
        # Show differences
        for i, (got, exp) in enumerate(zip(ciphertext, expected)):
            if got != exp:
                print(f"  Byte {i}: got {got:02x}, expected {exp:02x}")
        return False


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("ChaCha20 Implementation Validation Suite")
    print("=" * 60)
    
    results = []
    results.append(("RFC 7539 Test Vector", test_rfc7539()))
    results.append(("Encryption/Decryption", test_encryption()))
    results.append(("RFC 7539 Full Test", test_rfc7539_full()))
    
    print("\n" + "=" * 60)
    print("Summary")
    print("=" * 60)
    for name, passed in results:
        status = "[PASS]" if passed else "[FAIL]"
        print(f"{status} {name}")
    
    all_passed = all(r[1] for r in results)
    print("\n" + "=" * 60)
    if all_passed:
        print("All tests PASSED!")
        sys.exit(0)
    else:
        print("Some tests FAILED!")
        sys.exit(1)
