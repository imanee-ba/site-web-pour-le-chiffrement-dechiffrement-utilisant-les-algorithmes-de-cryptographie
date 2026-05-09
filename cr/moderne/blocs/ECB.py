def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Padding invalide (taille).")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Padding invalide (valeur).")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding invalide (contenu).")
    return data[:-pad_len]

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def ecb_encrypt(plaintext: bytes, block_size: int, encrypt_block) -> bytes:
    pt = pkcs7_pad(plaintext, block_size)
    out = bytearray()
    for i in range(0, len(pt), block_size):
        out += encrypt_block(pt[i:i+block_size])
    return bytes(out)

def ecb_decrypt(ciphertext: bytes, block_size: int, decrypt_block) -> bytes:
    out = bytearray()
    for i in range(0, len(ciphertext), block_size):
        out += decrypt_block(ciphertext[i:i+block_size])
    return pkcs7_unpad(bytes(out), block_size)