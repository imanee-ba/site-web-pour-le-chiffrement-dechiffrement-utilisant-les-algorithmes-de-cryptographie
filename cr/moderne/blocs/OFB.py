def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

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

def ofb_encrypt(plaintext: bytes, block_size: int, iv: bytes, encrypt_block) -> bytes:
    if len(iv) != block_size:
        raise ValueError("IV doit avoir la même taille que le bloc.")
    out = bytearray()
    feedback = iv
    for i in range(0, len(plaintext), block_size):
        feedback = encrypt_block(feedback)  # flux
        chunk = plaintext[i:i+block_size]
        out += xor_bytes(chunk, feedback[:len(chunk)])
    return bytes(out)

def ofb_decrypt(ciphertext: bytes, block_size: int, iv: bytes, encrypt_block) -> bytes:
    # même que encrypt
    return ofb_encrypt(ciphertext, block_size, iv, encrypt_block)