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

def cfb_encrypt(plaintext: bytes, block_size: int, iv: bytes, encrypt_block) -> bytes:
    if len(iv) != block_size:
        raise ValueError("IV doit avoir la même taille que le bloc.")
    out = bytearray()
    prev = iv
    for i in range(0, len(plaintext), block_size):
        keystream = encrypt_block(prev)
        chunk = plaintext[i:i+block_size]
        c = xor_bytes(chunk, keystream[:len(chunk)])
        out += c
        # feedback = ciphertext (complet), si chunk < block_size on complète
        prev = (c + prev[len(c):]) if len(c) < block_size else c
    return bytes(out)

def cfb_decrypt(ciphertext: bytes, block_size: int, iv: bytes, encrypt_block) -> bytes:
    # Attention: en CFB on utilise encrypt_block même pour déchiffrer (génère keystream)
    if len(iv) != block_size:
        raise ValueError("IV doit avoir la même taille que le bloc.")
    out = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), block_size):
        keystream = encrypt_block(prev)
        chunk = ciphertext[i:i+block_size]
        p = xor_bytes(chunk, keystream[:len(chunk)])
        out += p
        prev = (chunk + prev[len(chunk):]) if len(chunk) < block_size else chunk
    return bytes(out)