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

def inc_counter(counter: bytes) -> bytes:
    x = int.from_bytes(counter, "big")
    x = (x + 1) % (1 << (8 * len(counter)))
    return x.to_bytes(len(counter), "big")

def ctr_encrypt(plaintext: bytes, block_size: int, nonce_counter: bytes, encrypt_block) -> bytes:
    if len(nonce_counter) != block_size:
        raise ValueError("Nonce/Counter doit avoir la même taille que le bloc.")
    out = bytearray()
    counter = nonce_counter
    for i in range(0, len(plaintext), block_size):
        stream = encrypt_block(counter)
        chunk = plaintext[i:i+block_size]
        out += xor_bytes(chunk, stream[:len(chunk)])
        counter = inc_counter(counter)
    return bytes(out)

def ctr_decrypt(ciphertext: bytes, block_size: int, nonce_counter: bytes, encrypt_block) -> bytes:
    # même que encrypt
    return ctr_encrypt(ciphertext, block_size, nonce_counter, encrypt_block)
