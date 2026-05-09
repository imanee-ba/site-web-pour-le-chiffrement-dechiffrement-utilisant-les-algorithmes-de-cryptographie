from Crypto.Cipher import AES

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Padding invalide (taille).")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Padding invalide (valeur).")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding invalide (contenu).")
    return data[:-pad_len]

# Flask appelle:  _, ct = CBC.cbc_encrypt(key, plaintext_bytes, iv)
def cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes):
    if len(iv) != 16:
        raise ValueError("IV doit faire 16 octets.")
    if len(key) not in (16, 24, 32):
        raise ValueError("Clé AES invalide: 16/24/32 octets.")

    cipher_ecb = AES.new(key, AES.MODE_ECB)

    pt = pkcs7_pad(plaintext, 16)
    out = bytearray()
    prev = iv

    for i in range(0, len(pt), 16):
        block = pt[i:i+16]
        x = xor_bytes(block, prev)
        c = cipher_ecb.encrypt(x)
        out += c
        prev = c

    return iv, bytes(out)

# Flask appelle: pt = CBC.cbc_decrypt(key, iv, ct)
def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV doit faire 16 octets.")
    if len(key) not in (16, 24, 32):
        raise ValueError("Clé AES invalide: 16/24/32 octets.")
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext invalide: taille non multiple de 16.")

    cipher_ecb = AES.new(key, AES.MODE_ECB)

    out = bytearray()
    prev = iv

    for i in range(0, len(ciphertext), 16):
        c = ciphertext[i:i+16]
        p = cipher_ecb.decrypt(c)
        out += xor_bytes(p, prev)
        prev = c

    return pkcs7_unpad(bytes(out), 16)