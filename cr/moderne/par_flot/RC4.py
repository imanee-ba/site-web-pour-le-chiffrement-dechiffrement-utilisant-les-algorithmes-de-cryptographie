
def ksa(key_bytes):
    """
    KSA = Key Scheduling Algorithm
    - Crée et mélange le tableau S (0..255) en utilisant la clé.
    """
    S = list(range(256))
    j = 0

    for i in range(256):
        j = (j + S[i] + key_bytes[i % len(key_bytes)]) % 256
        S[i], S[j] = S[j], S[i]   # swap

    return S


def prga(S, data_len):
    """
    PRGA = Pseudo-Random Generation Algorithm
    - Génère un flux de clés (keystream) de longueur = data_len
    """
    i = 0
    j = 0
    keystream = []

    for _ in range(data_len):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]   # swap
        K = S[(S[i] + S[j]) % 256]
        keystream.append(K)

    return keystream


def rc4(key, data):
    """
    Chiffrement/Déchiffrement RC4
    - ciphertext = plaintext XOR keystream
    - plaintext  = ciphertext XOR keystream (même fonction)
    """
    # Convertir en bytes
    if isinstance(key, str):
        key_bytes = key.encode("utf-8")
    else:
        key_bytes = bytes(key)

    if isinstance(data, str):
        data_bytes = data.encode("utf-8")
    else:
        data_bytes = bytes(data)

    # 1) KSA -> init + mélange S
    S = ksa(list(key_bytes))

    # 2) PRGA -> générer keystream de la même taille que data
    keystream = prga(S, len(data_bytes))

    # 3) XOR data avec keystream
    result = bytes([b ^ k for b, k in zip(data_bytes, keystream)])
    return result


