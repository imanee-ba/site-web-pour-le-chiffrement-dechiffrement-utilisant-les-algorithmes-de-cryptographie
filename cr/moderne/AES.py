# ==========================================================
# AES-128 (pédagogique, simple, étape par étape)
# - Bloc = 16 bytes (128 bits)
# - Clé  = 16 bytes (128 bits)
# - 10 rounds
# ==========================================================

# -----------------------------
# S-Box AES (SubBytes)
# -----------------------------
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]

# Round constants (Rcon) pour AES-128 (10 rounds)
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]


# -----------------------------
# Outils de base
# -----------------------------
def bytes_to_state(block16):
    """
    Convertit 16 bytes en matrice 4x4 (state) colonne par colonne.
    AES remplit le state par colonnes.
    """
    state = [[0]*4 for _ in range(4)]
    for i in range(16):
        state[i % 4][i // 4] = block16[i]
    return state

def state_to_bytes(state):
    """Reconvertit state 4x4 en 16 bytes (colonne par colonne)."""
    out = []
    for col in range(4):
        for row in range(4):
            out.append(state[row][col])
    return bytes(out)

def xor_bytes(a, b):
    return bytes([x ^ y for x, y in zip(a, b)])


# -----------------------------
# Étape 1: AddRoundKey
# state = state XOR round_key
# -----------------------------
def add_round_key(state, round_key_16):
    rk = bytes_to_state(round_key_16)
    for r in range(4):
        for c in range(4):
            state[r][c] ^= rk[r][c]


# -----------------------------
# Étape 2: SubBytes (SBOX)
# remplace chaque byte par SBOX[byte]
# -----------------------------
def sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = SBOX[state[r][c]]


# -----------------------------
# Étape 3: ShiftRows
# Ligne 0: pas de shift
# Ligne 1: shift gauche de 1
# Ligne 2: shift gauche de 2
# Ligne 3: shift gauche de 3
# -----------------------------
def shift_rows(state):
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]


# -----------------------------
# Galois Field GF(2^8) pour MixColumns
# multiplication par 2 dans GF(2^8)
# -----------------------------
def xtime(a):
    a <<= 1
    if a & 0x100:   # overflow
        a ^= 0x11B  # modulo irréductible AES: x^8 + x^4 + x^3 + x + 1 -> 0x11B
    return a & 0xFF

def gf_mul(a, b):
    """
    Multiplie a*b dans GF(2^8) (méthode simple).
    Utilisée pour MixColumns.
    """
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = xtime(a)
        b >>= 1
    return res


# -----------------------------
# Étape 4: MixColumns
# Chaque colonne est multipliée par une matrice fixe:
# [2 3 1 1]
# [1 2 3 1]
# [1 1 2 3]
# [3 1 1 2]
# -----------------------------
def mix_columns(state):
    for c in range(4):
        a0, a1, a2, a3 = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = gf_mul(a0,2) ^ gf_mul(a1,3) ^ a2 ^ a3
        state[1][c] = a0 ^ gf_mul(a1,2) ^ gf_mul(a2,3) ^ a3
        state[2][c] = a0 ^ a1 ^ gf_mul(a2,2) ^ gf_mul(a3,3)
        state[3][c] = gf_mul(a0,3) ^ a1 ^ a2 ^ gf_mul(a3,2)


# -----------------------------
# Key Expansion (AES-128)
# On part de 16 bytes -> on génère 11 round keys (0..10)
# Chaque round key = 16 bytes
# -----------------------------
def rot_word(word4):
    return word4[1:] + word4[:1]

def sub_word(word4):
    return [SBOX[b] for b in word4]

def key_expansion_aes128(key16):
    if len(key16) != 16:
        raise ValueError("AES-128 demande une clé de 16 bytes")

    # On découpe la clé en 4 mots (word) de 4 bytes
    words = [list(key16[i:i+4]) for i in range(0, 16, 4)]  # w0..w3

    # AES-128: total words = 44 (4*(10+1))
    for i in range(4, 44):
        temp = words[i-1].copy()

        # Chaque 4 mots, on applique la transformation spéciale
        if i % 4 == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)
            temp[0] ^= RCON[(i//4) - 1]  # XOR avec Rcon

        # wi = w(i-4) XOR temp
        new_word = [words[i-4][j] ^ temp[j] for j in range(4)]
        words.append(new_word)

    # Regrouper en round keys (11 clés, chacune 16 bytes = 4 words)
    round_keys = []
    for r in range(11):
        rk = []
        for w in range(4):
            rk += words[r*4 + w]
        round_keys.append(bytes(rk))
    return round_keys


# -----------------------------
# AES-128 Encrypt (1 bloc)
# -----------------------------
def aes128_encrypt_block(plaintext16, key16, verbose=False):
    if len(plaintext16) != 16:
        raise ValueError("Le plaintext doit faire 16 bytes")
    if len(key16) != 16:
        raise ValueError("La clé doit faire 16 bytes")

    round_keys = key_expansion_aes128(key16)
    state = bytes_to_state(plaintext16)

    # Round 0
    add_round_key(state, round_keys[0])
    if verbose: print("After AddRoundKey(0):", state_to_bytes(state).hex())

    # Rounds 1..9 (complets)
    for r in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[r])

        if verbose: print(f"After Round {r}:", state_to_bytes(state).hex())

    # Round 10 (sans MixColumns)
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[10])

    if verbose: print("After Round 10:", state_to_bytes(state).hex())

    return state_to_bytes(state)


