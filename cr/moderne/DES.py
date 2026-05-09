# ==========================================================
# DES (pédagogique, simple, étape par étape)
# - Bloc = 64 bits
# - Clé = 64 bits (dont 8 bits de parité) -> 56 bits utiles
# - 16 rounds
# ==========================================================

# -----------------------------
# Tables DES (standard)
# -----------------------------

# Initial Permutation (IP)
IP = [
    58,50,42,34,26,18,10,2,
    60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,
    64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,
    59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,
    63,55,47,39,31,23,15,7
]

# Final Permutation (FP = IP^-1)
FP = [
    40,8,48,16,56,24,64,32,
    39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,
    37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,
    35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,
    33,1,41,9,49,17,57,25
]

# Expansion E (32 -> 48)
E = [
    32,1,2,3,4,5,
    4,5,6,7,8,9,
    8,9,10,11,12,13,
    12,13,14,15,16,17,
    16,17,18,19,20,21,
    20,21,22,23,24,25,
    24,25,26,27,28,29,
    28,29,30,31,32,1
]

# Permutation P (32 -> 32)
P = [
    16,7,20,21,
    29,12,28,17,
    1,15,23,26,
    5,18,31,10,
    2,8,24,14,
    32,27,3,9,
    19,13,30,6,
    22,11,4,25
]

# PC-1 (Key permutation 64 -> 56)
PC1 = [
    57,49,41,33,25,17,9,
    1,58,50,42,34,26,18,
    10,2,59,51,43,35,27,
    19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,
    7,62,54,46,38,30,22,
    14,6,61,53,45,37,29,
    21,13,5,28,20,12,4
]

# PC-2 (56 -> 48) pour sous-clé round
PC2 = [
    14,17,11,24,1,5,
    3,28,15,6,21,10,
    23,19,12,4,26,8,
    16,7,27,20,13,2,
    41,52,31,37,47,55,
    30,40,51,45,33,48,
    44,49,39,56,34,53,
    46,42,50,36,29,32
]

# Shifts (décalages) par round
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# S-Boxes (8 boîtes, 4 lignes x 16 colonnes)
SBOX = [
    # S1
    [
        [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
        [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
        [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
        [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]
    ],
    # S2
    [
        [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
        [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
        [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
        [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]
    ],
    # S3
    [
        [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
        [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
        [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
        [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]
    ],
    # S4
    [
        [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
        [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
        [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
        [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]
    ],
    # S5
    [
        [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
        [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
        [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
        [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]
    ],
    # S6
    [
        [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
        [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
        [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
        [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]
    ],
    # S7
    [
        [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
        [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
        [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
        [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]
    ],
    # S8
    [
        [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
        [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
        [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
        [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ]
]


# -----------------------------
# Fonctions bits
# -----------------------------
def int_to_bits(x, nbits):
    """Convertit int -> liste de bits (0/1) taille nbits"""
    return [(x >> (nbits - 1 - i)) & 1 for i in range(nbits)]

def bits_to_int(bits):
    """Convertit liste de bits -> int"""
    x = 0
    for b in bits:
        x = (x << 1) | b
    return x

def permute(bits, table):
    """Applique une permutation (table 1-indexée DES)"""
    return [bits[i - 1] for i in table]

def left_shift(bits, n):
    """Décalage circulaire à gauche"""
    return bits[n:] + bits[:n]

def xor_bits(a, b):
    return [x ^ y for x, y in zip(a, b)]


# -----------------------------
# Key schedule (génération des 16 sous-clés 48 bits)
# -----------------------------
def generate_round_keys(key64_bits):
    # 1) PC-1 : 64 -> 56
    key56 = permute(key64_bits, PC1)

    # 2) split en C et D (28 bits chacun)
    C = key56[:28]
    D = key56[28:]

    round_keys = []
    for r in range(16):
        # 3) shifts
        C = left_shift(C, SHIFTS[r])
        D = left_shift(D, SHIFTS[r])

        # 4) PC-2 : 56 -> 48
        CD = C + D
        K48 = permute(CD, PC2)
        round_keys.append(K48)

    return round_keys


# -----------------------------
# Fonction f (round function)
# f(R, K) = P( S( E(R) XOR K ) )
# -----------------------------
def sbox_substitution(bits48):
    """48 bits -> 32 bits via 8 S-box"""
    out32 = []
    for i in range(8):
        block6 = bits48[i*6:(i+1)*6]
        row = (block6[0] << 1) | block6[5]
        col = (block6[1] << 3) | (block6[2] << 2) | (block6[3] << 1) | block6[4]
        val = SBOX[i][row][col]  # 0..15
        out32 += int_to_bits(val, 4)
    return out32

def f_function(R32, K48):
    # 1) Expansion E : 32 -> 48
    ER = permute(R32, E)

    # 2) XOR avec sous-clé
    x = xor_bits(ER, K48)

    # 3) S-box : 48 -> 32
    s = sbox_substitution(x)

    # 4) Permutation P : 32 -> 32
    return permute(s, P)


# -----------------------------
# DES Encrypt (1 bloc 64 bits)
# -----------------------------
def des_encrypt_block(plaintext64_bits, key64_bits, verbose=False):
    # 0) Générer les 16 sous-clés
    round_keys = generate_round_keys(key64_bits)

    # 1) IP
    block = permute(plaintext64_bits, IP)
    L = block[:32]
    R = block[32:]

    if verbose:
        print("After IP:", hex(bits_to_int(block)))

    # 2) 16 rounds Feistel
    for r in range(16):
        f = f_function(R, round_keys[r])
        newL = R
        newR = xor_bits(L, f)
        L, R = newL, newR

        if verbose:
            print(f"After Round {r+1} | L={bits_to_int(L):08x} R={bits_to_int(R):08x}")

    # 3) Swap (R16 || L16)
    preoutput = R + L

    # 4) FP
    ciphertext = permute(preoutput, FP)

    return ciphertext


# -----------------------------
# Helpers: entrer en HEX facilement
# -----------------------------
def hex_to_bits64(hex_str):
    x = int(hex_str, 16)
    return int_to_bits(x, 64)

def bits64_to_hex(bits):
    return f"{bits_to_int(bits):016x}"


