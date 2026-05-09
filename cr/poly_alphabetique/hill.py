import numpy as np

# Convertir texte <-> nombres
def texte_vers_nombre(text):
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    return [alphabet.index(c.lower()) for c in text if c.isalpha()]

def nombre_vers_texte(numbers):
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    return "".join(alphabet[n % 26] for n in numbers)

# Trouver l'inverse modulaire
def inv_mod(a, m):
    for i in range(1, m):
        if (a * i) % m == 1:
            return i
    raise ValueError(f"{a} n'a pas d'inverse modulo {m}")

# Créer matrice carrée de clé
def cree_matrice_cle(key):
    n = int(len(key) ** 0.5)
    if n * n != len(key):
        raise ValueError("La longueur de la clé doit être un carré parfait")
    key_numbers = texte_vers_nombre(key)
    return np.array(key_numbers).reshape(n, n)

# Chiffrement Hill
def hill_chiff(message, key):
    key_matrix = cree_matrice_cle(key)
    n = key_matrix.shape[0]

    # Préparer le texte (padding avec 'x')
    message_numbers = texte_vers_nombre(message)
    while len(message_numbers) % n != 0:
        message_numbers.append(texte_vers_nombre('x')[0])

    # Chiffrement par blocs
    result_numbers = []
    for i in range(0, len(message_numbers), n):
        bloc = np.array(message_numbers[i:i+n])
        cipher_bloc = key_matrix.dot(bloc) % 26
        result_numbers.extend(cipher_bloc.tolist())

    return nombre_vers_texte(result_numbers)

# Déchiffrement Hill
def hill_dechiff(message, key):
    key_matrix = cree_matrice_cle(key)
    n = key_matrix.shape[0]

    # Calculer l'inverse modulo 26 de la matrice clé
    det = int(round(np.linalg.det(key_matrix))) % 26
    det_inv = inv_mod(det, 26)
    key_matrix_mod_inv = (
        det_inv * np.round(det * np.linalg.inv(key_matrix)).astype(int) % 26
    )

    # Préparer le texte
    message_numbers = texte_vers_nombre(message)

    # Déchiffrement par blocs
    result_numbers = []
    for i in range(0, len(message_numbers), n):
        bloc = np.array(message_numbers[i:i+n])
        plain_bloc = key_matrix_mod_inv.dot(bloc) % 26
        result_numbers.extend(plain_bloc.astype(int).tolist())

    return nombre_vers_texte(result_numbers)
MOD = 26

def egcd(a, b):
    # extended gcd: retourne (g, x, y) tel que ax + by = g
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(a, m=MOD):
    a = a % m
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError(f"Pas d'inverse mod {m} pour {a} (det non inversible).")
    return x % m

def letters_to_numbers(s):
    s = "".join([c.lower() for c in s if c.isalpha()])
    return [ord(c) - ord('a') for c in s]

def chunk_to_matrix(nums, n):
    # nums longueur = n*n
    return [nums[i*n:(i+1)*n] for i in range(n)]

def det_matrix(A):
    # déterminant (entier) par récursion (suffisant pour n=2..4)
    n = len(A)
    if n == 1:
        return A[0][0]
    if n == 2:
        return A[0][0]*A[1][1] - A[0][1]*A[1][0]
    det = 0
    for j in range(n):
        det += ((-1)**j) * A[0][j] * det_matrix(minor(A, 0, j))
    return det

def minor(A, r, c):
    return [
        [A[i][j] for j in range(len(A)) if j != c]
        for i in range(len(A)) if i != r
    ]

def adjugate(A):
    # adj(A) = transpose(cofactor(A))
    n = len(A)
    cof = [[0]*n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            cof[i][j] = ((-1)**(i+j)) * det_matrix(minor(A, i, j))
    # transpose
    return [[cof[j][i] for j in range(n)] for i in range(n)]

def mat_mod(A, m=MOD):
    return [[x % m for x in row] for row in A]

def mat_mul_scalar(A, k, m=MOD):
    return [[(k * x) % m for x in row] for row in A]

def key_inverse_matrix(key_text, m=MOD):
    nums = letters_to_numbers(key_text)
    L = len(nums)
    n = int(L ** 0.5)
    if n*n != L:
        raise ValueError("Clé Hill invalide: longueur doit être un carré parfait (4, 9, 16...).")

    K = chunk_to_matrix(nums, n)
    det = det_matrix(K) % m
    det_inv = modinv(det, m)   # peut lever erreur si non inversible

    adj = adjugate(K)
    invK = mat_mul_scalar(mat_mod(adj, m), det_inv, m)
    return invK  # matrice n*n inverse mod 26