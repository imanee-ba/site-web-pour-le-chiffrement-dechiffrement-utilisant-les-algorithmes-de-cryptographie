# ------------------ TRANSPOSTION PAR COLONNES ------------------

def transpositionparcol_chiff(message: str, key: list) -> str:
    
    text = message.replace(" ", "")
    cols = len(key)

    # padding
    while len(text) % cols != 0:
        text += "?"

    rows = len(text) // cols

    # création de la matrice
    matrix = []
    k = 0
    for r in range(rows):
        row = []
        for c in range(cols):
            row.append(text[k])
            k += 1
        matrix.append(row)

    # chiffrement
    cipher = ""
    for num in sorted(key):
        col = key.index(num)
        for r in range(rows):
            cipher += matrix[r][col]

    return cipher


def transpositionparcol_dechiff(cipher_text: str, key: list) -> str:
   
    cols = len(key)
    rows = len(cipher_text) // cols
    plain = [""] * (rows * cols)
    k = 0

    for num in sorted(key):
        col = key.index(num)
        for r in range(rows):
            plain[r*cols + col] = cipher_text[k]
            k += 1

    return "".join(plain)
