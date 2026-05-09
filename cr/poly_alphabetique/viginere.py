def vigenere_chiff(message, cle):
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    result = ""
    cle = "".join([c for c in cle.lower() if c.isalpha()])  # garder que les lettres

    j = 0
    for car in message:
        if car.isalpha():
            maj = car.isupper()
            x = alphabet.index(car.lower())
            k = alphabet.index(cle[j % len(cle)])
            y = (x + k) % 26
            lettre = alphabet[y]
            if maj:
                lettre = lettre.upper()
            result += lettre
            j += 1  # incrémenter seulement quand on utilise une lettre
        else:
            result += car  # conserver espaces, chiffres, ponctuation

    return result


def vigenere_dechiff(message, cle):
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    result = ""
    cle = "".join([c for c in cle.lower() if c.isalpha()])  # garder que les lettres
    j = 0
    for car in message:
        if car.isalpha():
            maj = car.isupper()
            y = alphabet.index(car.lower())
            k = alphabet.index(cle[j % len(cle)])
            x = (y - k) % 26
            lettre = alphabet[x]
            if maj:
                lettre = lettre.upper()
            result += lettre
            j += 1
        else:
            result += car

    return result
