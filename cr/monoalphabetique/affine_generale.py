def inverse(a):
    for i in range(1, 26):
        if (a * i) % 26 == 1:
            return i
    raise ValueError(f"{a} n'a pas d'inverse modulo 26")


def affine_gen_chiff(message, a, b):
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    result = ""

    for car in message:
        if car.isalpha():
            maj = car.isupper()
            x = alphabet.index(car.lower())
            y = (a * x + b) % 26
            lettre = alphabet[y]

            if maj:
                lettre = lettre.upper()
            result += lettre
        else:
            result += car

    return result


def affine_gen_dechiff(message, a, b):
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    result = ""

    for car in message:
        if car.isalpha():
            maj = car.isupper()
            y = alphabet.index(car.lower())
            x = inverse(a) * (y - b) % 26
            lettre = alphabet[x]

            if maj:
                lettre = lettre.upper()
            result += lettre
        else:
            result += car

    return result