alpha = list("abcdefghijklmnopqrstuvwxyz")


def creer_cle():
    """Demande à l'utilisateur de créer la table de substitution"""
    alphakey = []
    i = 0

    while i < 26:
        x = input(f"Lettre qui remplace {alpha[i]} : ").lower()

        if x in alphakey or x not in alpha:
            print("Lettre déjà utilisée ou invalide. Réessaie.")
        else:
            alphakey.append(x)
            i += 1

    print("\nTable de substitution :")
    print(" ".join(alpha))
    print(" ".join(alphakey))
    print()

    return alphakey


def permutation_chiffrement(message, alphakey):
    result = ""
    for m in message.lower():
        if m in alpha:
            result += alphakey[alpha.index(m)]
        else:
            result += m
    return result


def permutation_dechiffrement(message, alphakey):
    result = ""
    for m in message.lower():
        if m in alphakey:
            result += alpha[alphakey.index(m)]
        else:
            result += m
    return result
