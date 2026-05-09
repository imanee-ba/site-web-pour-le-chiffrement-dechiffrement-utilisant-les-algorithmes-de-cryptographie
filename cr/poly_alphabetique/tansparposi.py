def creer_permutation():
    bloc = int(input("Taille du bloc : "))

    tab1 = list(range(1, bloc + 1))
    tab2 = []

    i = 0
    while i < bloc:
        w = int(input(f"Position pour {tab1[i]} : "))
        if w in tab2 or w not in tab1:
            print("Position invalide ou déjà utilisée")
        else:
            tab2.append(w)
            i += 1

    return bloc, tab2


def transposi_chiff(message, bloc, tab2):
    # enlever espaces
    tabtxt1 = [c for c in message if c != " "]

    # padding
    if len(tabtxt1) % bloc != 0:
        padding = bloc - (len(tabtxt1) % bloc)
        tabtxt1 += ["?"] * padding

    p = len(tabtxt1) // bloc
    tabtxt2 = [0] * (p * bloc)

    j = 0
    while j < p:
        tabtxt3 = []
        for i in range(bloc):
            tabtxt3.append(tabtxt1[j * bloc + i])

        i = 0
        while i < bloc:
            tabtxt2[j * bloc + (tab2[i] - 1)] = tabtxt3[i]
            i += 1
        j += 1

    return "".join(tabtxt2)


def transposi_dechiff(message, bloc, tab2):
    tabtxt2 = list(message)
    p = len(tabtxt2) // bloc
    tabtxt4 = [0] * (p * bloc)
    dtxt = ""

    j = 0
    while j < p:
        tabtxt3 = []
        for i in range(bloc):
            tabtxt3.append(tabtxt2[j * bloc + i])

        i = 0
        while i < bloc:
            for k in range(bloc):
                if tab2[k] - 1 == i:
                    tabtxt4[j * bloc + i] = tabtxt3[k]
            dtxt += tabtxt4[j * bloc + i]
            i += 1
        j += 1

    return dtxt
