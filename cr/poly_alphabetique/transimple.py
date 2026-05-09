
def permutation_chiff(message, bloc, tab2):
    
    # enlever espaces
    tabtxt1 = [c for c in message if c != " "]

    # padding
    while len(tabtxt1) % bloc != 0:
        tabtxt1.append("?")

    p = len(tabtxt1) // bloc
    tabtxt2 = []

    for j in range(p):
        tabtxt3 = [tabtxt1[j*bloc + i] for i in range(bloc)]
        for i in range(bloc):
            tabtxt2.append(tabtxt3[tab2[i]-1])

    return "".join(tabtxt2)


def permutation_dechiff(message_chiffre, bloc, tab2):
   
    tabtxt2 = list(message_chiffre)
    p = len(tabtxt2) // bloc
    tabtxt4 = [""] * len(tabtxt2)
    dtxt = ""

    for j in range(p):
        tabtxt3 = [tabtxt2[j*bloc + i] for i in range(bloc)]
        for i in range(bloc):
            for k in range(bloc):
                if tab2[k] - 1 == i:
                    tabtxt4[j*bloc + i] = tabtxt3[k]
            dtxt += tabtxt4[j*bloc + i]

    return dtxt
