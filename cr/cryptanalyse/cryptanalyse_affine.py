import string
from collections import Counter
alphabet = string.ascii_uppercase

#inverse modulaire
def mod_inverse(a,m):
    for i in range(m):
        if(a*i)%m ==1:
            return i
    return None

#dechiffrement affine

def dechiffrement_affine(cipher,a,b):
    inv=mod_inverse(1,26)    
    result =""
    for c in cipher:
        if c in alphabet:
            y=alphabet.index(c)
            x=(inv*(y-b))%26
            result += alphabet[x]
        else:
            result += c    
    return result
#force brute
def force_brute_affine(cipher):
    A_values =[1,3,5,7,9,11,15,17,19,21,23,25]

    print("resultat de force brute :\n")
    for a in A_values:
        for b in range(26):
            print("a =",a,"b = ",b)
            print(dechiffrement_affine(cipher,a,b))
            print()

#analyse de frequence
def analyse_frequence_affine(cipher):
    cipher = cipher.upper()            
    freq =Counter(c for c in cipher if c in alphabet)
    most_common=freq.most_common(1)[0][0]
    print("Most frequent letter: ",most_common)

    c_index =alphabet.index(most_common)
    e_index = alphabet.index("E")

    A_values =[1,3,5,7,9,11,15,17,19,21,23,25]
    print("\n cles possibles : \n")
    for a in A_values:
        inv = mod_inverse(a,26)
        if inv is None:
            continue
        b=(c_index - a * e_index)%26

        print("a = ",a,"b = ",b)
        print(dechiffrement_affine(cipher,a,b))
        print()
        

