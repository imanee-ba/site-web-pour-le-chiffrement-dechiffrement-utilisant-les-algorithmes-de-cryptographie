import string

alphabet = string.ascii_lowercase

def dechiffrement_cesar(texte,cle):
    resultat=""
    for c in texte:
        if c.lower() in alphabet:
            index =alphabet.index(c.lower())
            new_index = (index - cle) % 26
            if c.isupper():
                resultat +=alphabet[new_index].upper()
            else:
                resultat +=alphabet[new_index].upper()
        else:
                resultat += c
    return resultat
 #force brute
def force_brute_cesar(texte):
     resultats = []
     for cle in range(26):
          tentative = dechiffrement_cesar(texte,cle)
          resultats.append((cle,tentative))
     return resultats

#analyse de frequence

def analyse_frequence_cesar(texte):
     texte = texte.lower()

     freqs ={}
     for c in texte:
          if c in alphabet:
               freqs[c]=freqs.get(c, 0)+1
     if not freqs:
          return[]          
     lettre_plus_frequente =max(freqs,key=freqs.get)

     cle_probable =(alphabet.index(lettre_plus_frequente) - alphabet.index('e'))%26
     texte_dechiffre =dechiffrement_cesar(texte,cle_probable)
     return cle_probable,texte_dechiffre


            
