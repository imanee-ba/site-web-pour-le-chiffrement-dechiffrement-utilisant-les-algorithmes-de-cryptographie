import random
from math import gcd

def mod_inverse(e, phi):
    for d in range(1,phi):
        if(d*e)%phi ==1:
            return d
    return None

def premier(n):
    if n <2:
        return False
    for i in range(2,int(n**0.5)+1):
     if n%i ==0:
        return False
    return True

def generer_premier():
    while True:
        n=random.randint(50,100)
        if premier(n):
            return n
        
def generer_cle():
    p=generer_premier()
    q=generer_premier()
    while q== p:
        q=generer_premier()
    n=p*q
    phi=(p-1)*(q-1)
    e=random.randint(2,phi-1)
    while gcd(e,phi)!=1:
        e = random.randint(2,phi-1)
    d = mod_inverse(e,phi)

    cle_publique=(e,n)
    cle_privee=(d,n)
    return cle_publique,cle_privee

def chiffrer(message,cle_publique):
    e,n =cle_publique
    chiffrer=[pow(ord(c),e,n) for c in message]
    return chiffrer

def dechiffrer(message_chiff,cle_privee):
    d,n =cle_privee
    texte =''.join([chr(pow(c,d,n))for c in message_chiff])
    return texte


