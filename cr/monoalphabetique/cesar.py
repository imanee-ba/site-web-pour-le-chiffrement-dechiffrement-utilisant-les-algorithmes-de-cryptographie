def cesar_chiffrement(message,cle):
    alphabet="abcdefghijklmnopqrstuvwxyz"
    result=""
    for car in message:
        if car.isalpha():
            
            maj=car.isupper()
            
            x= alphabet.index(car.lower())
            
            y=(x+cle)%26
            
            lettre=alphabet[y]
            if maj:
                lettre=lettre.upper()
                result+=lettre
            else:
                result+=lettre
    return result

def cesar_dechiffrement(message,cle):
     alphabet="abcdefghijklmnopqrstuvwxyz"
     result=""
     for car in message:
         if car.isalpha():
             maj=car.isupper()
             y=alphabet.index(car.lower())
             x=(y-cle)%26
             lettre=alphabet[x]
             if maj:
                 lettre=lettre.upper()
                 result+=lettre
             else:
                 result+=lettre
     return result                
             
    
