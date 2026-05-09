def inverse(a):
    for i in range(1,26):
        if (a*i)%26==1:
            return i
    raise ValueError(f"{a}n'a pas d'invere modulo 26")    

def multiplication_chiffrement(message,cle):
     alphabet="abcdefghijklmnopqrstuvwxyz"
     result=""
     
     for car in message:
         if car.isalpha():
                
            maj=car.isupper()
            
            x= alphabet.index(car.lower())
            
            y=(x*cle)%26
            
            lettre=alphabet[y]
            if maj:
                lettre=lettre.upper()
                result+=lettre
            else:
                result+=lettre
     return result
 
def multiplication_dechiffrement(message,cle):
    alphabet="abcdefghijklmnopqrstuvwxyz"
    result=""
   
    for car in message :
        if car.isalpha():
            maj=car.isupper()
            y= alphabet.index(car.lower())
            x=(inverse(cle)*y)%26
            lettre=alphabet[x]
            if maj:
                lettre=lettre.upper()
                result+=lettre
            else:
                result+=lettre
    return result

            
    
        

        
