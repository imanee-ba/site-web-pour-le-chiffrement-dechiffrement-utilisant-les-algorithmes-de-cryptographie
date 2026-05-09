# Crypto WebApp (Flask) - Localhost

## 1) Installation
```bash
pip install -r requirements.txt
```

## 2) Lancer
```bash
python app.py
```

Ouvre: http://127.0.0.1:5000

## Notes
- AES/DES/RC4: le chiffrement renvoie du Base64 (copie/colle pour déchiffrer).
- AES modes (CBC/CFB/OFB/CTR): le chiffrement renvoie `iv(or nonce):cipher` en Base64.
