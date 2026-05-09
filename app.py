from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Any

from flask import Flask, render_template, request

# --- Imports de TES modules (on ne change pas tes fichiers) ---
from cr.monoalphabetique import cesar, multiplication, affine_generale, permutation
from cr.poly_alphabetique import viginere, hill, transimple, transparcol, tansparposi
from cr.moderne import AES as aes_mod, DES as des_mod
from cr.moderne.par_flot import RC4 as rc4_mod
from cr.asymetrique import RSA as rsa_mod
import itertools
import math
app = Flask(__name__)

@dataclass
class Field:
    name: str
    label: str
    placeholder: str = ""
    help: str = ""

@dataclass
class Algo:
    id: str
    title: str
    fields: List[Field]
    encrypt: Callable[[str, Dict[str, str]], str]
    decrypt: Callable[[str, Dict[str, str]], str]
    notes: str = ""

# -------- Helpers --------
def _get(form: Dict[str, str], key: str, default: str = "") -> str:
    v = form.get(key, default)
    return "" if v is None else str(v)

def _to_int(s: str) -> int:
    return int(s.strip())

def _to_bytes_key(s: str) -> bytes:
    # l'utilisateur entre une clé en texte, on la convertit en bytes utf-8
    return (s or "").encode("utf-8")

def _aes_key_bytes(s: str) -> bytes:
    k = _to_bytes_key(s)
    if len(k) not in (16, 24, 32):
        raise ValueError("Clé invalide: 16, 24 ou 32 caractères (AES-128/192/256).")
    return k

def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")

def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def _hexe(data: bytes) -> str:
    # affichage en hexadécimal (0-9 a-f), sans + / ==
    return data.hex()

def _hexd(s: str) -> bytes:
    # accepte les espaces / retours ligne
    cleaned = (s or "").strip().replace(" ", "").replace("\n", "").replace("\r", "")
    return bytes.fromhex(cleaned)

def _parse_int_list(csv_text: str) -> List[int]:
    # "3,1,2" -> [3,1,2]
    parts = [p.strip() for p in csv_text.replace(";", ",").split(",") if p.strip() != ""]
    return [int(p) for p in parts]

# -------- Wrappers (adaptent l'entrée HTML à tes fonctions) --------
def enc_cesar(message: str, f: Dict[str, str]) -> str:
    cle = _to_int(_get(f, "key"))
    return cesar.cesar_chiffrement(message, cle)

def dec_cesar(message: str, f: Dict[str, str]) -> str:
    cle = _to_int(_get(f, "key"))
    return cesar.cesar_dechiffrement(message, cle)

def enc_mult(message: str, f: Dict[str, str]) -> str:
    cle = _to_int(_get(f, "key"))
    return multiplication.multiplication_chiffrement(message, cle)

def dec_mult(message: str, f: Dict[str, str]) -> str:
    cle = _to_int(_get(f, "key"))
    return multiplication.multiplication_dechiffrement(message, cle)

def enc_affine(message: str, f: Dict[str, str]) -> str:
    a = _to_int(_get(f, "a"))
    b = _to_int(_get(f, "b"))
    return affine_generale.affine_gen_chiff(message, a, b)

def dec_affine(message: str, f: Dict[str, str]) -> str:
    a = _to_int(_get(f, "a"))
    b = _to_int(_get(f, "b"))
    return affine_generale.affine_gen_dechiff(message, a, b)

def enc_perm(message: str, f: Dict[str, str]) -> str:
    # clé = 26 lettres (ex: qwertyuiopasdfghjklzxcvbnm)
    key = _get(f, "key").lower().strip()
    if len(key) != 26 or len(set(key)) != 26:
        raise ValueError("La clé de permutation doit contenir 26 lettres toutes différentes.")
    alphakey = list(key)
    return permutation.permutation_chiffrement(message, alphakey)

def dec_perm(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key").lower().strip()
    if len(key) != 26 or len(set(key)) != 26:
        raise ValueError("La clé de permutation doit contenir 26 lettres toutes différentes.")
    alphakey = list(key)
    return permutation.permutation_dechiffrement(message, alphakey)

def enc_vigenere(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    return viginere.vigenere_chiff(message, key)

def dec_vigenere(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    return viginere.vigenere_dechiff(message, key)

def enc_hill(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    return hill.hill_chiff(message, key)

def dec_hill(message: str, f: Dict[str, str]) -> str:
    # Ici, on considère que l'utilisateur va saisir la clé inverse (affichage côté HTML)
    key = _get(f, "key")
    return hill.hill_dechiff(message, key)

def enc_transposi(message: str, f: Dict[str, str]) -> str:
    bloc = _to_int(_get(f, "bloc"))
    perm = _parse_int_list(_get(f, "perm"))
    return tansparposi.transposi_chiff(message, bloc, perm)

def dec_transposi(message: str, f: Dict[str, str]) -> str:
    bloc = _to_int(_get(f, "bloc"))
    perm = _parse_int_list(_get(f, "perm"))
    return tansparposi.transposi_dechiff(message, bloc, perm)

def enc_perm_bloc(message: str, f: Dict[str, str]) -> str:
    bloc = _to_int(_get(f, "bloc"))
    perm = _parse_int_list(_get(f, "perm"))
    return transimple.permutation_chiff(message, bloc, perm)

def dec_perm_bloc(message: str, f: Dict[str, str]) -> str:
    bloc = _to_int(_get(f, "bloc"))
    perm = _parse_int_list(_get(f, "perm"))
    return transimple.permutation_dechiff(message, bloc, perm)

def enc_trans_col(message: str, f: Dict[str, str]) -> str:
    key = _parse_int_list(_get(f, "key"))
    return transparcol.transpositionparcol_chiff(message, key)

def dec_trans_col(message: str, f: Dict[str, str]) -> str:
    key = _parse_int_list(_get(f, "key"))
    return transparcol.transpositionparcol_dechiff(message, key)

# --- Modernes: on renvoie le ciphertext en HEX pour pouvoir le recoller dans "Déchiffrer" ---
def enc_aes_ecb(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    ct = aes_mod.aes_encrypt(message, key)  # retourne bytes
    return _hexe(ct)

def dec_aes_ecb(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    ct = _hexd(message)
    return aes_mod.aes_decrypt(ct, key)

def enc_des_ecb(message: str, f: Dict[str, str]) -> str:
    key_str = _get(f, "key")
    key = _to_bytes_key(key_str)
    ct = des_mod.des_encrypt(message.encode("utf-8"), key)
    return _hexe(ct)

def dec_des_ecb(message: str, f: Dict[str, str]) -> str:
    key_str = _get(f, "key")
    key = _to_bytes_key(key_str)
    ct = _hexd(message)
    pt = des_mod.des_decrypt(ct, key)
    return pt.decode("utf-8", errors="replace")

def enc_rc4(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    ct = rc4_mod.rc4_encrypt(message, key)
    return _hexe(ct)

def dec_rc4(message: str, f: Dict[str, str]) -> str:
    key = _get(f, "key")
    ct = _hexd(message)
    return rc4_mod.rc4_decrypt(ct, key)

# --- AES modes blocs (clé 16/24/32 bytes). Ici: clé texte -> bytes utf-8 ---
def _factoriser_n_rsa(n: int):
    if n <= 1:
        raise ValueError("n invalide.")
    for p in range(2, int(n ** 0.5) + 1):
        if n % p == 0:
            q = n // p
            return p, q
    raise ValueError("Impossible de factoriser n pour calculer la clé privée.")


def enc_rsa(message: str, f: Dict[str, str]) -> str:
    raw = (message or "").strip()
    if not raw:
        raise ValueError("Le message RSA est obligatoire.")

    e_txt = _get(f, "e").strip()
    n_txt = _get(f, "n").strip()

    if not e_txt or not n_txt:
        raise ValueError("Veuillez entrer la clé publique e et n pour chiffrer avec RSA.")

    m = _to_int(raw)
    e = _to_int(e_txt)
    n = _to_int(n_txt)

    if e <= 1:
        raise ValueError("La valeur de e est invalide.")
    if n <= 1:
        raise ValueError("La valeur de n est invalide.")

    p, q = _factoriser_n_rsa(n)
    phi = (p - 1) * (q - 1)

    if math.gcd(e, phi) != 1:
        raise ValueError("La clé publique est invalide : e doit être premier avec φ(n).")

    d = _inv_mod(e, phi)

    if not (0 <= m < n):
        raise ValueError(f"Le message doit être un entier dans [0, n-1]. Ici n={n}.")

    c = pow(m, e, n)   # RSA: c = m^e mod n
    return f"PUB=({e}, {n});PRIV=({d}, {n});CIPHER={c}"

def dec_rsa(message: str, f: Dict[str, str]) -> str:
    raw = (message or "").strip()
    if not raw:
        raise ValueError("Le message chiffré RSA est obligatoire.")

    n_txt = _get(f, "n").strip()
    d_txt = _get(f, "d").strip()

    if "PRIV=(" in raw:
        priv_part = raw.split("PRIV=(", 1)[1].split(")", 1)[0]
        parts = [x.strip() for x in priv_part.split(",")]
        if len(parts) != 2:
            raise ValueError("Format PRIV invalide.")
        d = _to_int(parts[0])
        n = _to_int(parts[1])
    else:
        if not n_txt or not d_txt:
            raise ValueError("Colle le résultat complet du chiffrement ou saisis n et d.")
        n = _to_int(n_txt)
        d = _to_int(d_txt)

    if "CIPHER=" in raw:
        raw = raw.split("CIPHER=", 1)[1].strip()

    c = _to_int(raw)

    if n <= 1:
        raise ValueError("n invalide.")
    if not (0 <= c < n):
        raise ValueError("Le cipher doit être un entier dans [0, n-1].")

    m = pow(c, d, n)   # RSA: m = c^d mod n
    return f"MESSAGE={m}"

ALGO_LIST: List[Algo] = [
    Algo(
        id="cesar",
        title="César",
        fields=[Field("key", "Clé (entier)", "3")],
        encrypt=enc_cesar,
        decrypt=dec_cesar,
        notes="Clé = décalage (ex: 3)."
    ),
    Algo(
        id="multiplication",
        title="Multiplication (mod 26)",
        fields=[Field("key", "Clé (entier)", "5", "La clé doit être inversible mod 26 (ex: 5, 7, 11, 17, 19, 23, 25).")],
        encrypt=enc_mult,
        decrypt=dec_mult
    ),
    Algo(
        id="affine",
        title="Affine générale",
        fields=[
            Field("a", "a (entier)", "5", "a doit être inversible mod 26."),
            Field("b", "b (entier)", "8"),
        ],
        encrypt=enc_affine,
        decrypt=dec_affine
    ),
    Algo(
        id="permutation",
        title="Permutation / Substitution",
        fields=[Field("key", "Clé (26 lettres)", "qwertyuiopasdfghjklzxcvbnm")],
        encrypt=enc_perm,
        decrypt=dec_perm
    ),
    Algo(
        id="vigenere",
        title="Vigenère",
        fields=[Field("key", "Clé (lettres)", "secret")],
        encrypt=enc_vigenere,
        decrypt=dec_vigenere
    ),
    Algo(
        id="hill",
        title="Hill",
        fields=[Field("key", "Clé (longueur carré parfait)", "gybnqkurp")],
        encrypt=enc_hill,
        decrypt=dec_hill,
        notes="En chiffrement: clé normale. En déchiffrement: l'utilisateur doit saisir la clé inverse."
    ),
    Algo(
        id="transposition_position",
        title="Transposition par positions",
        fields=[
            Field("bloc", "Taille bloc (entier)", "3"),
            Field("perm", "Permutation (csv)", "3,1,2", "Ex: 3,1,2"),
        ],
        encrypt=enc_transposi,
        decrypt=dec_transposi
    ),
    Algo(
        id="permutation_bloc",
        title="Permutation par blocs",
        fields=[
            Field("bloc", "Taille bloc (entier)", "4"),
            Field("perm", "Permutation (csv)", "2,4,1,3"),
        ],
        encrypt=enc_perm_bloc,
        decrypt=dec_perm_bloc
    ),
    Algo(
        id="transposition_colonnes",
        title="Transposition par colonnes",
        fields=[Field("key", "Clé (csv)", "3,1,2")],
        encrypt=enc_trans_col,
        decrypt=dec_trans_col
    ),
    Algo(
        id="aes",
        title="AES",
        fields=[Field("key", "Clé (16/24/32 chars)", "thisis16byteskey")],
        encrypt=enc_aes_ecb,
        decrypt=dec_aes_ecb,
    ),
    Algo(
        id="des",
        title="DES",
        fields=[Field("key", "Clé (8 chars)", "password")],
        encrypt=enc_des_ecb,
        decrypt=dec_des_ecb,
    ),
    Algo(
        id="rc4",
        title="RC4",
        fields=[Field("key", "Clé (texte)", "secret")],
        encrypt=enc_rc4,
        decrypt=dec_rc4,
    ),
Algo(
       id="rsa",
        title="RSA ",
       fields=[
         Field("n","n", ""),
         Field("e","e", ""),
         Field("d", "d" ,""),
          ],
        encrypt=enc_rsa,
        decrypt=dec_rsa,
    ),
]

ALGO_BY_ID: Dict[str, Algo] = {a.id: a for a in ALGO_LIST}

@app.get("/")
def home():
    return render_template("index.html", algos=ALGO_LIST)

@app.route("/algo/<algo_id>", methods=["GET", "POST"])
def algo_page(algo_id: str):
    algo = ALGO_BY_ID.get(algo_id)
    if not algo:
        return "Algo not found", 404

    result = ""
    error = ""

    if request.method == "POST":
        message = request.form.get("message", "") or ""
        mode = request.form.get("mode", "encrypt") or "encrypt"
        form_fields = {f.name: (request.form.get(f.name, "") or "") for f in algo.fields}

        try:
            if mode == "encrypt":
                result = algo.encrypt(message, form_fields)
            else:
                result = algo.decrypt(message, form_fields)
        except Exception as e:
            error = str(e)

    # ✅ AJOUT: envoyer un flag pour le template (Hill ou pas)
    is_hill = (algo_id == "hill")
    return render_template("algo.html", algo=algo, result=result, error=error, is_hill=is_hill)

# ---------------- Cryptanalyse (simple) ----------------
import string as _string
import collections as _collections
import math as _math

_ALPHA = _string.ascii_lowercase

_EN_FREQ = {
    'a': 0.08167,'b':0.01492,'c':0.02782,'d':0.04253,'e':0.12702,'f':0.02228,'g':0.02015,'h':0.06094,
    'i':0.06966,'j':0.00153,'k':0.00772,'l':0.04025,'m':0.02406,'n':0.06749,'o':0.07507,'p':0.01929,
    'q':0.00095,'r':0.05987,'s':0.06327,'t':0.09056,'u':0.02758,'v':0.00978,'w':0.02360,'x':0.00150,
    'y':0.01974,'z':0.00074
}

def _clean_letters(s: str) -> str:
    return ''.join([c.lower() for c in (s or "") if c.isalpha()])

def _caesar_dec_text(ct: str, k: int) -> str:
    out = []
    for ch in (ct or ""):
        if ch.isalpha():
            base = 'a' if ch.islower() else 'A'
            out.append(chr((ord(ch) - ord(base) - k) % 26 + ord(base)))
        else:
            out.append(ch)
    return ''.join(out)


def _egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x, y = _egcd(b, a % b)
    return (g, y, x - (a // b) * y)

def _inv_mod(a: int, m: int) -> int:
    a = a % m
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("Pas d'inverse modulaire")
    return x % m

def _affine_dec_text(ct: str, a: int, b: int) -> str:
    """Déchiffrement affine: p = inv(a) * (c - b) mod 26"""
    inva = _inv_mod(a, 26)
    out = []
    for ch in (ct or ""):
        if ch.isalpha():
            base = 'a' if ch.islower() else 'A'
            c = ord(ch.lower()) - 97
            p = (inva * (c - b)) % 26
            out.append(chr(ord(base) + p))
        else:
            out.append(ch)
    return ''.join(out)

def _score_english(text: str) -> float:
    """Score bas = meilleur (chi-square)."""
    letters = _clean_letters(text)
    if not letters:
        return 1e18
    cnt = _collections.Counter(letters)
    return _chi_squared(cnt, len(letters))

def _valid_a_values():
    return [a for a in range(1, 26) if _math.gcd(a, 26) == 1]

def _top_letters(text: str, k: int = 6):
    letters = _clean_letters(text)
    cnt = _collections.Counter(letters)
    return [ch for ch, _ in cnt.most_common(k)]

def _caesar_freq_candidates(ct: str, top: int = 5):
    # On suppose que la lettre la plus fréquente correspond à 'e' (heuristique)
    tops = _top_letters(ct, k=3)
    candidates = []
    for ch in tops:
        shift = (ord(ch) - ord('e')) % 26
        pt = _caesar_dec_text(ct, shift)
        candidates.append({"key": shift, "plaintext": pt, "score": _score_english(pt)})
    candidates.sort(key=lambda x: x["score"])
    return candidates[:top]

def _affine_freq_candidates(ct: str, top: int = 8):
    # Heuristique 2 lettres: les plus fréquentes -> (e,t,a,o,i,n)
    common_plain = ['e','t','a','o','i','n']
    top_c = _top_letters(ct, k=4)
    candidates=[]
    # p1 != p2
    for c1, c2 in itertools.permutations(top_c, 2):
        C1, C2 = ord(c1)-97, ord(c2)-97
        for p1, p2 in itertools.permutations(common_plain, 2):
            P1, P2 = ord(p1)-97, ord(p2)-97
            try:
                a = ((C1 - C2) * _inv_mod(P1 - P2, 26)) % 26
                if _math.gcd(a, 26) != 1:
                    continue
                b = (C1 - a * P1) % 26
                pt = _affine_dec_text(ct, a, b)
                candidates.append({"a": a, "b": b, "plaintext": pt, "score": _score_english(pt)})
            except Exception:
                continue
    # compléter avec brute top scorée (au cas où)
    for a in _valid_a_values():
        for b in range(26):
            pt=_affine_dec_text(ct, a, b)
            candidates.append({"a":a,"b":b,"plaintext":pt,"score":_score_english(pt)})
    # trier / dédoublonner (a,b)
    seen=set()
    uniq=[]
    for c in sorted(candidates, key=lambda x: x["score"]):
        key=(c["a"],c["b"])
        if key in seen: 
            continue
        seen.add(key)
        uniq.append(c)
        if len(uniq) >= top:
            break
    return uniq

def _index_of_coincidence(s: str) -> float:
    s = _clean_letters(s)
    n = len(s)
    if n < 2:
        return 0.0
    cnt = _collections.Counter(s)
    return sum(v*(v-1) for v in cnt.values()) / (n*(n-1))

def _chi_squared(obs: dict, n: int) -> float:
    chi = 0.0
    for ch in _ALPHA:
        o = obs.get(ch, 0)
        e = _EN_FREQ[ch] * n
        chi += (o - e) ** 2 / (e if e > 0 else 1)
    return chi

def _best_caesar_shift_for_slice(s: str) -> int:
    s = _clean_letters(s)
    if not s:
        return 0
    best_k = 0
    best_chi = 1e18
    for k in range(26):
        dec = _caesar_dec_text(s, k)
        cnt = _collections.Counter(dec)
        chi = _chi_squared(cnt, len(dec))
        if chi < best_chi:
            best_chi = chi
            best_k = k
    return best_k

def _vigenere_decrypt(ct: str, key: str) -> str:
    if not key:
        return ct
    out = []
    ki = 0
    for ch in (ct or ""):
        if ch.isalpha():
            k = ord(key[ki % len(key)].lower()) - 97
            base = 'a' if ch.islower() else 'A'
            out.append(chr((ord(ch) - ord(base) - k) % 26 + ord(base)))
            ki += 1
        else:
            out.append(ch)
    return ''.join(out)

def _guess_vigenere(ct: str, max_len: int = 12):
    letters = _clean_letters(ct)
    if not letters:
        return "", ct, []
    ic_list = []
    for m in range(1, max_len + 1):
        slices = [''.join(letters[i::m]) for i in range(m)]
        ic = sum(_index_of_coincidence(sl) for sl in slices) / m
        ic_list.append((m, ic))
    best_m = max(ic_list, key=lambda x: x[1])[0]

    key_chars = []
    for i in range(best_m):
        sl = ''.join(letters[i::best_m])
        k = _best_caesar_shift_for_slice(sl)  # 0=a, 1=b, ...
        key_chars.append(chr(97 + k))
    key = ''.join(key_chars)
    pt = _vigenere_decrypt(ct, key)
    return key, pt, ic_list

@app.route("/cryptanalyse", methods=["GET", "POST"])
def cryptanalyse_page():
    """
    Page simple de cryptanalyse (niveau TP) :
    - César : brute force et analyse fréquentielle (heuristique)
    - Affine : analyse fréquentielle (heuristique)
    - Analyse de fréquence (substitution) : statistiques des lettres
    """
    result = None
    error = ""
    analysis_type = request.form.get("analysis_type", "cesar_bruteforce")
    text = request.form.get("text", "")

    try:
        if request.method == "POST":
            if analysis_type == "cesar_bruteforce":
                rows = [{"key": k, "plaintext": _caesar_dec_text(text, k)} for k in range(26)]
                result = {"type": "cesar_bruteforce", "rows": rows}


            elif analysis_type == "cesar_freq":
                rows = _caesar_freq_candidates(text, top=5)
                result = {"type": "cesar_freq", "rows": rows}


            elif analysis_type == "affine_freq":
                rows = _affine_freq_candidates(text, top=10)
                result = {"type": "affine_freq", "rows": rows}

            elif analysis_type == "frequency":
                letters = _clean_letters(text)
                cnt = _collections.Counter(letters)
                total = len(letters) if len(letters) > 0 else 1
                rows = [{"letter": ch, "count": cnt.get(ch, 0), "pct": round(cnt.get(ch, 0) * 100 / total, 2)} for ch in _ALPHA]
                rows.sort(key=lambda x: x["count"], reverse=True)
                result = {"type": "frequency", "total": len(letters), "rows": rows}

    except Exception as e:
        error = str(e)

    return render_template("cryptanalyse.html", result=result, error=error)

if __name__ == "__main__":
    app.run(debug=True)
