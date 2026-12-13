"""
Firme cieche RSA (RFC 9474, variante RSABSSA-SHA384-PSS-Randomized).

Una firma cieca permette al firmatario (il SA) di firmare un messaggio senza
vederlo. Il richiedente (il client dell'elettore) ottiene così una firma valida
su un messaggio che il firmatario non ha mai letto: il SA può verificare che
l'elettore sia autorizzato, ma non potrà mai collegare il token firmato
all'identità dell'elettore, nemmeno colludendo con l'AE.

Protocollo (RFC 9474, sezione 4):

1. Blind     (client): sceglie un prefisso casuale di 32 byte, codifica
             prefisso || messaggio con EMSA-PSS e lo moltiplica per r^e mod n,
             dove r è un fattore casuale invertibile. Il risultato (messaggio
             accecato) non rivela nulla del messaggio.
2. BlindSign (SA): eleva il messaggio accecato alla d mod n.
3. Finalize  (client): moltiplica per r^-1 mod n, ottenendo una normale firma
             RSASSA-PSS sul messaggio, e la verifica prima di usarla.
4. Verify    (chiunque): è la verifica standard RSASSA-PSS (SHA-384, MGF1,
             salt di 48 byte) su prefisso || messaggio.

La firma finale è una firma RSA-PSS ordinaria: per verificarla basta la libreria
`cryptography`. Qui si implementano a mano solo le tre operazioni che la libreria
non espone (codifica EMSA-PSS con salt scelto, accecamento e firma grezza).

AVVERTENZA (RFC 9474, sezione 6.1): la chiave che firma alla cieca deve essere
dedicata. Poiché il firmatario non vede cosa firma, chi ha accesso al servizio
può farsi firmare qualunque messaggio: usare la stessa chiave per altro (ad
esempio per firmare i blocchi del registro) permetterebbe di falsificare quelle
firme.
"""

import hashlib
import secrets
from math import gcd
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

HASH = hashlib.sha384
H_LEN = 48        # lunghezza dell'hash SHA-384
SALT_LEN = 48     # RSABSSA-SHA384-PSS: salt lungo quanto l'hash
PREFIX_LEN = 32   # prefisso casuale della variante "Randomized"


def _mgf1(seed: bytes, length: int) -> bytes:
    """MGF1 (RFC 8017, appendice B.2.1) con SHA-384."""
    out = b""
    counter = 0
    while len(out) < length:
        out += HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _emsa_pss_encode(message: bytes, em_bits: int, salt: bytes) -> bytes:
    """EMSA-PSS-ENCODE (RFC 8017, sezione 9.1.1) con salt fornito dal chiamante."""
    em_len = (em_bits + 7) // 8
    if em_len < H_LEN + len(salt) + 2:
        raise ValueError("modulo troppo corto per la codifica PSS")
    m_hash = HASH(message).digest()
    h = HASH(b"\x00" * 8 + m_hash + salt).digest()
    db = b"\x00" * (em_len - len(salt) - H_LEN - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, _mgf1(h, em_len - H_LEN - 1)))
    unused_bits = 8 * em_len - em_bits
    masked = bytes([masked[0] & (0xFF >> unused_bits)]) + masked[1:]
    return masked + h + b"\xbc"


def _modulus_length(public_key: RSAPublicKey) -> int:
    return (public_key.public_numbers().n.bit_length() + 7) // 8


def blind(public_key: RSAPublicKey, message: bytes) -> Tuple[bytes, bytes, int]:
    """
    Accieca un messaggio (RFC 9474, sezione 4.1).

    Returns:
        (prefix, blinded_msg, inv): il prefisso casuale (da conservare e
        pubblicare con la firma), il messaggio accecato da inviare al
        firmatario e l'inverso del fattore di accecamento (segreto del
        richiedente, necessario per finalizzare la firma).
    """
    n = public_key.public_numbers().n
    prefix = secrets.token_bytes(PREFIX_LEN)
    while True:
        r = secrets.randbelow(n - 2) + 2
        if gcd(r, n) == 1:
            break
    blinded, inv = _blind_with(public_key, prefix + message, secrets.token_bytes(SALT_LEN), r)
    return prefix, blinded, inv


def _blind_with(public_key: RSAPublicKey, input_msg: bytes, salt: bytes, r: int) -> Tuple[bytes, int]:
    """
    Parte deterministica di Blind, con salt e fattore di accecamento dati.

    Usata da blind() con valori casuali e dal test di conformità con i valori
    fissi dei vettori della RFC 9474. Non va chiamata con valori riutilizzati o
    prevedibili: l'accecamento perderebbe la sua segretezza.
    """
    numbers = public_key.public_numbers()
    n, e = numbers.n, numbers.e
    m = int.from_bytes(_emsa_pss_encode(input_msg, n.bit_length() - 1, salt), "big")
    if gcd(m, n) != 1:
        raise ValueError("messaggio codificato non invertibile modulo n")
    blinded = (m * pow(r, e, n)) % n
    return blinded.to_bytes(_modulus_length(public_key), "big"), pow(r, -1, n)


def blind_sign(private_key: RSAPrivateKey, blinded_msg: bytes) -> bytes:
    """
    Firma un messaggio accecato (RFC 9474, sezione 4.2).

    Il firmatario non vede il messaggio: controlla solo che il valore sia un
    intero valido modulo n ed esegue l'operazione RSA con la chiave privata.
    """
    numbers = private_key.private_numbers()
    n, e, d = numbers.public_numbers.n, numbers.public_numbers.e, numbers.d
    k = (n.bit_length() + 7) // 8
    if len(blinded_msg) != k:
        raise ValueError("lunghezza del messaggio accecato non valida")
    m = int.from_bytes(blinded_msg, "big")
    if m >= n:
        raise ValueError("messaggio accecato non inferiore al modulo")
    s = pow(m, d, n)
    if pow(s, e, n) != m:  # protezione da errori di calcolo (RFC 9474, sez. 4.2)
        raise ValueError("firma cieca non verificabile")
    return s.to_bytes(k, "big")


def verify(public_key: RSAPublicKey, prefix: bytes, message: bytes, signature: bytes) -> bool:
    """Verifica standard RSASSA-PSS (SHA-384, MGF1, salt di 48 byte) su prefisso || messaggio."""
    if len(prefix) != PREFIX_LEN or len(signature) != _modulus_length(public_key):
        return False
    try:
        public_key.verify(
            signature,
            prefix + message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=SALT_LEN),
            hashes.SHA384(),
        )
        return True
    except InvalidSignature:
        return False


def finalize(public_key: RSAPublicKey, prefix: bytes, message: bytes,
             blind_signature: bytes, inv: int) -> bytes:
    """
    Rimuove l'accecamento dalla firma ricevuta (RFC 9474, sezione 4.3).

    Raises:
        ValueError: se la firma ottenuta non è valida per il messaggio (il
        firmatario ha risposto in modo scorretto).
    """
    n = public_key.public_numbers().n
    k = _modulus_length(public_key)
    if len(blind_signature) != k:
        raise ValueError("lunghezza della firma cieca non valida")
    z = int.from_bytes(blind_signature, "big")
    if z >= n:
        raise ValueError("firma cieca non inferiore al modulo")
    signature = ((z * inv) % n).to_bytes(k, "big")
    if not verify(public_key, prefix, message, signature):
        raise ValueError("la firma ottenuta non è valida per il messaggio")
    return signature
