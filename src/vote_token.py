"""
Token di voto firmato alla cieca.

Il token autorizza a votare una sola volta. A differenza di un token emesso dal
SA, qui è l'elettore a generarlo: sceglie un nonce casuale, lo accieca e lo fa
firmare al SA, che lo firma senza vederlo (src/crypto/blind_rsa.py, RFC 9474).
Il SA sa dunque QUALI elettori hanno ricevuto una firma, ma non vede mai il nonce
che finirà accanto alla scheda: nemmeno colludendo con l'AE può collegare un
token a un'identità.

Il token consegnato all'AE e pubblicato sul Bulletin Board è:

    {"election_id": "...", "nonce": "<32 hex>", "prefix": "<64 hex>", "signature": "<hex>"}

e si verifica con la sola chiave pubblica `sa_token_public`, pubblicata nel
blocco init. La firma copre prefisso || messaggio, dove il messaggio è
`token_message(election_id, nonce)`.

Questo modulo è condiviso da client, test e test di carico, così che il formato
del token sia definito in un solo punto.
"""

import json
import secrets
from typing import Any, Dict

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from crypto import blind_rsa

NONCE_HEX_LEN = 32
PREFIX_HEX_LEN = 2 * blind_rsa.PREFIX_LEN


def token_message(election_id: str, nonce: str) -> bytes:
    """Messaggio firmato dal SA: identifica l'elezione e il nonce scelto dall'elettore."""
    return json.dumps({"election_id": election_id, "nonce": nonce}, sort_keys=True).encode("utf-8")


def prepare_request(sa_token_public: RSAPublicKey, election_id: str) -> Dict[str, str]:
    """
    Genera un nuovo token e il messaggio accecato da inviare al SA.

    Returns:
        Stato della richiesta, serializzabile in JSON: contiene i segreti
        dell'elettore (nonce e fattore di accecamento) e va conservato, perché
        serve a completare il token e a recuperarlo se la risposta del SA va
        persa. `blinded_msg` è l'unico campo da inviare al SA.
    """
    nonce = secrets.token_hex(NONCE_HEX_LEN // 2)
    prefix, blinded_msg, inv = blind_rsa.blind(sa_token_public, token_message(election_id, nonce))
    return {
        "election_id": election_id,
        "nonce": nonce,
        "prefix": prefix.hex(),
        "blinded_msg": blinded_msg.hex(),
        "inv": format(inv, "x"),
    }


def finish_request(sa_token_public: RSAPublicKey, state: Dict[str, str],
                   blind_signature_hex: str) -> Dict[str, str]:
    """
    Completa il token con la firma cieca ricevuta dal SA.

    Raises:
        ValueError: se la firma del SA non è valida per il messaggio.
    """
    signature = blind_rsa.finalize(
        sa_token_public,
        bytes.fromhex(state["prefix"]),
        token_message(state["election_id"], state["nonce"]),
        bytes.fromhex(blind_signature_hex),
        int(state["inv"], 16),
    )
    return {
        "election_id": state["election_id"],
        "nonce": state["nonce"],
        "prefix": state["prefix"],
        "signature": signature.hex(),
    }


def is_well_formed(token: Any) -> bool:
    """True se il token ha la struttura attesa (non ne verifica la firma)."""
    if not isinstance(token, dict):
        return False
    try:
        return (isinstance(token["election_id"], str)
                and len(token["nonce"]) == NONCE_HEX_LEN and bytes.fromhex(token["nonce"]) is not None
                and len(token["prefix"]) == PREFIX_HEX_LEN and bytes.fromhex(token["prefix"]) is not None
                and isinstance(token["signature"], str) and bytes.fromhex(token["signature"]) is not None)
    except (KeyError, TypeError, ValueError):
        return False


def verify_token(sa_token_public: RSAPublicKey, election_id: str, token: Any) -> bool:
    """Verifica struttura, appartenenza all'elezione e firma del SA di un token."""
    if not is_well_formed(token) or token["election_id"] != election_id:
        return False
    return blind_rsa.verify(
        sa_token_public,
        bytes.fromhex(token["prefix"]),
        token_message(election_id, token["nonce"]),
        bytes.fromhex(token["signature"]),
    )
