
#!/usr/bin/env python3
"""
Script di inizializzazione non-interattivo di un'elezione per testing.
"""
import os
import json
import hashlib
from datetime import datetime, timedelta, UTC
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import serialization
from crypto.keys import generate_rsa_keypair, save_keypair, serialize_public_key, deserialize_public_key, escrow_private_key, escrow_public_info
from crypto.rsa_pss import sign
from crypto.password import hash_password


def compute_public_key_fingerprint(pem_str: str) -> str:
    """Calcola l'impronta SHA-256 DER di una chiave pubblica RSA."""
    pubkey = deserialize_public_key(pem_str)
    pubkey_bytes = pubkey.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return "sha256:" + hashlib.sha256(pubkey_bytes).hexdigest()


def get_preconfigured_voters():
    return [
        {"id": "v001", "email": "v.postiglione7@studenti.unisa.it",   "username": "vitto.posti",    "password": "password123"},
        {"id": "v002", "email": "mattia.sanzari@unisa.it",             "username": "matty.sanz",     "password": "password456"},
        {"id": "v003", "email": "c.deluca92@studenti.unisa.it",        "username": "carlo.deluca",   "password": "pass_cDL92"},
        {"id": "v004", "email": "s.esposito@studenti.unisa.it",        "username": "sara.espo",      "password": "pass_sE99"},
        {"id": "v005", "email": "luca.ferrante@unisa.it",              "username": "luca.ferr",      "password": "pass_lF01"},
        {"id": "v006", "email": "a.damico3@studenti.unisa.it",         "username": "ale.damico",     "password": "pass_aD03"},
        {"id": "v007", "email": "roberta.mancini@unisa.it",            "username": "rob.mancini",    "password": "pass_rM97"},
        {"id": "v008", "email": "f.ruggiero12@studenti.unisa.it",      "username": "fede.rugg",      "password": "pass_fR12"},
        {"id": "v009", "email": "marco.salzano@studenti.unisa.it",     "username": "marco.salz",     "password": "pass_mS00"},
        {"id": "v010", "email": "irene.silvestri@unisa.it",            "username": "ire.silv",       "password": "pass_iS95"},
    ]


def get_preconfigured_candidates():
    return ["Lista A", "Lista B", "Lista C"]


def main():
    # 1. Genera chiavi
    sa_sign_private, sa_sign_public = generate_rsa_keypair()
    sa_token_private, sa_token_public = generate_rsa_keypair()
    ae_encrypt_private, ae_encrypt_public = generate_rsa_keypair()
    ae_sign_private, ae_sign_public = generate_rsa_keypair()
    save_keypair(sa_sign_private, sa_sign_public, "sa_sign")
    save_keypair(sa_token_private, sa_token_public, "sa_token")
    # ae_encrypt: pubblichiamo solo la chiave pubblica; la chiave privata
    # resta disponibile solo nel file cifrato creato più avanti.
    os.makedirs("data/keys", exist_ok=True)
    with open("data/keys/ae_encrypt_public.pem", "w", encoding="utf-8") as f:
        f.write(serialize_public_key(ae_encrypt_public))
    save_keypair(ae_sign_private, ae_sign_public, "ae_sign")

    # 2. Configura elezione
    election_id = "elezione_test_double_voting"
    candidates = get_preconfigured_candidates()
    voters = get_preconfigured_voters()
    opening_time = datetime.now(UTC).isoformat()
    closing_time = (datetime.now(UTC) + timedelta(hours=24)).isoformat()


    # Escrow a soglia della chiave privata di decifratura (Shamir 2-su-3): la
    # chiave viene cifrata con una chiave AES casuale, divisa in 3 quote per
    # gli scrutatori; ne servono 2 per lo scrutinio. Gli impegni sulle quote
    # finiscono nel blocco init firmato, così le quote non sono sostituibili.
    trustee_shares = escrow_private_key(ae_encrypt_private, election_id, trustees=3, threshold=2)
    del ae_encrypt_private

    init_data = {
        "election_id": election_id,
        "candidates": candidates,
        "opening_time": opening_time,
        "closing_time": closing_time,
        "sa_sign_public": serialize_public_key(sa_sign_public),
        "sa_token_public": serialize_public_key(sa_token_public),
        "ae_encrypt_public": serialize_public_key(ae_encrypt_public),
        "ae_sign_public": serialize_public_key(ae_sign_public),
        "escrow": escrow_public_info(trustee_shares)
    }

    init_data_json = json.dumps(init_data, sort_keys=True).encode('utf-8')
    init_signature = sign(ae_sign_private, init_data_json)

    bulletin_block = {
        "type": "init",
        "timestamp": datetime.now(UTC).isoformat(),
        "data": init_data,
        "signature": init_signature.hex()
    }

    bulletin_board = [bulletin_block]
    with open("data/bulletin_board.json", "w", encoding="utf-8") as f:
        json.dump(bulletin_board, f, indent=2, ensure_ascii=False)

    pins = {
        "ae_encrypt_public": compute_public_key_fingerprint(init_data["ae_encrypt_public"]),
        "ae_sign_public": compute_public_key_fingerprint(init_data["ae_sign_public"]),
        "sa_sign_public": compute_public_key_fingerprint(init_data["sa_sign_public"]),
        "sa_token_public": compute_public_key_fingerprint(init_data["sa_token_public"])
    }
    with open("data/pins.json", "w", encoding="utf-8") as f:
        json.dump(pins, f, indent=2, ensure_ascii=False)

    with open("data/voters.json", "w", encoding="utf-8") as f:
        voters_to_save = []
        for v in voters:
            v_copy = v.copy()
            v_copy['password'] = hash_password(v_copy['password'])
            voters_to_save.append(v_copy)
        json.dump(voters_to_save, f, indent=2, ensure_ascii=False)
    
    with open("data/ae_state.json", "w", encoding="utf-8") as f:
        json.dump({"used_tokens": []}, f, indent=2, ensure_ascii=False)

    print("Elezioni inizializzate con successo!")


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    main()

