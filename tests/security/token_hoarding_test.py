"""
Test Token Hoarding e firma cieca del token.

Il token di voto è generato dall'elettore e firmato alla cieca dal SA
(src/vote_token.py, RFC 9474): il SA firma senza vedere il nonce, e l'AE accetta
solo token con la firma del SA su una chiave DEDICATA ai token.

Il test verifica quattro proprietà:
  1. Un elettore ottiene al più un token. Ripresentando lo STESSO messaggio
     accecato il SA restituisce la stessa firma (recupero a risposta persa);
     un messaggio diverso, cioè un secondo token, è rifiutato con 409.
  2. L'AE rifiuta i token non autentici (401): firmato con la chiave con cui il
     SA firma i blocchi del registro (la chiave dei token è separata), con il
     nonce modificato dopo la firma, oppure per un'altra elezione.
  3. Un token valido porta a un voto accettato, con ricevuta firmata.
  4. Il SA non può collegare un token a un'identità: dopo il voto, né il nonce
     né la firma pubblicati compaiono nello stato del SA, che conosce solo il
     messaggio accecato e la firma cieca di ogni elettore.
"""

import os
import sys
import json
import requests

# ---------------------------------------------------------------------------
# Path setup: il test gira da qualsiasi directory
# ---------------------------------------------------------------------------
PROJECT_ROOT  = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR       = os.path.join(PROJECT_ROOT, "src")
DATA_DIR      = os.path.join(PROJECT_ROOT, "data")
TESTS_SEC_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRC_DIR)
sys.path.insert(0, TESTS_SEC_DIR)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "tests"))

from test_reporter import save_report
from tls_config import AE_URL, ae_verify, sa_verify, ensure_tls_certs
from common import (create_test_election, clean_election_state, start_servers, stop_servers,
                    request_token, new_token_request, election_token_key, pow_fields)
from crypto import blind_rsa
from crypto.keys import deserialize_public_key, load_private_key
from crypto.rsa_oaep import encrypt
import vote_token

BULLETIN_BOARD_PATH = os.path.join(DATA_DIR, "bulletin_board.json")
VOTERS_PATH         = os.path.join(DATA_DIR, "voters.json")

VOTERS = [
    {"id": "v001", "email": "v.postiglione7@studenti.unisa.it",
     "username": "vitto.posti",  "password": "password123"},
    {"id": "v002", "email": "mattia.sanzari@unisa.it",
     "username": "matty.sanz",   "password": "password456"},
    {"id": "v003", "email": "c.deluca92@studenti.unisa.it",
     "username": "carlo.deluca", "password": "pass_cDL92"},
]
CANDIDATES = ["Lista A", "Lista B", "Lista C"]


def create_vote_payload(token: dict, ae_pubkey) -> dict:
    """Payload completo di un voto: cifratura RSA-OAEP, Proof of Work sulla challenge dell'AE."""
    seed = os.urandom(32)
    enc_vote_hex = encrypt(ae_pubkey, b"\x00", seed=seed).hex()
    return {"enc_vote": enc_vote_hex, "enc_seed": encrypt(ae_pubkey, seed).hex(),
            "token": token, **pow_fields(enc_vote_hex)}


def send_vote(token: dict, ae_pubkey) -> requests.Response:
    return requests.post(f"{AE_URL}/vote", json=create_vote_payload(token, ae_pubkey),
                         timeout=30, verify=ae_verify())


def forge_token(signing_private, signing_public, election_id: str) -> dict:
    """
    Costruisce un token con firma cieca CORRETTA ma prodotta con una chiave diversa
    da quella dei token (o per un'altra elezione): è ciò che farebbe un attaccante
    che ha ottenuto una firma dal SA su una chiave o un messaggio sbagliati.
    """
    state = vote_token.prepare_request(signing_public, election_id)
    blind_signature = blind_rsa.blind_sign(signing_private, bytes.fromhex(state["blinded_msg"]))
    return vote_token.finish_request(signing_public, state, blind_signature.hex())


def main():
    print("=" * 80)
    print("  TEST TOKEN HOARDING E FIRMA CIECA DEL TOKEN")
    print("=" * 80)
    procs = {}
    try:
        print("\n[SETUP] Inizializzazione elezione e avvio dei server...")
        ensure_tls_certs()
        init_data = create_test_election("token_hoarding_test", VOTERS, CANDIDATES)
        procs = start_servers()
        ae_pubkey = deserialize_public_key(init_data["ae_encrypt_public"])
        election_id = init_data["election_id"]
        sa_token_public, _ = election_token_key()
        voter, other_voter = VOTERS[0], VOTERS[1]
        print(f"  Elettore di test: {voter['username']}   Elezione: {election_id}")

        # ------------------------------------------------------------------ #
        # TEST 1 - Un elettore, un token                                       #
        # ------------------------------------------------------------------ #
        print("\n" + "-" * 80)
        print("TEST 1 - Token hoarding: un elettore ottiene una sola firma")
        print("-" * 80)
        r1, token1, state1 = request_token(voter["username"], voter["password"], verify=sa_verify())
        assert r1.status_code == 200, "Prima richiesta di token fallita!"
        print(f"  Richiesta 1 (nonce scelto dall'elettore): HTTP {r1.status_code}, nonce {token1['nonce']}")

        # Stesso messaggio accecato: la risposta del SA va persa e l'elettore riprova.
        r2, token2, _ = request_token(voter["username"], voter["password"], state=state1, verify=sa_verify())
        recovered = r2.status_code == 200 and token2 == token1
        print(f"  Richiesta 2 (STESSO messaggio accecato):  HTTP {r2.status_code}, "
              f"token identico: {'sì' if recovered else 'no'}")

        # Messaggio diverso: l'elettore vorrebbe un secondo token.
        r3, token3, _ = request_token(voter["username"], voter["password"], verify=sa_verify())
        refused = r3.status_code == 409 and token3 is None
        print(f"  Richiesta 3 (NUOVO nonce, secondo token): HTTP {r3.status_code} - {r3.json().get('error')}")
        test1_pass = recovered and refused
        print(f"\n  {'[PASS]' if test1_pass else '[FAIL]'} TEST 1: un solo token per elettore, recuperabile ma non duplicabile.")

        # ------------------------------------------------------------------ #
        # TEST 2 - Token non autentici                                         #
        # ------------------------------------------------------------------ #
        print("\n" + "-" * 80)
        print("TEST 2 - Token non autentici rifiutati dall'AE (401)")
        print("-" * 80)
        sa_sign_private = load_private_key("sa_sign")
        sa_sign_public = sa_sign_private.public_key()
        sa_token_private = load_private_key("sa_token")

        forgeries = {
            "firmato con la chiave dei blocchi (non quella dei token)":
                forge_token(sa_sign_private, sa_sign_public, election_id),
            "nonce modificato dopo la firma":
                {**token1, "nonce": os.urandom(16).hex()},
            "firma valida ma per un'altra elezione":
                forge_token(sa_token_private, sa_token_public, "un_altra_elezione"),
            "prefisso alterato":
                {**token1, "prefix": os.urandom(32).hex()},
        }
        forgery_results = {}
        for label, forged in forgeries.items():
            resp = send_vote(forged, ae_pubkey)
            forgery_results[label] = resp.status_code
            print(f"  {label:<58} → HTTP {resp.status_code} - {resp.json().get('error')}")
        test2_pass = all(code == 401 for code in forgery_results.values())
        print(f"\n  {'[PASS]' if test2_pass else '[FAIL]'} TEST 2: solo una firma del SA, con la chiave dei token, "
              f"sul messaggio dell'elezione è accettata.")

        # ------------------------------------------------------------------ #
        # TEST 3 - Voto legittimo                                              #
        # ------------------------------------------------------------------ #
        print("\n" + "-" * 80)
        print("TEST 3 - Voto legittimo con token valido, poi replay")
        print("-" * 80)
        valid_resp = send_vote(token1, ae_pubkey)
        receipt = valid_resp.json()
        print(f"  Voto con il token valido: HTTP {valid_resp.status_code}, leaf_index {receipt.get('leaf_index')}")
        replay_resp = send_vote(token1, ae_pubkey)
        print(f"  Replay dello stesso token: HTTP {replay_resp.status_code} - {replay_resp.json().get('error')}")
        test3_pass = valid_resp.status_code == 200 and replay_resp.status_code == 409
        print(f"\n  {'[PASS]' if test3_pass else '[FAIL]'} TEST 3: voto accettato una volta, replay rifiutato.")

        # ------------------------------------------------------------------ #
        # TEST 4 - Il SA non collega token e identità                          #
        # ------------------------------------------------------------------ #
        print("\n" + "-" * 80)
        print("TEST 4 - Cosa sa il SA: il token pubblicato non è collegabile all'elettore")
        print("-" * 80)
        # Un secondo elettore ottiene il token ma non vota: il SA ne conosce
        # messaggio accecato e firma cieca esattamente come per il primo.
        _, token_other, _ = request_token(other_voter["username"], other_voter["password"], verify=sa_verify())
        with open(VOTERS_PATH, "r", encoding="utf-8") as f:
            sa_state = f.read()  # tutto ciò che il SA conosce degli elettori
        with open(BULLETIN_BOARD_PATH, "r", encoding="utf-8") as f:
            published = [b["data"]["token"] for b in json.load(f) if b["type"] == "vote"]
        with open(VOTERS_PATH, "r", encoding="utf-8") as f:
            sa_records = {v["username"]: v.get("blind_issuance") for v in json.load(f)}

        published_token = published[0]
        nonce_known = published_token["nonce"] in sa_state
        signature_known = published_token["signature"] in sa_state
        sa_view = sa_records[voter["username"]]
        signature_is_blind_one = published_token["signature"] == sa_view["blind_signature"]
        sa_cannot_match = {u: (r["blinded_msg"] in published_token.values()) for u, r in sa_records.items() if r}
        print(f"  Token pubblicato accanto alla scheda: nonce {published_token['nonce'][:16]}..., "
              f"firma {published_token['signature'][:16]}...")
        print(f"  Il nonce compare nello stato del SA?               {'SÌ' if nonce_known else 'no'}")
        print(f"  La firma pubblicata compare nello stato del SA?    {'SÌ' if signature_known else 'no'}")
        print(f"  Firma pubblicata = firma cieca rilasciata dal SA?  {'SÌ' if signature_is_blind_one else 'no'}")
        print(f"  Elettori con un token firmato dal SA: {sum(1 for r in sa_records.values() if r)} "
              f"(il SA non sa quale sia quello pubblicato)")
        test4_pass = not nonce_known and not signature_known and not signature_is_blind_one \
            and not any(sa_cannot_match.values())
        print(f"\n  {'[PASS]' if test4_pass else '[FAIL]'} TEST 4: il SA non può collegare la scheda a un'identità.")

        passed = all([test1_pass, test2_pass, test3_pass, test4_pass])
        print("\n" + "=" * 80)
        print("RIEPILOGO")
        print("=" * 80)
        print(f"  TEST 1 - Un elettore, un token:            [{'PASS' if test1_pass else 'FAIL'}]")
        print(f"  TEST 2 - Token non autentici rifiutati:    [{'PASS' if test2_pass else 'FAIL'}]")
        print(f"  TEST 3 - Voto legittimo, replay rifiutato: [{'PASS' if test3_pass else 'FAIL'}]")
        print(f"  TEST 4 - Il SA non collega token e voto:   [{'PASS' if test4_pass else 'FAIL'}]")
        print("=" * 80)

        save_report(
            test_id="token_hoarding",
            test_name="Token Hoarding e firma cieca del token",
            outcome="PASS" if passed else "FAIL",
            details={
                "voter": voter["username"],
                "test1_one_token_per_voter": {
                    "same_blinded_message_returns_same_token": recovered,
                    "second_token_http_status": r3.status_code,
                    "passed": test1_pass,
                },
                "test2_forged_tokens": {"results_http_status": forgery_results, "passed": test2_pass},
                "test3_valid_vote": {
                    "http_status": valid_resp.status_code,
                    "leaf_index": receipt.get("leaf_index"),
                    "replay_http_status": replay_resp.status_code,
                    "passed": test3_pass,
                },
                "test4_sa_cannot_link": {
                    "nonce_in_sa_state": nonce_known,
                    "signature_in_sa_state": signature_known,
                    "published_signature_equals_blind_signature": signature_is_blind_one,
                    "passed": test4_pass,
                },
            },
        )
    finally:
        print("\n[TEARDOWN] Spegnimento dei server e pulizia...")
        stop_servers(procs)
        clean_election_state()


if __name__ == "__main__":
    os.chdir(PROJECT_ROOT)
    try:
        main()
    except Exception as e:
        print(f"\n[ERRORE] {e}")
    finally:
        input("\nPremi Invio per chiudere...")
