"""
Test delle firme cieche (RFC 9474) e del riempimento delle urne.

Il token di voto è firmato alla cieca dal SA: il SA firma un messaggio che non
vede, e la firma risultante è una normale RSA-PSS. Il test (offline, nessun
server) verifica quattro cose:

  1. Correttezza: la firma ottenuta dopo aver rimosso l'accecamento è valida
     con la verifica RSA-PSS standard (interoperabilità) e solo per il proprio
     messaggio, prefisso e chiave; una risposta alterata del SA è scoperta.
  2. Cecità: il SA ricorda messaggio accecato e firma cieca di ogni elettore,
     ma per OGNI coppia (elettore, token pubblicato) esiste un fattore di
     accecamento coerente: il suo stato è compatibile con qualunque
     associazione tra elettori e token, quindi non può collegarli.
  3. Separazione delle chiavi: chi ottiene una firma cieca può farsi firmare
     qualunque messaggio, quindi la chiave dei token è diversa da quella con
     cui il SA firma i blocchi del registro. Un token firmato con la chiave dei
     blocchi non è accettato.
  4. Riempimento delle urne: l'AE, che non può ottenere firme dal SA, non
     riesce ad aggiungere schede che l'Observer non scopra (token inventato,
     firma altrui, nonce riusato).
"""

import os
import sys
import secrets

PROJECT_ROOT  = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR       = os.path.join(PROJECT_ROOT, "src")
TESTS_SEC_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRC_DIR)
sys.path.insert(0, TESTS_SEC_DIR)

from test_reporter import save_report
from crypto import blind_rsa
from crypto.keys import generate_rsa_keypair, serialize_public_key
import vote_token
from observer import check_vote_tokens

ELECTION_ID = "elezione_test_firme_cieche"


def issue_token(sa_private, sa_public, election_id: str = ELECTION_ID):
    """
    Simula l'emissione completa: l'elettore accieca, il SA firma, l'elettore finalizza.

    Returns: (token, stato dell'elettore, messaggio accecato, firma cieca del SA)
    """
    state = vote_token.prepare_request(sa_public, election_id)
    blind_signature = blind_rsa.blind_sign(sa_private, bytes.fromhex(state["blinded_msg"]))
    token = vote_token.finish_request(sa_public, state, blind_signature.hex())
    return token, state, state["blinded_msg"], blind_signature.hex()


def vote_block(token: dict) -> dict:
    """Blocco di voto come lo pubblica l'AE (solo i campi che interessano all'Observer)."""
    return {"type": "vote", "data": {"enc_vote": "00", "token": {k: token[k] for k in ("nonce", "prefix", "signature")}}}


def main():
    print("=" * 80)
    print("  TEST FIRME CIECHE (RFC 9474) E RIEMPIMENTO DELLE URNE")
    print("=" * 80)

    sa_token_private, sa_token_public = generate_rsa_keypair()
    sa_sign_private, sa_sign_public = generate_rsa_keypair()   # chiave con cui il SA firma i blocchi
    n = sa_token_public.public_numbers().n
    e = sa_token_public.public_numbers().e
    d = sa_token_private.private_numbers().d
    results = {}

    # ---------------------------------------------------------------------- #
    # 1. Correttezza e interoperabilità                                       #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 1 - Correttezza dello schema e interoperabilità")
    print("-" * 80)
    msg = vote_token.token_message(ELECTION_ID, secrets.token_hex(16))
    prefix, blinded, inv = blind_rsa.blind(sa_token_public, msg)
    blind_sig = blind_rsa.blind_sign(sa_token_private, blinded)
    signature = blind_rsa.finalize(sa_token_public, prefix, msg, blind_sig, inv)

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.exceptions import InvalidSignature
    try:  # verifica con la sola libreria, senza il nostro codice: è una RSA-PSS ordinaria
        sa_token_public.verify(signature, prefix + msg,
                               padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
        standard_ok = True
    except InvalidSignature:
        standard_ok = False
    print(f"  Verifica RSA-PSS standard (libreria cryptography):  {'OK' if standard_ok else 'FAIL'}")

    wrong = {
        "altro messaggio": not blind_rsa.verify(sa_token_public, prefix, msg + b"x", signature),
        "altro prefisso": not blind_rsa.verify(sa_token_public, secrets.token_bytes(32), msg, signature),
        "altra chiave": not blind_rsa.verify(generate_rsa_keypair()[1], prefix, msg, signature),
    }
    for label, rejected in wrong.items():
        print(f"  Firma verificata con {label:<16} → {'rifiutata' if rejected else 'ACCETTATA'}")

    tampered = bytearray(blind_sig)
    tampered[10] ^= 0x01
    try:
        blind_rsa.finalize(sa_token_public, prefix, msg, bytes(tampered), inv)
        sa_tamper_detected = False
    except ValueError:
        sa_tamper_detected = True
    print(f"  Risposta del SA alterata → il client {'se ne accorge' if sa_tamper_detected else 'NON se ne accorge'}")
    phase1 = standard_ok and all(wrong.values()) and sa_tamper_detected
    print(f"\n  {'[PASS]' if phase1 else '[FAIL]'} Fase 1")
    results["phase1_correctness"] = {"standard_verification": standard_ok,
                                     "negative_checks": wrong, "tampered_blind_signature_detected": sa_tamper_detected,
                                     "passed": phase1}

    # ---------------------------------------------------------------------- #
    # 2. Cecità                                                               #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 2 - Cecità: il SA non può collegare i token agli elettori")
    print("-" * 80)
    voters = ["vitto.posti", "matty.sanz", "carlo.deluca"]
    issued = {v: issue_token(sa_token_private, sa_token_public) for v in voters}
    # Ciò che il SA conosce: per ogni elettore, messaggio accecato e firma cieca.
    sa_view = {v: int(issued[v][2], 16) for v in voters}
    # Ciò che è pubblico: i token accanto alle schede, in ordine casuale.
    published = [issued[v][0] for v in voters]
    secrets.SystemRandom().shuffle(published)

    print("  Per ogni elettore i e ogni token pubblicato j si cerca un fattore r tale che")
    print("  messaggio_accecato_i = (codifica del token j) * r^e  (mod n).")
    print("  Il SA, che conosce d, lo calcola sempre: r = (m_i / x_j)^d.\n")
    header = "  " + " " * 14 + "".join(f"token {j + 1:<8}" for j in range(len(published)))
    print(header)
    consistent = {}
    for v in voters:
        row = []
        for j, tok in enumerate(published):
            x = pow(int.from_bytes(bytes.fromhex(tok["signature"]), "big"), e, n)   # codifica EMSA-PSS del token
            r = pow(sa_view[v] * pow(x, -1, n) % n, d, n)
            row.append(sa_view[v] == (x * pow(r, e, n)) % n)
            consistent[(v, j)] = row[-1]
        print(f"  {v:<14}" + "".join(f"{'coerente':<14}" if ok else f"{'impossibile':<14}" for ok in row))
    phase2 = all(consistent.values())
    print(f"\n  Ogni elettore è compatibile con ogni token: {'sì' if phase2 else 'NO'}.")
    print("  Lo stato del SA non permette di scegliere un'associazione piuttosto che un'altra.")
    print(f"  {'[PASS]' if phase2 else '[FAIL]'} Fase 2")
    results["phase2_blindness"] = {"voters": len(voters), "all_pairs_consistent": phase2, "passed": phase2}

    # ---------------------------------------------------------------------- #
    # 3. Separazione delle chiavi                                             #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 3 - Separazione delle chiavi: la chiave dei blocchi non firma token")
    print("-" * 80)
    token_wrong_key, *_ = issue_token(sa_sign_private, sa_sign_public)
    accepted_wrong = vote_token.verify_token(sa_token_public, ELECTION_ID, token_wrong_key)
    token_ok, *_ = issue_token(sa_token_private, sa_token_public)
    accepted_ok = vote_token.verify_token(sa_token_public, ELECTION_ID, token_ok)
    print(f"  Token firmato con la chiave dei token:   {'accettato' if accepted_ok else 'RIFIUTATO'}")
    print(f"  Token firmato con la chiave dei blocchi: {'ACCETTATO' if accepted_wrong else 'rifiutato'}")
    print("  (chi ha ottenuto una firma cieca può farsi firmare qualunque messaggio:")
    print("   con una chiave unica potrebbe fabbricare anche le firme dei blocchi del SA)")
    phase3 = accepted_ok and not accepted_wrong
    print(f"\n  {'[PASS]' if phase3 else '[FAIL]'} Fase 3")
    results["phase3_key_separation"] = {"valid_token_accepted": accepted_ok,
                                        "block_key_token_accepted": accepted_wrong, "passed": phase3}

    # ---------------------------------------------------------------------- #
    # 4. Riempimento delle urne                                               #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 4 - Riempimento delle urne da parte dell'AE")
    print("-" * 80)
    init_data = {"election_id": ELECTION_ID, "sa_token_public": serialize_public_key(sa_token_public)}
    honest = [vote_block(issued[v][0]) for v in voters]
    stuffed = [
        vote_block({"nonce": secrets.token_hex(16), "prefix": secrets.token_hex(32),
                    "signature": secrets.token_hex(256)}),                       # token inventato
        vote_block(token_wrong_key),                                             # firma con la chiave sbagliata
        vote_block(issued[voters[0]][0]),                                        # token già usato, riproposto
    ]
    n_ok, bad_ok, dup_ok = check_vote_tokens([{"type": "init", "data": init_data}] + honest, init_data)
    print(f"  Registro onesto ({n_ok} schede): token non validi {bad_ok}, nonce duplicati {dup_ok}")
    n_st, bad_st, dup_st = check_vote_tokens([{"type": "init", "data": init_data}] + honest + stuffed, init_data)
    print(f"  Registro con 3 schede aggiunte dall'AE ({n_st} schede):")
    print(f"    schede senza un token valido del SA: {bad_st}  (attese: [3, 4])")
    print(f"    schede con nonce già comparso:       {dup_st}  (atteso: [5])")
    phase4 = (not bad_ok and not dup_ok and bad_st == [3, 4] and dup_st == [5])
    print("  Senza la chiave del SA l'AE non può produrre un token valido: ogni scheda in più è visibile.")
    print(f"\n  {'[PASS]' if phase4 else '[FAIL]'} Fase 4")
    results["phase4_ballot_stuffing"] = {"honest_flagged": bad_ok + dup_ok,
                                         "stuffed_invalid_indices": bad_st, "stuffed_duplicate_indices": dup_st,
                                         "passed": phase4}

    passed = phase1 and phase2 and phase3 and phase4
    print("\n" + "=" * 80)
    print("RIEPILOGO")
    print("=" * 80)
    print(f"  Fase 1 - firma cieca corretta e verificabile in modo standard: {'PASS' if phase1 else 'FAIL'}")
    print(f"  Fase 2 - il SA non può collegare token e identità:             {'PASS' if phase2 else 'FAIL'}")
    print(f"  Fase 3 - la chiave dei blocchi non può firmare token:          {'PASS' if phase3 else 'FAIL'}")
    print(f"  Fase 4 - l'AE da sola non può riempire le urne:                {'PASS' if phase4 else 'FAIL'}")
    print("=" * 80)
    print("  Limite: un SA disonesto può ancora firmare token in più (e un SA che")
    print("  collude con l'AE riempirebbe le urne); la riconciliazione pubblica del")
    print("  numero di token firmati ne limita il numero ma non lo annulla.")
    save_report(test_id="blind_token", test_name="Firme cieche (RFC 9474) e riempimento delle urne",
                outcome="PASS" if passed else "FAIL", details=results)


if __name__ == "__main__":
    os.chdir(PROJECT_ROOT)
    try:
        main()
    except Exception as exc:
        print(f"\n[ERRORE] {exc}")
        raise
    finally:
        try:
            input("\nPremi Invio per chiudere...")
        except EOFError:
            pass
