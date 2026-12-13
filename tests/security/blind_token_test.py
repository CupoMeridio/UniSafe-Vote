"""
Test delle firme cieche (RFC 9474) e del riempimento delle urne.

Il token di voto è firmato alla cieca dal SA: il SA firma un messaggio che non
vede, e la firma risultante è una normale RSA-PSS. Il test (offline, nessun
server) mostra passo per passo cosa fanno elettore, SA e osservatore, e
verifica cinque cose:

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
  5. Conformità: con le chiavi, il salt e il fattore di accecamento dei vettori
     ufficiali (RFC 9474, Appendice A) l'implementazione produce gli stessi
     valori, byte per byte.
"""

import os
import sys
import json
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


def short(hex_or_bytes, n: int = 20) -> str:
    """Anteprima di un valore esadecimale: inizio e fine, con la lunghezza in byte."""
    h = hex_or_bytes.hex() if isinstance(hex_or_bytes, (bytes, bytearray)) else hex_or_bytes
    return f"{h[:n]}...{h[-8:]} ({len(h) // 2} byte)"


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


VECTORS_PATH = os.path.join(TESTS_SEC_DIR, "vectors", "rfc9474.json")


def vector_private_key(vector: dict):
    """Ricostruisce la chiave RSA di un vettore di test dai suoi p, q, e, d."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    p, q, n, e, d = (int(vector[k], 16) for k in ("p", "q", "n", "e", "d"))
    public = rsa.RSAPublicNumbers(e, n)
    return rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q),
                                 rsa.rsa_crt_iqmp(p, q), public).private_key()


def check_rfc_vectors() -> dict:
    """
    Rifà i calcoli di ogni vettore ufficiale e confronta ciascun valore.

    Returns:
        {nome del vettore: {nome del valore: coincide}}
    """
    with open(VECTORS_PATH, "r", encoding="utf-8") as f:
        vectors = json.load(f)["vectors"]
    outcome = {}
    for name, v in vectors.items():
        private = vector_private_key(v)
        public = private.public_key()
        n = public.public_numbers().n
        k = len(v["n"]) // 2
        prefix, msg = bytes.fromhex(v["msg_prefix"]), bytes.fromhex(v["msg"])
        salt, inv = bytes.fromhex(v["salt"]), int(v["inv"], 16)
        # Il vettore fornisce l'inverso di r: il fattore di accecamento è r = inv^-1.
        blinded, computed_inv = blind_rsa._blind_with(public, prefix + msg, salt, pow(inv, -1, n))
        blind_signature = blind_rsa.blind_sign(private, bytes.fromhex(v["blinded_msg"]))
        signature = (int.from_bytes(blind_signature, "big") * inv % n).to_bytes(k, "big")
        checks = {
            "messaggio preparato": (prefix + msg).hex() == v["prepared_msg"],
            "codifica EMSA-PSS": blind_rsa._emsa_pss_encode(prefix + msg, n.bit_length() - 1, salt).hex()
                                 == v["encoded_msg"],
            "messaggio accecato": blinded.hex() == v["blinded_msg"] and computed_inv == inv,
            "firma cieca": blind_signature.hex() == v["blind_sig"],
            "firma finale": signature.hex() == v["sig"],
        }
        # La variante usata dal sistema si verifica anche con le funzioni pubbliche.
        if name == "RSABSSA-SHA384-PSS-Randomized":
            checks["finalize e verify"] = (
                blind_rsa.finalize(public, prefix, msg, blind_signature, inv).hex() == v["sig"]
                and blind_rsa.verify(public, prefix, msg, bytes.fromhex(v["sig"])))
        outcome[name] = checks
    return outcome


def main():
    print("=" * 80)
    print("  TEST FIRME CIECHE (RFC 9474) E RIEMPIMENTO DELLE URNE")
    print("=" * 80)
    print("""
Perché le firme cieche. Il token autorizza un elettore a votare una volta. Se
lo generasse il SA, il SA ne conoscerebbe il nonce: colludendo con l'AE potrebbe
riconoscere la scheda di un elettore, e il token non si potrebbe pubblicare
accanto alla scheda. Con una firma cieca il token lo crea l'elettore e il SA lo
firma senza vederlo: il SA sa CHI ha ricevuto una firma, ma non vedrà mai il
nonce che finirà nel registro pubblico.
""")

    sa_token_private, sa_token_public = generate_rsa_keypair()
    sa_sign_private, sa_sign_public = generate_rsa_keypair()   # chiave con cui il SA firma i blocchi
    n = sa_token_public.public_numbers().n
    e = sa_token_public.public_numbers().e
    d = sa_token_private.private_numbers().d
    results = {}

    # ---------------------------------------------------------------------- #
    # 1. Correttezza e interoperabilità                                       #
    # ---------------------------------------------------------------------- #
    print("-" * 80)
    print("FASE 1 - Il protocollo passo per passo")
    print("-" * 80)
    print("Si esegue un'emissione completa e si guarda cosa conosce ciascuno.\n")
    nonce = secrets.token_hex(16)
    msg = vote_token.token_message(ELECTION_ID, nonce)
    print(f"  [Elettore] sceglie un nonce casuale:        {nonce}")
    print(f"  [Elettore] messaggio da far firmare:        {msg.decode()}")
    prefix, blinded, inv = blind_rsa.blind(sa_token_public, msg)
    print(f"  [Elettore] lo accieca con la chiave del SA: {short(blinded)}")
    print("             Questo valore è tutto ciò che il SA riceve: il fattore casuale r lo")
    print("             rende indipendente dal messaggio, quindi non rivela né nonce né token.")
    blind_sig = blind_rsa.blind_sign(sa_token_private, blinded)
    print(f"  [SA]       firma alla cieca:                {short(blind_sig)}")
    print("             Il SA ha verificato le credenziali dell'elettore, ma non sa cosa ha firmato.")
    signature = blind_rsa.finalize(sa_token_public, prefix, msg, blind_sig, inv)
    print(f"  [Elettore] rimuove l'accecamento:           {short(signature)}")
    print(f"             Firma cieca e firma finale sono diverse: {'sì' if signature != blind_sig else 'NO'}."
          " Il SA non può riconoscere il token")
    print("             che verrà pubblicato accanto alla scheda (firma finale = firma cieca * r^-1).")

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.exceptions import InvalidSignature
    try:  # verifica con la sola libreria, senza il nostro codice: è una RSA-PSS ordinaria
        sa_token_public.verify(signature, prefix + msg,
                               padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
        standard_ok = True
    except InvalidSignature:
        standard_ok = False
    print(f"  [Chiunque] verifica con la RSA-PSS standard della libreria (non il nostro codice): "
          f"{'firma VALIDA' if standard_ok else 'FIRMA NON VALIDA'}")

    print("\n  Controlli sul rifiuto: la stessa firma non deve valere per altro.")
    wrong = {
        "un altro messaggio": not blind_rsa.verify(sa_token_public, prefix, msg + b"x", signature),
        "un altro prefisso": not blind_rsa.verify(sa_token_public, secrets.token_bytes(32), msg, signature),
        "un'altra chiave": not blind_rsa.verify(generate_rsa_keypair()[1], prefix, msg, signature),
    }
    for label, rejected in wrong.items():
        print(f"    verificata come firma di {label:<20} → {'rifiutata (corretto)' if rejected else 'ACCETTATA (errore)'}")

    tampered = bytearray(blind_sig)
    tampered[10] ^= 0x01
    try:
        blind_rsa.finalize(sa_token_public, prefix, msg, bytes(tampered), inv)
        sa_tamper_detected = False
    except ValueError:
        sa_tamper_detected = True
    print("    un SA scorretto che altera la propria risposta (1 bit):")
    print(f"      il client controlla la firma prima di accettarla → {'se ne accorge' if sa_tamper_detected else 'NON se ne accorge'}")
    phase1 = standard_ok and all(wrong.values()) and sa_tamper_detected
    print(f"\n  {'[PASS]' if phase1 else '[FAIL]'} Fase 1: la firma cieca è corretta e verificabile con strumenti standard.")
    results["phase1_correctness"] = {"standard_verification": standard_ok,
                                     "negative_checks": wrong, "tampered_blind_signature_detected": sa_tamper_detected,
                                     "passed": phase1}

    # ---------------------------------------------------------------------- #
    # 2. Cecità                                                               #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 2 - Cecità: il SA non può collegare i token agli elettori")
    print("-" * 80)
    print("""Il SA conserva, per ogni elettore, il messaggio accecato e la firma cieca. Dopo il
voto i token compaiono sul registro pubblico, in ordine sparso. Può il SA capire
quale token appartiene a quale elettore? Per riuscirci dovrebbe trovare, per ogni
elettore i e token j, un fattore r che trasformi il token j nel messaggio accecato
di i:   messaggio_accecato_i = (codifica del token j) * r^e  (mod n).
Il SA conosce la chiave privata d, quindi può calcolare r = (m_i / x_j)^d. Il punto
è che questo r ESISTE SEMPRE: ogni associazione è compatibile con ciò che il SA
ricorda, quindi il SA non ha alcun modo di preferirne una.
""")
    voters = ["vitto.posti", "matty.sanz", "carlo.deluca"]
    issued = {v: issue_token(sa_token_private, sa_token_public) for v in voters}
    # Ciò che il SA conosce: per ogni elettore, messaggio accecato e firma cieca.
    sa_view = {v: int(issued[v][2], 16) for v in voters}
    for v in voters:
        print(f"  Il SA ricorda di {v:<13} messaggio accecato {short(issued[v][2], 12)}")
    # Ciò che è pubblico: i token accanto alle schede, in ordine casuale.
    published = [issued[v][0] for v in voters]
    secrets.SystemRandom().shuffle(published)
    print()
    for j, tok in enumerate(published):
        print(f"  Token pubblicato {j + 1}: nonce {tok['nonce']}")

    print("\n  Esiste un fattore di accecamento che colleghi l'elettore al token?\n")
    print("  " + " " * 14 + "".join(f"token {j + 1:<8}" for j in range(len(published))))
    consistent = {}
    for v in voters:
        row = []
        for j, tok in enumerate(published):
            x = pow(int.from_bytes(bytes.fromhex(tok["signature"]), "big"), e, n)   # codifica EMSA-PSS del token
            r = pow(sa_view[v] * pow(x, -1, n) % n, d, n)
            row.append(sa_view[v] == (x * pow(r, e, n)) % n)
            consistent[(v, j)] = row[-1]
        print(f"  {v:<14}" + "".join(f"{'sì':<14}" if ok else f"{'no':<14}" for ok in row))
    phase2 = all(consistent.values())
    print(f"\n  Tutte le {len(consistent)} associazioni sono compatibili: {'sì' if phase2 else 'NO'}.")
    print("  Se una colonna avesse un solo 'sì', il SA saprebbe a chi appartiene quel token.")
    print(f"  {'[PASS]' if phase2 else '[FAIL]'} Fase 2: lo stato del SA non permette di collegare scheda e identità.")
    results["phase2_blindness"] = {"voters": len(voters), "all_pairs_consistent": phase2, "passed": phase2}

    # ---------------------------------------------------------------------- #
    # 3. Separazione delle chiavi                                             #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 3 - Separazione delle chiavi: la chiave dei blocchi non firma token")
    print("-" * 80)
    print("""Il SA firma alla cieca, quindi chi riceve una firma può farsi firmare QUALUNQUE
messaggio. Se il SA usasse la stessa chiave anche per firmare i blocchi del registro
(ad esempio la riconciliazione con il numero di token emessi), un elettore potrebbe
farsi "firmare" un blocco falso. Per questo i token hanno una chiave dedicata.
Si simula un elettore che ottiene una firma con la chiave dei blocchi e la presenta
come token.
""")
    token_wrong_key, *_ = issue_token(sa_sign_private, sa_sign_public)
    accepted_wrong = vote_token.verify_token(sa_token_public, ELECTION_ID, token_wrong_key)
    token_ok, *_ = issue_token(sa_token_private, sa_token_public)
    accepted_ok = vote_token.verify_token(sa_token_public, ELECTION_ID, token_ok)
    print(f"  Token firmato con la chiave dei token:   {'ACCETTATO (corretto)' if accepted_ok else 'RIFIUTATO (errore)'}")
    print(f"  Token firmato con la chiave dei blocchi: {'ACCETTATO (errore)' if accepted_wrong else 'rifiutato (corretto)'}")
    phase3 = accepted_ok and not accepted_wrong
    print(f"\n  {'[PASS]' if phase3 else '[FAIL]'} Fase 3: le due chiavi non sono intercambiabili.")
    results["phase3_key_separation"] = {"valid_token_accepted": accepted_ok,
                                        "block_key_token_accepted": accepted_wrong, "passed": phase3}

    # ---------------------------------------------------------------------- #
    # 4. Riempimento delle urne                                               #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 4 - Riempimento delle urne da parte dell'AE")
    print("-" * 80)
    print("""Un'AE disonesta vorrebbe aggiungere schede che nessun elettore ha votato. Ora
il token è pubblicato accanto a ogni scheda e l'Observer lo controlla. Si costruisce
un registro con 3 schede oneste e 3 aggiunte dall'AE, e si guarda cosa dice
l'Observer scheda per scheda.
""")
    init_data = {"election_id": ELECTION_ID, "sa_token_public": serialize_public_key(sa_token_public)}
    honest = [(f"onesta ({v})", vote_block(issued[v][0])) for v in voters]
    stuffed = [
        ("AE: token inventato (firma casuale)",
         vote_block({"nonce": secrets.token_hex(16), "prefix": secrets.token_hex(32),
                     "signature": secrets.token_hex(256)})),
        ("AE: firma con la chiave sbagliata", vote_block(token_wrong_key)),
        (f"AE: token già usato ({voters[0]}) riproposto", vote_block(issued[voters[0]][0])),
    ]
    ballots = honest + stuffed

    print("  Registro pubblicato dall'AE:")
    nonces_seen = set()
    expected = []
    for i, (label, block) in enumerate(ballots):
        published_token = {"election_id": ELECTION_ID, **block["data"]["token"]}
        valid = vote_token.verify_token(sa_token_public, ELECTION_ID, published_token)
        duplicate = valid and published_token["nonce"] in nonces_seen
        nonces_seen.add(published_token["nonce"]) if valid else None
        verdict = ("FIRMA NON VALIDA" if not valid else "NONCE GIÀ USATO" if duplicate else "ok")
        expected.append(verdict)
        print(f"    scheda {i}: {label:<46} → Observer: {verdict}")

    n_ok, bad_ok, dup_ok = check_vote_tokens([{"type": "init", "data": init_data}] + [b for _, b in honest], init_data)
    n_st, bad_st, dup_st = check_vote_tokens([{"type": "init", "data": init_data}] + [b for _, b in ballots], init_data)
    print(f"\n  check_vote_tokens sul registro onesto ({n_ok} schede):   non validi {bad_ok}, nonce duplicati {dup_ok}")
    print(f"  check_vote_tokens sul registro con le 3 aggiunte ({n_st} schede):")
    print(f"      schede senza un token valido del SA: {bad_st}   (attese: [3, 4])")
    print(f"      schede con un nonce già comparso:    {dup_st}   (atteso: [5])")
    phase4 = (not bad_ok and not dup_ok and bad_st == [3, 4] and dup_st == [5])
    print("  Senza la chiave del SA l'AE non può produrre un token valido: ogni scheda in più è visibile")
    print("  a chiunque esegua l'Observer, senza bisogno della collaborazione degli elettori.")
    print(f"\n  {'[PASS]' if phase4 else '[FAIL]'} Fase 4: l'AE da sola non può riempire le urne.")
    results["phase4_ballot_stuffing"] = {"honest_flagged": bad_ok + dup_ok,
                                         "stuffed_invalid_indices": bad_st, "stuffed_duplicate_indices": dup_st,
                                         "passed": phase4}

    # ---------------------------------------------------------------------- #
    # 5. Conformità ai vettori ufficiali                                      #
    # ---------------------------------------------------------------------- #
    print("\n" + "-" * 80)
    print("FASE 5 - Conformità ai vettori di test ufficiali della RFC 9474")
    print("-" * 80)
    print("""Finora si è controllato che l'implementazione sia coerente con se stessa e con la
verifica RSA-PSS della libreria. La RFC 9474 pubblica in Appendice A dei valori
di riferimento: chiave, messaggio, salt e fattore di accecamento, con il
risultato atteso di ogni passo. Qui si rifanno i calcoli con quegli ingressi e
si confronta ogni valore byte per byte (chiavi RSA-4096).
""")
    rfc = check_rfc_vectors()
    for name, checks in rfc.items():
        used = "  <- variante usata da UniSafe" if name == "RSABSSA-SHA384-PSS-Randomized" else ""
        print(f"  {name}{used}")
        for label, ok in checks.items():
            print(f"      {label:<22} {'coincide' if ok else 'DIVERSO'}")
    phase5 = len(rfc) == 4 and all(all(checks.values()) for checks in rfc.values())
    print("\n  Le altre tre varianti (salt vuoto o senza prefisso) non sono usate dal sistema,")
    print("  ma percorrono le stesse funzioni di codifica, accecamento e firma.")
    print(f"  {'[PASS]' if phase5 else '[FAIL]'} Fase 5: l'implementazione riproduce i valori della RFC.")
    results["phase5_rfc9474_vectors"] = {"vectors": rfc, "passed": phase5}

    passed = phase1 and phase2 and phase3 and phase4 and phase5
    print("\n" + "=" * 80)
    print("RIEPILOGO")
    print("=" * 80)
    print(f"  Fase 1 - firma cieca corretta e verificabile in modo standard: {'PASS' if phase1 else 'FAIL'}")
    print(f"  Fase 2 - il SA non può collegare token e identità:             {'PASS' if phase2 else 'FAIL'}")
    print(f"  Fase 3 - la chiave dei blocchi non può firmare token:          {'PASS' if phase3 else 'FAIL'}")
    print(f"  Fase 4 - l'AE da sola non può riempire le urne:                {'PASS' if phase4 else 'FAIL'}")
    print(f"  Fase 5 - valori identici ai vettori ufficiali della RFC 9474:  {'PASS' if phase5 else 'FAIL'}")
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
