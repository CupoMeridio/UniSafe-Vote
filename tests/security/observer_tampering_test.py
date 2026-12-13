"""
Test dell'AE disonesta che riscrive il Bulletin Board.

L'AE firma quasi tutto il registro: può quindi modificarlo e ri-firmarlo, e le
firme dei suoi blocchi risultano valide. Questo test si mette nei panni
dell'attaccante PIÙ FORTE previsto dal protocollo: un'AE con le proprie chiavi,
dopo lo scrutinio, che ricollega la catena di hash e ri-firma tutto ciò che
vuole. L'unica cosa che non possiede sono le chiavi del SA.

Si crea un'elezione con i server reali, la si chiude, e per ogni manomissione
si esegue l'Observer, mostrando quale controllo la scopre. Le difese sono:

  - i pin trusted delle chiavi di AE e SA, distribuiti fuori dal registro:
    le chiavi scritte nel blocco init valgono solo se coincidono con i pin;
  - la riconciliazione del SA, che contiene l'hash del blocco precedente e
    quindi SIGILLA il registro fino a quel punto. L'AE non può ri-firmarla, e
    l'Observer ne pretende la presenza e che nessuna scheda venga dopo.
"""

import copy
import json
import os
import subprocess
import sys

import requests

PROJECT_ROOT  = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR       = os.path.join(PROJECT_ROOT, "src")
TESTS_SEC_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRC_DIR)
sys.path.insert(0, TESTS_SEC_DIR)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "tests"))

from test_reporter import save_report
from tls_config import SA_URL, AE_URL, sa_verify, ae_verify, ensure_tls_certs, admin_cert
from common import (create_test_election, clean_election_state, start_servers, stop_servers,
                    request_token, pow_fields, close_payload, trustee_shares, BULLETIN_BOARD_PATH)
from bb_chain import block_hash
from crypto import blind_rsa
from crypto.keys import (deserialize_public_key, load_private_key, generate_rsa_keypair,
                         serialize_public_key, recover_private_key)
from crypto.merkle import MerkleTree
from crypto.rsa_oaep import encrypt, raw_decrypt
from crypto.rsa_pss import sign
import vote_token

VOTERS = [{"id": f"v00{i}", "email": f"elettore{i}@unisa.it", "username": f"elettore{i}",
           "password": f"password_{i}"} for i in (1, 2, 3, 4)]
CHOICES = [0, 1, 0]  # voti dei primi tre elettori; il quarto ottiene il token ma arriva tardi
OK_LINE = "TUTTE LE VERIFICHE PUBBLICHE SONO RIUSCITE"


# ---------------------------------------------------------------------------
# Strumenti dell'attaccante (AE)
# ---------------------------------------------------------------------------

def reseal(bb: list, ae_private, start: int) -> list:
    """
    L'AE, dal primo blocco modificato in poi, ricollega la catena (prev_hash),
    ricalcola la Merkle Root e ri-firma i blocchi che firma lei. Il blocco di
    riconciliazione del SA resta com'è: l'AE non ha la chiave del SA.
    """
    for i in range(start, len(bb)):
        block = bb[i]
        if block["type"] == "reconciliation_sa":
            continue
        if i:
            block["data"]["prev_hash"] = block_hash(bb[i - 1])
        if block["type"] == "merkle_root":
            tree = MerkleTree()
            for vote in (b for b in bb if b["type"] == "vote"):
                tree.add_leaf(json.dumps(vote["data"], sort_keys=True).encode("utf-8"))
            block["data"]["merkle_root"] = tree.get_root()
        block["signature"] = sign(ae_private, json.dumps(block["data"], sort_keys=True).encode("utf-8")).hex()
    return bb


def index_of(bb: list, block_type: str) -> int:
    return next(i for i, b in enumerate(bb) if b["type"] == block_type)


def drop_ballot(bb: list, number: int) -> int:
    """Toglie una scheda da registro, scrutinio e conteggio dell'AE; restituisce la sua posizione."""
    victim = [b for b in bb if b["type"] == "vote"][number]
    position = bb.index(victim)
    bb.remove(victim)
    tally = bb[index_of(bb, "scrutinio")]["data"]
    entry = next(v for v in tally["voti_verificati"] if v["enc_vote"] == victim["data"]["enc_vote"])
    tally["voti_verificati"].remove(entry)
    tally["risultato_aggregato"][entry["voto_chiaro"]] -= 1
    bb[index_of(bb, "reconciliation_ae")]["data"]["total_votes"] -= 1
    return position


def observe(bb: list) -> tuple:
    """Pubblica il registro dato, esegue l'Observer e restituisce (accettato, righe dei controlli falliti)."""
    with open(BULLETIN_BOARD_PATH, "w", encoding="utf-8") as f:
        json.dump(bb, f, indent=2)
    out = subprocess.run([sys.executable, os.path.join(SRC_DIR, "observer.py")], cwd=PROJECT_ROOT,
                         capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL,
                         env={**os.environ, "PYTHONIOENCODING": "utf-8"}).stdout
    findings, failing = [], False
    for line in out.splitlines():
        if "FAIL" in line:
            findings.append(line.strip())
            failing = True
        elif failing and line.startswith("   -"):
            findings.append("    " + line.strip()[:110])
        elif failing and line.startswith("   ") and "Chiavi" in line:
            findings.append("    " + line.strip())
        else:
            failing = False
    return OK_LINE in out, findings


def main():
    print("=" * 84)
    print("  TEST: UN'AE DISONESTA RISCRIVE IL BULLETIN BOARD")
    print("=" * 84)
    print("""
L'AE firma quasi tutti i blocchi del registro, quindi può riscriverlo e ri-firmarlo.
La domanda è: la verifica universale (Observer) se ne accorge? Il test usa
l'attaccante più forte: ha tutte le chiavi dell'AE, agisce dopo lo scrutinio,
ricollega la catena di hash e ri-firma tutto. Non ha le chiavi del SA.
""")
    procs = {}
    results = []
    try:
        print("[SETUP] Elezione di test, server reali, tre voti...")
        ensure_tls_certs()
        init = create_test_election("observer_tampering_test", VOTERS)
        procs = start_servers()
        ae_public = deserialize_public_key(init["ae_encrypt_public"])

        def ballot(token: dict, choice: int) -> requests.Response:
            seed = os.urandom(32)
            enc = encrypt(ae_public, bytes([choice]), seed=seed).hex()
            return requests.post(f"{AE_URL}/vote", verify=ae_verify(), timeout=30, json={
                "enc_vote": enc, "enc_seed": encrypt(ae_public, seed).hex(),
                "token": token, **pow_fields(enc)})

        tokens = [request_token(v["username"], v["password"], verify=sa_verify())[1] for v in VOTERS]
        for voter, token, choice in zip(VOTERS, tokens, CHOICES):
            ballot(token, choice).raise_for_status()
            print(f"  {voter['username']} vota {init['candidates'][choice]}")

        print("\n  Il SA pubblica la riconciliazione: firma il numero di token emessi insieme")
        print("  all'hash del blocco precedente, sigillando il registro fin qui.")
        requests.post(f"{SA_URL}/reconcile", cert=admin_cert(), verify=sa_verify(), timeout=10).raise_for_status()

        late = ballot(tokens[3], 1)
        late_ok = late.status_code == 403
        print(f"\n  {VOTERS[3]['username']} prova a votare DOPO il sigillo → HTTP {late.status_code} - "
              f"{late.json().get('error')}")
        print("  (una scheda non sigillata potrebbe essere cancellata senza lasciare tracce)")

        requests.post(f"{AE_URL}/close", cert=admin_cert(), json=close_payload(),
                      verify=ae_verify(), timeout=60).raise_for_status()
        stop_servers(procs)
        procs = {}

        ae_private = load_private_key("ae_sign")
        with open(BULLETIN_BOARD_PATH, "r", encoding="utf-8") as f:
            original = json.load(f)

        def attack(title: str, what: str, why: str, bb: list, expect: str):
            print("\n" + "-" * 84)
            print(title)
            print("-" * 84)
            print(f"  Cosa fa l'AE: {what}")
            print(f"  Obiettivo:    {why}")
            accepted, findings = observe(bb)
            print("  L'Observer risponde:")
            for line in findings:
                print(f"    {line}")
            detected = not accepted and any(expect in line for line in findings)
            print(f"  {'[PASS] manomissione RILEVATA' if detected else '[FAIL] manomissione NON rilevata'}")
            results.append({"attack": title, "detected": detected, "failed_checks": findings})

        print("\n" + "-" * 84)
        print("REGISTRO ORIGINALE (controllo di riferimento)")
        print("-" * 84)
        accepted_original, findings = observe(original)
        print(f"  L'Observer accetta il registro onesto: {'sì' if accepted_original else 'NO ' + str(findings)}")

        def without_sa() -> tuple:
            bb = copy.deepcopy(original)
            position = index_of(bb, "reconciliation_sa")
            del bb[position]
            return bb, position

        # 1 -----------------------------------------------------------------
        bb, position = without_sa()
        attack("ATTACCO 1 - Sparisce la riconciliazione del SA",
               "cancella il blocco del SA e ri-firma tutti i blocchi successivi.",
               "togliere il sigillo, per poter poi riscrivere le schede.",
               reseal(bb, ae_private, position), "completezza")

        # 2 -----------------------------------------------------------------
        bb, _ = without_sa()
        position = drop_ballot(bb, 1)
        attack("ATTACCO 2 - Cancellare una scheda (dopo aver tolto il sigillo)",
               "toglie il blocco del SA e la scheda 2, corregge scrutinio e conteggio, ri-firma.",
               "far sparire un voto sgradito e cambiare il risultato.",
               reseal(bb, ae_private, position), "completezza")

        # 3 -----------------------------------------------------------------
        bb = copy.deepcopy(original)
        position = drop_ballot(bb, 1)
        attack("ATTACCO 3 - Cancellare una scheda lasciando il blocco del SA",
               "toglie la scheda 2 e ri-firma, ma non può ri-firmare il blocco del SA.",
               "come sopra, senza far notare che manca un blocco.",
               reseal(bb, ae_private, position), "catena di hash")

        # 4 -----------------------------------------------------------------
        bb, _ = without_sa()
        new_private, new_public = generate_rsa_keypair()
        bb[0]["data"]["ae_sign_public"] = serialize_public_key(new_public)
        attack("ATTACCO 4 - Registro interamente ri-firmato con una chiave AE nuova",
               "scrive una propria chiave nel blocco init e firma con quella ogni blocco.",
               "ottenere un registro con tutte le firme valide senza usare le chiavi ufficiali.",
               reseal(bb, new_private, 0), "pin trusted")

        # 5 -----------------------------------------------------------------
        bb, _ = without_sa()
        own_private, own_public = generate_rsa_keypair()
        bb[0]["data"]["sa_token_public"] = serialize_public_key(own_public)

        def own_token() -> dict:
            state = vote_token.prepare_request(own_public, init["election_id"])
            blind = blind_rsa.blind_sign(own_private, bytes.fromhex(state["blinded_msg"]))
            token = vote_token.finish_request(own_public, state, blind.hex())
            return {k: token[k] for k in ("nonce", "prefix", "signature")}

        for block in bb:
            if block["type"] == "vote":
                block["data"]["token"] = own_token()
        decrypt_key = recover_private_key(trustee_shares(2), init["election_id"])
        seed = os.urandom(32)
        enc_vote = encrypt(ae_public, bytes([0]), seed=seed)
        last = max(i for i, b in enumerate(bb) if b["type"] == "vote")
        bb.insert(last + 1, {"type": "vote", "timestamp": bb[last]["timestamp"], "signature": "",
                             "data": {"enc_vote": enc_vote.hex(), "enc_seed": "00", "token": own_token(),
                                      "timestamp": bb[last]["data"]["timestamp"]}})
        tally = bb[index_of(bb, "scrutinio")]["data"]
        favourite = init["candidates"][0]
        tally["voti_verificati"].append({"enc_vote": enc_vote.hex(), "voto_chiaro": favourite,
                                         "seed": seed.hex(), "em": raw_decrypt(decrypt_key, enc_vote).hex()})
        tally["risultato_aggregato"][favourite] += 1
        bb[index_of(bb, "reconciliation_ae")]["data"]["total_votes"] += 1
        attack("ATTACCO 5 - Riempire le urne con token di una chiave propria",
               "sostituisce la chiave dei token del SA con una sua, rifà tutti i token e aggiunge una scheda.",
               f"aggiungere un voto per {favourite}: senza la chiave del SA deve usarne una sua.",
               reseal(bb, ae_private, 0), "pin trusted")

        # 6 -----------------------------------------------------------------
        bb = copy.deepcopy(original)
        names = bb[0]["data"]["candidates"]
        names[0], names[1] = names[1], names[0]
        attack("ATTACCO 6 - Scambiare i nomi delle liste",
               "inverte le prime due liste nel blocco init e ri-firma, senza toccare le schede.",
               "attribuire a una lista i voti dell'altra.",
               reseal(bb, ae_private, 0), "catena di hash")

        passed = accepted_original and late_ok and all(r["detected"] for r in results)
        print("\n" + "=" * 84)
        print("RIEPILOGO")
        print("=" * 84)
        print(f"  Registro onesto accettato:                 {'PASS' if accepted_original else 'FAIL'}")
        print(f"  Voto dopo il sigillo del SA rifiutato:     {'PASS' if late_ok else 'FAIL'}")
        for r in results:
            print(f"  {r['attack'][:62]:<62} {'PASS' if r['detected'] else 'FAIL'}")
        print("=" * 84)
        print("  Limiti: i pin devono arrivare per un canale che l'AE non controlla (nel PoC è")
        print("  un file locale); una scheda scartata PRIMA del sigillo non è nel registro e la")
        print("  scopre solo l'elettore, con la propria ricevuta; un'AE che collude con il SA")
        print("  può ri-firmare anche la riconciliazione.")
        save_report(test_id="observer_tampering", test_name="AE disonesta che riscrive il Bulletin Board",
                    outcome="PASS" if passed else "FAIL",
                    details={"honest_accepted": accepted_original, "late_vote_rejected": late_ok, "attacks": results})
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
        try:
            input("\nPremi Invio per chiudere...")
        except EOFError:
            pass
