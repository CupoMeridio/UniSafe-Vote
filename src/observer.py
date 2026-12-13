
"""
Verifica Universale - Strumento per controllare l'integrità dell'elezione.

Questo programma permette a chiunque di verificare che l'elezione
si sia svolta correttamente, analizzando il Bulletin Board.

Le verifiche effettuate sono:
1. Verifica della firma del blocco di inizializzazione
2. Verifica della firma del blocco con la Merkle Root
3. Verifica della firma del blocco con i risultati dello scrutinio
4. Ricostruzione del Merkle Tree e verifica che corrisponda alla Root pubblicata
5. Verifica pubblica della decifratura di OGNI scheda (EM^e mod n == c),
   schede nulle comprese, e del conteggio aggregato
6. Verifica delle Merkle Proof per ogni singolo voto
7. Riconciliazione tra token emessi e schede
8. Catena di hash (prev_hash) e firma di ogni blocco del Bulletin Board
9. Token firmato alla cieca dal SA per ogni scheda, con nonce distinti
10. Chiavi del blocco init uguali ai pin trusted (data/pins.json)
11. Completezza del registro: blocchi di chiusura presenti una sola volta e
    nessuna scheda dopo la riconciliazione del SA

I passi 10 e 11 sono quelli che rendono efficaci gli altri contro un'AE
disonesta. L'AE firma quasi tutto il registro, comprese le chiavi pubblicate nel
blocco init: senza pin esterni potrebbe sostituirle e ri-firmare tutto. La
riconciliazione del SA, che l'AE non può ri-firmare, contiene l'hash del blocco
precedente e quindi SIGILLA l'intero registro fino a quel punto: senza
pretenderne la presenza l'AE potrebbe toglierla e riscrivere le schede.

Tutto questo è possibile grazie al fatto che il Bulletin Board è un
registro append-only, pubblico e firmato digitalmente.
"""

import os
import json
import hashlib
import sys
from typing import List, Dict
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto.keys import deserialize_public_key
from crypto.rsa_pss import verify
from crypto.rsa_oaep import encrypt, verify_raw_decryption, oaep_decode, is_valid_ciphertext, modulus_length
from crypto.merkle import MerkleTree, verify_proof, leaf_hash as merkle_leaf_hash
from bb_chain import find_chain_break, block_hash
from vote_token import verify_token


PINS_PATH = "data/pins.json"
PINNED_KEYS = ("ae_sign_public", "ae_encrypt_public", "sa_sign_public", "sa_token_public")


def key_fingerprint(pem: str) -> str:
    """Impronta SHA-256 (DER SubjectPublicKeyInfo) di una chiave pubblica."""
    der = deserialize_public_key(pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def check_key_pins(init_data: Dict, pins: Dict) -> List[str]:
    """
    Confronta le chiavi del blocco init con i pin distribuiti fuori dal registro.

    Returns:
        I nomi delle chiavi senza pin o diverse da quella attesa.
    """
    wrong = []
    for name in PINNED_KEYS:
        expected = str(pins.get(name, "")).removeprefix("sha256:")
        if not expected or name not in init_data or key_fingerprint(init_data[name]) != expected:
            wrong.append(name)
    return wrong


def check_registry_completeness(bb: List[Dict]) -> List[str]:
    """
    Controlla che il registro chiuso contenga tutto ciò che deve.

    Returns:
        La descrizione dei problemi trovati (lista vuota se il registro è completo).
    """
    types = [block.get("type") for block in bb]
    problems = []
    for name in ("init", "reconciliation_sa", "reconciliation_ae", "merkle_root", "scrutinio"):
        if types.count(name) != 1:
            problems.append(f"blocco '{name}' presente {types.count(name)} volte (attesa: 1)")
    if not types or types[0] != "init":
        problems.append("il primo blocco non è 'init'")
    if "reconciliation_sa" in types:
        unsealed = [i for i, t in enumerate(types) if t == "vote" and i > types.index("reconciliation_sa")]
        if unsealed:
            problems.append(f"schede registrate dopo la riconciliazione del SA, quindi non sigillate: blocchi {unsealed}")
    return problems


def check_vote_tokens(bb: List[Dict], init_data: Dict) -> tuple:
    """
    Verifica il token pubblicato accanto a ogni scheda.

    L'AE pubblica per ciascuna scheda il token con cui è stata autorizzata
    (nonce, prefisso, firma cieca del SA). Poiché il SA ha firmato il nonce senza
    vederlo, il nonce non rivela l'elettore, ma prova che un elettore autorizzato
    ha ottenuto la firma: l'AE da sola non può quindi aggiungere schede. Il nonce
    deve essere unico: un token non può autorizzare due schede.

    Returns:
        (numero di schede, indici delle schede senza un token valido,
        indici delle schede con un nonce già comparso)
    """
    sa_token_public = deserialize_public_key(init_data["sa_token_public"])
    election_id = init_data["election_id"]
    vote_blocks = [block for block in bb if block["type"] == "vote"]
    invalid_tokens = []
    duplicated_nonces = []
    nonces_seen = set()
    for i, vote_block in enumerate(vote_blocks):
        published = vote_block["data"].get("token")
        token = {"election_id": election_id, **published} if isinstance(published, dict) else None
        if not verify_token(sa_token_public, election_id, token):
            invalid_tokens.append(i)
            continue
        if token["nonce"] in nonces_seen:
            duplicated_nonces.append(i)
        nonces_seen.add(token["nonce"])
    return len(vote_blocks), invalid_tokens, duplicated_nonces


def main() -> None:
    print("=== VERIFICA UNIVERSALE ===")

    bulletin_board_path = "data/bulletin_board.json"
    if not os.path.exists(bulletin_board_path):
        print("Bulletin Board non trovato!")
        return

    with open(bulletin_board_path, "r", encoding="utf-8") as f:
        bb = json.load(f)

    scrutinio_presente = any(block.get("type") == "scrutinio" for block in bb)
    merkle_root_presente = any(block.get("type") == "merkle_root" for block in bb)

    if not scrutinio_presente or not merkle_root_presente:
        print("Verifica universale finale non disponibile: mancano ancora Merkle Root e/o scrutinio.")
        print("Prima chiudi le urne e avvia lo scrutinio (opzione 5 nel pannello).")
        try:
            input("\nPremi Invio per chiudere...")
        except (EOFError, KeyboardInterrupt):
            pass
        return

    if len(bb) < 3:  # init + votes (at least one) + merkle_root + scrutinio
        print("Scrutinio non ancora eseguito!")
        return

    # Ottieni i dati iniziali
    init_block = bb[0]
    init_data = init_block["data"]
    ae_sign_public = deserialize_public_key(init_data["ae_sign_public"])
    ae_encrypt_public = deserialize_public_key(init_data["ae_encrypt_public"])
    sa_sign_public = deserialize_public_key(init_data["sa_sign_public"])
    candidates = init_data["candidates"]
    NULL_LABEL = "Scheda nulla"

    all_passed = True
    vote_blocks = [block for block in bb if block["type"] == "vote"]

    # 1. Verifica firma del blocco init
    print("\n1. Verifica firma blocco init... ", end="")
    init_data_json = json.dumps(init_data, sort_keys=True).encode('utf-8')
    init_signature = bytes.fromhex(init_block["signature"])
    if verify(ae_sign_public, init_data_json, init_signature):
        print("OK")
    else:
        print("FAIL")
        all_passed = False

    # 2. Ottieni blocco merkle_root e verifica firma
    merkle_root_block = None
    for block in bb:
        if block["type"] == "merkle_root":
            merkle_root_block = block
            break

    if not merkle_root_block:
        print("\n2. Verifica firma blocco merkle_root... FAIL (blocco non trovato)")
        all_passed = False
    else:
        print("\n2. Verifica firma blocco merkle_root... ", end="")
        root_data_json = json.dumps(merkle_root_block["data"], sort_keys=True).encode('utf-8')
        root_signature = bytes.fromhex(merkle_root_block["signature"])
        if verify(ae_sign_public, root_data_json, root_signature):
            print("OK")
        else:
            print("FAIL")
            all_passed = False

    merkle_root = merkle_root_block["data"]["merkle_root"] if merkle_root_block else None

    # 3. Ottieni blocco scrutinio e verifica firma
    scrutinio_block = None
    for block in bb:
        if block["type"] == "scrutinio":
            scrutinio_block = block
            break

    if not scrutinio_block:
        print("\n3. Verifica firma blocco scrutinio... FAIL (blocco non trovato)")
        all_passed = False
    else:
        print("\n3. Verifica firma blocco scrutinio... ", end="")
        scrutinio_data_json = json.dumps(scrutinio_block["data"], sort_keys=True).encode('utf-8')
        scrutinio_signature = bytes.fromhex(scrutinio_block["signature"])
        if verify(ae_sign_public, scrutinio_data_json, scrutinio_signature):
            print("OK")
        else:
            print("FAIL")
            all_passed = False

    scrutinio_data = scrutinio_block["data"] if scrutinio_block else None

    if scrutinio_data and merkle_root:
        # 4. Ricostruisci Merkle Tree da tutti i voti e verifica la root
        print("\n4. Ricostruzione Merkle Tree e verifica root... ", end="")
        reconstructed_tree = MerkleTree()
        vote_blocks = [block for block in bb if block["type"] == "vote"]

        for vote_block in vote_blocks:
            record_bytes = json.dumps(vote_block["data"], sort_keys=True).encode('utf-8')
            reconstructed_tree.add_leaf(record_bytes)

        if reconstructed_tree.get_root() == merkle_root:
            print("OK")
        else:
            print("FAIL")
            all_passed = False

        # 5. Verifica dati pubblici del blocco scrutinio tramite DECIFRATURA
        #    VERIFICABILE. Per ogni scheda l'AE pubblica EM = c^d mod n: con la
        #    sola chiave pubblica si controlla che EM^e mod n == c (esiste un
        #    solo EM con questa proprietà) e si decodifica EM ricavando voto e
        #    seed. Il contenuto di ogni scheda, NULLE COMPRESE, viene così
        #    ricostruito in modo indipendente: l'AE non può dichiarare nulla una
        #    scheda valida né attribuirle un candidato diverso.
        print("\n5. Verifica pubblica delle decifrature (EM) e conteggio aggregato... ", end="")
        scrutinated_votes = scrutinio_data.get("voti_verificati", [])
        scrutinated_enc_votes = [vote.get("enc_vote") for vote in scrutinated_votes]
        vote_block_enc_votes = [block["data"]["enc_vote"] for block in vote_blocks]

        scrutinated_set = set(scrutinated_enc_votes)
        vote_block_set = set(vote_block_enc_votes)
        public_votes_ok = (
            scrutinated_set == vote_block_set
            and len(scrutinated_enc_votes) == len(scrutinated_set)
            and len(vote_block_enc_votes) == len(vote_block_set)
        )

        valid_labels = set(candidates) | {NULL_LABEL}
        verified_counts = {c: 0 for c in candidates}
        verified_counts[NULL_LABEL] = 0
        k = modulus_length(ae_encrypt_public)
        problems = []

        for verified_vote in scrutinated_votes:
            enc_vote_hex = verified_vote.get("enc_vote")
            candidate = verified_vote.get("voto_chiaro")
            em_hex = verified_vote.get("em")
            seed_hex = verified_vote.get("seed", "")

            if (not enc_vote_hex or enc_vote_hex not in vote_block_set
                    or candidate not in valid_labels or em_hex is None):
                problems.append(f"voce di scrutinio incompleta o estranea: {str(enc_vote_hex)[:32]}...")
                continue

            try:
                enc_vote_bytes = bytes.fromhex(enc_vote_hex)
                em_bytes = bytes.fromhex(em_hex)
            except ValueError:
                problems.append(f"campi non esadecimali per {enc_vote_hex[:32]}...")
                continue

            # Contenuto ricostruito in modo indipendente dall'AE
            if not em_bytes:
                # Nessun EM: ammesso solo se il ciphertext è malformato
                if is_valid_ciphertext(ae_encrypt_public, enc_vote_bytes):
                    problems.append(f"EM mancante per una scheda ben formata: {enc_vote_hex[:32]}...")
                    continue
                expected, expected_seed = NULL_LABEL, b""
            else:
                if not verify_raw_decryption(ae_encrypt_public, enc_vote_bytes, em_bytes):
                    problems.append(f"EM non corrisponde alla scheda (EM^e mod n != c): {enc_vote_hex[:32]}...")
                    continue
                try:
                    expected_seed, plain = oaep_decode(em_bytes, k)
                except ValueError:
                    expected_seed, plain = b"", b""
                if len(plain) == 1 and 0 <= plain[0] < len(candidates):
                    expected = candidates[plain[0]]
                else:
                    expected = NULL_LABEL

            if candidate != expected:
                problems.append(f"l'AE dichiara '{candidate}' ma la scheda contiene '{expected}': {enc_vote_hex[:32]}...")
                continue
            if seed_hex != expected_seed.hex():
                problems.append(f"seed pubblicato diverso da quello contenuto in EM: {enc_vote_hex[:32]}...")
                continue

            # Ricifratura con il seed pubblicato (la stessa verifica del client)
            if candidate != NULL_LABEL:
                vote_byte = candidates.index(candidate).to_bytes(1, byteorder='big')
                if encrypt(ae_encrypt_public, vote_byte, seed=expected_seed).hex() != enc_vote_hex:
                    problems.append(f"ricifratura non corrispondente: {enc_vote_hex[:32]}...")
                    continue

            verified_counts[candidate] += 1

        if problems:
            public_votes_ok = False

        # Verifica che il conteggio aggregato corrisponda
        if public_votes_ok and verified_counts == scrutinio_data["risultato_aggregato"]:
            print("OK")
            print(f"   Conteggio verificato: {verified_counts}")
        else:
            print("FAIL")
            all_passed = False
            if not public_votes_ok:
                print("   Uno o più voti scrutinati non corrispondono ai blocchi voto o alla decifratura pubblicata.")
                for problem in problems:
                    print(f"   - {problem}")
            if verified_counts != scrutinio_data["risultato_aggregato"]:
                print(f"   Conteggio atteso: {scrutinio_data['risultato_aggregato']}")
                print(f"   Conteggio ricostruito: {verified_counts}")

    # 6. Verifica Merkle Proof per ogni voto (usando l'albero ricostruito)
    print("\n6. Verifica Merkle Proof per ogni voto... ", end="")
    if merkle_root and vote_blocks:
        proofs_ok = True
        for i, vote_block in enumerate(vote_blocks):
            # Genera proof dall'albero ricostruito
            record_bytes = json.dumps(vote_block["data"], sort_keys=True).encode('utf-8')
            leaf_hash = merkle_leaf_hash(record_bytes)
            proof = reconstructed_tree.get_proof(i)

            if not verify_proof(leaf_hash, proof, merkle_root):
                proofs_ok = False
                break

        if proofs_ok:
            print("OK")
        else:
            print("FAIL")
            all_passed = False
    else:
        print("Saltato (nessun voto)")

    # 7. Verifica riconciliazione
    print("\n7. Verifica riconciliazione token e schede... ", end="")
    rec_sa_block = next((b for b in bb if b["type"] == "reconciliation_sa"), None)
    rec_ae_block = next((b for b in bb if b["type"] == "reconciliation_ae"), None)
    
    if rec_sa_block and rec_ae_block:
        # Verifica firme
        sa_data_json = json.dumps(rec_sa_block["data"], sort_keys=True).encode('utf-8')
        sa_sig = bytes.fromhex(rec_sa_block["signature"])
        ae_data_json = json.dumps(rec_ae_block["data"], sort_keys=True).encode('utf-8')
        ae_sig = bytes.fromhex(rec_ae_block["signature"])
        
        if not verify(sa_sign_public, sa_data_json, sa_sig) or not verify(ae_sign_public, ae_data_json, ae_sig):
            print("FAIL (Firme non valide)")
            all_passed = False
        else:
            total_tokens = rec_sa_block["data"]["total_tokens"]
            total_votes = rec_ae_block["data"]["total_votes"]
            received_vote_blocks = len(vote_blocks)
            
            if total_votes != received_vote_blocks:
                print(f"FAIL (Voti dichiarati {total_votes} != Blocchi voto {received_vote_blocks})")
                all_passed = False
            elif total_votes <= total_tokens:
                print(f"OK ({total_votes} voti su {total_tokens} token emessi)")
            else:
                print(f"FAIL (Voti ricevuti {total_votes} > Token emessi {total_tokens})")
                all_passed = False
    else:
        print("FAIL (Blocchi di riconciliazione mancanti)")
        all_passed = False


    # 8. Catena di hash e firma di OGNI blocco. Le verifiche precedenti
    #    controllano solo alcuni blocchi: qui si verifica che ogni blocco sia
    #    firmato dall'autorità che lo ha emesso (il SA per la propria
    #    riconciliazione, l'AE per tutti gli altri) e che la sequenza non sia
    #    stata alterata (nessun blocco rimosso, inserito o riordinato).
    print("\n8. Verifica catena di hash e firme di tutti i blocchi... ", end="")
    chain_break = find_chain_break(bb)
    bad_signatures = []
    for i, block in enumerate(bb):
        signer = sa_sign_public if block["type"] == "reconciliation_sa" else ae_sign_public
        try:
            sig = bytes.fromhex(block["signature"])
        except (KeyError, ValueError):
            bad_signatures.append(i)
            continue
        if not verify(signer, json.dumps(block["data"], sort_keys=True).encode('utf-8'), sig):
            bad_signatures.append(i)
    if chain_break is None and not bad_signatures:
        print(f"OK ({len(bb)} blocchi collegati, firme valide; ultimo hash {block_hash(bb[-1])[:16]}...)")
    else:
        print("FAIL")
        all_passed = False
        if chain_break is not None:
            print(f"   Catena interrotta al blocco {chain_break} ({bb[chain_break]['type']}): "
                  f"prev_hash non corrisponde al blocco precedente.")
        if bad_signatures:
            print(f"   Firme non valide nei blocchi: {bad_signatures}")

    # 9. Token di OGNI scheda. L'AE pubblica accanto a ciascuna scheda il token
    #    con cui è stata autorizzata (nonce, prefisso, firma cieca del SA).
    #    Poiché il SA ha firmato il nonce senza vederlo, il nonce non rivela
    #    l'elettore, ma prova che un elettore autorizzato ha ottenuto la firma:
    #    l'AE da sola non può quindi aggiungere schede. Il nonce deve essere
    #    unico: un token non può autorizzare due schede.
    print("\n9. Verifica dei token firmati dal SA per ogni scheda... ", end="")
    n_votes, invalid_tokens, duplicated_nonces = check_vote_tokens(bb, init_data)
    if not invalid_tokens and not duplicated_nonces:
        print(f"OK ({n_votes} schede, ciascuna con un token valido e un nonce distinto)")
    else:
        print("FAIL")
        all_passed = False
        if invalid_tokens:
            print(f"   Schede senza un token valido del SA (indici): {invalid_tokens}")
        if duplicated_nonces:
            print(f"   Schede con un nonce già usato (indici): {duplicated_nonces}")

    # 10. Le chiavi usate in tutti i passi precedenti vengono dal blocco init,
    #     che è firmato dall'AE: valgono solo se coincidono con i pin ricevuti
    #     per un canale diverso dal registro.
    print("\n10. Verifica delle chiavi del registro contro i pin trusted... ", end="")
    try:
        with open(PINS_PATH, "r", encoding="utf-8") as f:
            pins = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        pins = {}
    wrong_keys = check_key_pins(init_data, pins)
    if not wrong_keys:
        print(f"OK ({len(PINNED_KEYS)} chiavi)")
    else:
        print("FAIL")
        all_passed = False
        print(f"   Chiavi senza pin o diverse da quella attesa: {', '.join(wrong_keys)}")

    # 11. Completezza del registro (vedi check_registry_completeness).
    print("\n11. Verifica della completezza del registro... ", end="")
    problems_found = check_registry_completeness(bb)
    if not problems_found:
        print("OK (riconciliazioni presenti, tutte le schede sigillate dal SA)")
    else:
        print("FAIL")
        all_passed = False
        for problem in problems_found:
            print(f"   - {problem}")

    print("\n=== RISULTATO FINALE ===")
    if all_passed:
        print("TUTTE LE VERIFICHE PUBBLICHE SONO RIUSCITE! L'elezione è coerente con il Bulletin Board.")
    else:
        print("ALCUNE VERIFICHE PUBBLICHE HANNO FALLITO! L'elezione potrebbe essere stata manipolata.")

    try:
        input("\nPremi Invio per chiudere...")
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    main()

