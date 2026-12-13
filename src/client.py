
"""
Client dell'elettore - Interfaccia a riga di comando.

Questo programma permette agli elettori di:
1. Registrarsi con un'email UNISA valida
2. Autenticarsi presso il Sistema di Autenticazione (SA)
3. Esprimere un voto cifrato
4. Salvare e visualizzare la ricevuta di voto
5. Verificare che il proprio voto sia stato incluso nello scrutinio

Il voto è cifrato con la chiave pubblica dell'Autorità Elettorale (AE)
e viene inviato insieme a:
- Un token di voto generato dall'elettore e firmato alla cieca dal SA
- Una Proof of Work per prevenire spam
- Un seed casuale per verificare l'integrità
"""

import os
import re
import json
import hashlib
import requests
import sys
from typing import Optional, List, Dict
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import serialization
from crypto.keys import deserialize_public_key
from crypto.rsa_oaep import encrypt, verify_raw_decryption, oaep_decode, modulus_length
from crypto.rsa_pss import verify
from tls_context import client_session
import vote_token
from crypto.merkle import MerkleTree, verify_proof, leaf_hash as merkle_leaf_hash
SA_URL: str = "https://localhost:5001"  # URL del Sistema di Autenticazione
AE_URL: str = "https://localhost:5002"  # URL dell'Autorità Elettorale
BULLETIN_BOARD_PATH: str = "data/bulletin_board.json"
PINS_PATH: str = "data/pins.json"
TOKENS_DIR: str = "data/tokens"  # token di voto e relativi segreti dell'elettore (solo locali)
TLS_DIR: str = "data/tls"  # CA dell'elezione, CRL e pin SPKI dei server
SECURITY_TLS_MSG = ("\nConnessione rifiutata: l'identità del server non è verificabile "
                    "(certificato non emesso dalla CA dell'elezione, revocato o con chiave diversa "
                    "da quella attesa). Possibile attacco Man-in-the-Middle.")


class SecurityError(Exception):
    """Raised when key substitution or other security violation occurs"""
    pass


def compute_public_key_fingerprint(pem_str: str) -> str:
    """Compute SHA-256 fingerprint of RSA public key in PEM format"""
    from crypto.keys import deserialize_public_key
    pubkey = deserialize_public_key(pem_str)
    pubkey_bytes = pubkey.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(pubkey_bytes).hexdigest()


class Client:
    """Classe che gestisce le operazioni dell'elettore."""

    def __init__(self):
        self.username: Optional[str] = None  # Username dell'elettore autenticato
        self.token: Optional[Dict[str, str]] = None  # Token di voto firmato alla cieca (se ottenuto)
        self.receipt: Optional[Dict] = None  # Ricevuta di voto (se ricevuta)
        self.bb: List[Dict] = []  # Bulletin Board caricato da file
        self.init_data: Dict = {}  # Dati di inizializzazione
        self.candidates: List[str] = []  # Lista candidati
        self.ae_encrypt_public: Optional[RSAPublicKey] = None  # Chiave pubblica di cifratura AE
        self.ae_sign_public: Optional[RSAPublicKey] = None  # Chiave pubblica di firma AE
        self.sa_token_public: Optional[RSAPublicKey] = None  # Chiave pubblica del SA per i token (firma cieca)
        self.trusted_pins: Dict[str, str] = {}
        self._sa_http = None  # sessioni HTTPS create alla prima connessione
        self._ae_http = None

        self.load_bulletin_board()

    def load_pins(self) -> Dict[str, str]:
        """
        Carica le impronte trusted delle chiavi pubbliche AE.

        Questo file rappresenta un canale separato rispetto al Bulletin Board.
        In un sistema reale, questi pin sarebbero distribuiti agli elettori
        tramite un canale istituzionale sicuro (es. portale web con TLS,
        comunicazione ufficiale o documento firmato).
        """
        if not os.path.exists(PINS_PATH):
            raise SecurityError(
                "File data/pins.json non trovato. Inizializza prima l'elezione e assicurati "
                "che il file dei pin trusted sia presente sul client."
            )

        with open(PINS_PATH, "r", encoding="utf-8") as f:
            pins = json.load(f)

        if not isinstance(pins, dict):
            raise SecurityError("data/pins.json non valido: il file deve contenere un oggetto JSON.")

        required = ["ae_encrypt_public", "ae_sign_public", "sa_token_public"]
        missing = [key for key in required if key not in pins]
        if missing:
            raise SecurityError(f"data/pins.json incompleto: mancano i pin {', '.join(missing)}.")

        return {
            "ae_encrypt_public": pins["ae_encrypt_public"],
            "ae_sign_public": pins["ae_sign_public"],
            "sa_token_public": pins["sa_token_public"]
        }

    def _pin_matches(self, received: str, trusted: str) -> bool:
        """Verifica un fingerprint ricevuto contro un pin trusted."""
        trusted_value = trusted[7:] if trusted.startswith("sha256:") else trusted
        return received == trusted_value

    def load_bulletin_board(self) -> None:
        """
        Carica il Bulletin Board da file locale, verifica la firma del blocco init
        e controlla le chiavi AE tramite pinning.

        Le chiavi pubbliche vengono usate solo se la firma del blocco init è valida
        e le loro impronte coincidono con quelle presenti in data/pins.json, file
        separato dal Bulletin Board.
        """
        self.trusted_pins = self.load_pins()

        with open(BULLETIN_BOARD_PATH, "r", encoding="utf-8") as f:
            self.bb = json.load(f)

        if not self.bb or self.bb[0].get("type") != "init":
            raise SecurityError("Bulletin Board non valido: blocco init mancante.")

        init_block = self.bb[0]
        self.init_data = init_block["data"]  # Dati di inizializzazione
        self.candidates = self.init_data["candidates"]  # Lista candidati

        # Verifica che il blocco init sia stato firmato dall'AE.
        ae_sign_pem = self.init_data["ae_sign_public"]
        init_signature_hex = init_block.get("signature")
        if not isinstance(init_signature_hex, str):
            raise SecurityError("Firma del blocco init mancante o non valida.")

        try:
            init_signature = bytes.fromhex(init_signature_hex)
        except ValueError:
            raise SecurityError("Firma del blocco init non valida.") from None

        ae_sign_public = deserialize_public_key(ae_sign_pem)
        init_data_json = json.dumps(self.init_data, sort_keys=True).encode('utf-8')
        if not verify(ae_sign_public, init_data_json, init_signature):
            raise SecurityError(
                "Firma del blocco init non valida. Possibile alterazione del Bulletin Board."
            )

        # Certificate Pinning: verifica le impronte delle chiavi AE contro il
        # canale trusted separato (data/pins.json), non contro il BB stesso.
        ae_encrypt_pem = self.init_data["ae_encrypt_public"]

        received_encrypt_fingerprint = compute_public_key_fingerprint(ae_encrypt_pem)
        received_sign_fingerprint = compute_public_key_fingerprint(ae_sign_pem)

        if not self._pin_matches(received_encrypt_fingerprint, self.trusted_pins["ae_encrypt_public"]):
            raise SecurityError(
                "Impronta della chiave pubblica di cifratura AE non corrispondente! "
                "Possibile attacco MitM o sostituzione del Bulletin Board."
            )
        if not self._pin_matches(received_sign_fingerprint, self.trusted_pins["ae_sign_public"]):
            raise SecurityError(
                "Impronta della chiave pubblica di firma AE non corrispondente! "
                "Possibile attacco MitM o sostituzione del Bulletin Board."
            )

        # Ora le chiavi sono state validate contro il canale trusted separato.
        self.ae_encrypt_public = deserialize_public_key(ae_encrypt_pem)
        self.ae_sign_public = ae_sign_public
        # La chiave del SA per i token è nel blocco init, la cui firma AE è stata
        # verificata sopra: serve a completare il token e a controllarne la firma.
        sa_token_pem = self.init_data["sa_token_public"]
        if not self._pin_matches(compute_public_key_fingerprint(sa_token_pem), self.trusted_pins["sa_token_public"]):
            raise SecurityError(
                "Impronta della chiave pubblica del SA per i token non corrispondente! "
                "Possibile sostituzione del Bulletin Board."
            )
        self.sa_token_public = deserialize_public_key(sa_token_pem)

    @property
    def sa_http(self):
        """Sessione HTTPS verso il SA: catena fino alla CA, CRL e pin SPKI verificati."""
        if self._sa_http is None:
            self._sa_http = client_session("sa", TLS_DIR)
        return self._sa_http

    @property
    def ae_http(self):
        """Sessione HTTPS verso l'AE: catena fino alla CA, CRL e pin SPKI verificati."""
        if self._ae_http is None:
            self._ae_http = client_session("ae", TLS_DIR)
        return self._ae_http

    def get_pow_challenge(self):
        """
        Chiede all'AE una challenge per la Proof of Work.

        La challenge è emessa e autenticata dall'AE, scade dopo pochi minuti e
        contiene la difficoltà adattiva corrente per questo client: la PoW non
        può essere precalcolata in anticipo né riutilizzata.

        Returns:
            tuple: (challenge esadecimale, difficoltà in bit), oppure (None, 0)
            se l'AE non è raggiungibile.
        """
        try:
            response = self.ae_http.get(f"{AE_URL}/pow_challenge", timeout=5)
            if response.status_code == 200:
                body = response.json()
                return body["challenge"], int(body["difficulty"])
        except requests.exceptions.RequestException:
            pass
        return None, 0

    def solve_pow(self, challenge_hex: str, enc_vote_hex: str, difficulty: int) -> str:
        """
        Risolve la Proof of Work (PoW) per poter inviare un voto.

        La PoW serve a dimostrare che l'elettore ha investito risorse computazionali,
        prevenendo attacchi di spam automatico.

        L'obiettivo è trovare un nonce tale che SHA-256(challenge || enc_vote || nonce)
        inizi con 'difficulty' bit a zero.

        Args:
            challenge_hex (str): Challenge emessa dall'AE (esadecimale)
            enc_vote_hex (str): Voto cifrato in esadecimale
            difficulty (int): Numero di bit a zero richiesti

        Returns:
            str: Nonce valido in formato esadecimale
        """
        prefix = bytes.fromhex(challenge_hex) + bytes.fromhex(enc_vote_hex)
        shift = 256 - difficulty
        nonce = 0
        print("  Risolvendo Proof of Work...", end="", flush=True)

        while True:
            # Converti il nonce in 8 byte big-endian
            nonce_bytes = nonce.to_bytes(8, byteorder='big')
            hash_result = hashlib.sha256(prefix + nonce_bytes).digest()

            # I primi 'difficulty' bit dell'hash devono essere a zero
            if int.from_bytes(hash_result, 'big') >> shift == 0:
                print(" OK")
                return nonce_bytes.hex()

            # Incrementa il nonce per il prossimo tentativo
            nonce += 1
            # Mostra un puntino ogni 100,000 tentativi per indicare progresso
            if nonce % 100000 == 0:
                print(".", end="", flush=True)

    def has_voted(self) -> bool:
        """Check if user has already voted (has a saved receipt)."""
        if not self.username:
            return False
        receipt_path = f"data/receipts/{self.username}.json"
        return os.path.exists(receipt_path)

    def is_urn_open(self) -> bool:
        """Check if urns are open by contacting AE or reading BB."""
        # First try AE status endpoint for real-time info
        try:
            r = self.ae_http.get(f"{AE_URL}/status", timeout=2)
            if r.status_code == 200:
                return r.json().get("urn_open", True)
        except requests.exceptions.RequestException:
            pass
        # Fallback to BB (check if there's a 'merkle_root' block, which means urn closed)
        for block in self.bb:
            if block['type'] == 'merkle_root':
                return False
        return True

    def can_vote(self) -> bool:
        """Check if user can perform voting (WRITE operation):
        - Authenticated
        - Urn is open
        - Has a token
        - Has NOT already voted
        """
        if not self.username:
            return False
        if not self.is_urn_open():
            return False
        if self.has_voted():
            return False
        return self.token is not None

    def register(self) -> None:
        """
        Gestisce la registrazione di un nuovo elettore.

        Richiede un'email UNISA valida, un username e una password.
        Invia i dati al SA che verifica il dominio e salva l'utente.
        """
        print("\n=== REGISTRAZIONE UTENTE ===")
        print("DISCLAIMER: questa procedura è simulativa. In un sistema reale,")
        print("la registrazione richiederebbe una verifica dell'identità, ad esempio")
        print("tramite codice inviato via email o altra procedura istituzionale.")
        print("\nPuoi registrarti solo con un'email UNISA (@studenti.unisa.it o @unisa.it)\n")

        email = input("Inserisci la tua email UNISA: ")
        username = input("Scegli un username: ")
        password = input("Scegli una password: ")

        try:
            response = self.sa_http.post(
                f"{SA_URL}/register",
                json={"email": email, "username": username, "password": password}
            )

            if response.status_code == 201:
                print(f"\n{response.json().get('message')}")
                print("Ora puoi autenticarti con le tue credenziali!")
            else:
                print(f"\nErrore: {response.json().get('error')}")

        except requests.exceptions.SSLError:
            print(SECURITY_TLS_MSG)
            return

        except requests.exceptions.ConnectionError:
            print("\nImpossibile connettersi al SA. Assicurati che sia in esecuzione.")

    @staticmethod
    def _token_path(username: str) -> str:
        return os.path.join(TOKENS_DIR, re.sub(r"[^A-Za-z0-9_.-]", "_", username) + ".json")

    def _load_token_state(self, username: str) -> Optional[Dict]:
        """Stato di una richiesta di token già avviata per QUESTA elezione, se esiste."""
        try:
            with open(self._token_path(username), "r", encoding="utf-8") as f:
                state = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return None
        if state.get("election_id") != self.init_data["election_id"]:
            return None
        return state

    def _save_token_state(self, username: str, state: Dict) -> None:
        os.makedirs(TOKENS_DIR, exist_ok=True)
        with open(self._token_path(username), "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)

    def authenticate(self) -> None:
        """
        Gestisce l'autenticazione presso il SA e l'ottenimento del token di voto.

        Il token lo genera l'elettore: sceglie un nonce casuale, lo accieca con la
        chiave pubblica del SA e invia al SA il solo messaggio accecato. Il SA,
        dopo aver verificato le credenziali, lo firma senza vederlo; il client
        rimuove l'accecamento e ottiene una firma valida sul nonce. Così il SA
        sa che l'elettore ha ottenuto un token, ma non può riconoscerlo quando
        verrà presentato all'AE e pubblicato accanto alla scheda.

        Lo stato della richiesta (nonce e fattore di accecamento) è salvato in
        data/tokens/ PRIMA dell'invio: se la risposta del SA va persa, ripetendo
        l'autenticazione si invia lo stesso messaggio e si riottiene la stessa
        firma. Senza quel file il token non è recuperabile.
        """
        username = input("Inserisci username: ")
        password = input("Inserisci password: ")

        state = self._load_token_state(username)
        is_new_state = state is None
        if is_new_state:
            state = vote_token.prepare_request(self.sa_token_public, self.init_data["election_id"])
            self._save_token_state(username, state)

        try:
            response = self.sa_http.post(
                f"{SA_URL}/authenticate",
                json={"username": username, "password": password,
                      "blinded_msg": state["blinded_msg"]}
            )

            if response.status_code == 200:
                try:
                    token = vote_token.finish_request(
                        self.sa_token_public, state, response.json()["blind_signature"])
                except (ValueError, KeyError):
                    print("\nLa firma ricevuta dal SA non è valida: il token non è stato accettato.")
                    return
                state["token"] = token
                self._save_token_state(username, state)
                self.username = username
                self.token = token
                print("\nAutenticazione riuscita! Token firmato alla cieca ricevuto.")
            else:
                error = response.json().get("error")
                if response.status_code == 409 and is_new_state:
                    # Il SA ha già firmato un token per questo elettore, ma qui non
                    # ne esiste lo stato: la richiesta appena creata è inutile.
                    try:
                        os.remove(self._token_path(username))
                    except OSError:
                        pass
                    error = (f"{error}. Lo stato locale del token (data/tokens/) non è presente "
                             "su questo dispositivo: il token non è recuperabile.")
                print(f"\nErrore: {error}")
                if is_new_state and response.status_code in (400, 401, 403, 429):
                    try:
                        os.remove(self._token_path(username))
                    except OSError:
                        pass

        except requests.exceptions.SSLError:
            print(SECURITY_TLS_MSG)
            return

        except requests.exceptions.ConnectionError:
            print("\nImpossibile connettersi al SA. Assicurati che sia in esecuzione.")

    def vote(self) -> None:
        """
        Gestisce l'espressione del voto.

        Passaggi:
        1. Verifica che l'utente sia autenticato
        2. Mostra la lista dei candidati
        3. Ottiene la scelta dell'utente
        4. Genera un seed casuale
        5. Cifra voto e seed
        6. Risolve la Proof of Work
        7. Invia il voto all'AE
        8. Salva la ricevuta ricevuta
        """
        if not self.can_vote():
            # Show specific reason why can't vote
            if not self.username:
                print("\nDevi prima autenticarti!")
            elif self.has_voted():
                print("\nHai già espresso il tuo voto! Non puoi votare di nuovo.")
            elif not self.is_urn_open():
                print("\nUrne chiuse! Non puoi più votare.")
            else:
                print("\nNessun token di voto: autenticati presso il SA.")
            return

        # Ricarica i parametri pubblici dal Bulletin Board prima del voto, così
        # da usare la configurazione corrente dell'elezione.
        self.load_bulletin_board()

        if not self.candidates:
            print("\nNessuna lista di voto configurata nel Bulletin Board. Impossibile votare.")
            return

        # Mostra la lista dei candidati
        print("\nLista candidati:")
        for i, candidate in enumerate(self.candidates):
            print(f"{i + 1}. {candidate}")

        # Ottieni la scelta dell'utente
        choice = input("\nSeleziona il numero della lista: ")
        try:
            choice_index = int(choice) - 1
            if choice_index < 0 or choice_index >= len(self.candidates):
                print("\nScelta non valida!")
                return
        except ValueError:
            print("\nInserisci un numero valido!")
            return

        # 1. Genera un seed casuale (32 byte = lunghezza del seed OAEP con SHA-256)
        #    Il seed è la randomness di padding usata internamente da RSA-OAEP.
        seed = os.urandom(32)
        # Il voto è il solo indice della lista selezionata (1 byte).
        vote_byte = choice_index.to_bytes(1, byteorder='big')

        # 2. Cifra il voto con RSA-OAEP usando ESPLICITAMENTE il seed come
        #    randomness di padding: la cifratura è così deterministica e
        #    riproducibile da chiunque conosca (voto, seed, pk_AE), abilitando
        #    la verifica universale a scrutinio concluso.
        enc_vote_bytes = encrypt(self.ae_encrypt_public, vote_byte, seed=seed)
        # Il seed viene inviato anche cifrato separatamente (enc_seed). Lo
        # scrutinio non ne dipende: l'AE ricava il seed dalla decifratura della
        # scheda stessa (EM), quindi un enc_seed incoerente non invalida il voto.
        enc_seed_bytes = encrypt(self.ae_encrypt_public, seed)
        enc_vote_hex = enc_vote_bytes.hex()
        enc_seed_hex = enc_seed_bytes.hex()

        # 3. Risolve la Proof of Work e invia il voto all'AE.
        # In caso di 400 per PoW invalida (difficoltà aumentata nel frattempo),
        # rilegge la difficoltà aggiornata e riprova automaticamente fino a
        # MAX_POW_RETRIES volte prima di arrendersi.
        MAX_POW_RETRIES = 3
        for attempt in range(1, MAX_POW_RETRIES + 1):
            challenge_hex, difficulty = self.get_pow_challenge()
            if challenge_hex is None:
                print("\nImpossibile ottenere la challenge PoW dall'AE. Assicurati che sia in esecuzione.")
                return
            if attempt > 1:
                print(f"  [Tentativo {attempt}/{MAX_POW_RETRIES}] "
                      f"Difficoltà aggiornata: {difficulty} bit")
            pow_nonce_hex = self.solve_pow(challenge_hex, enc_vote_hex, difficulty)

            try:
                response = self.ae_http.post(
                    f"{AE_URL}/vote",
                    json={
                        "enc_vote": enc_vote_hex,
                        "enc_seed": enc_seed_hex,
                        "token": self.token,
                        "pow_challenge": challenge_hex,
                        "pow_nonce": pow_nonce_hex
                    }
                )
            except requests.exceptions.SSLError:
                print(SECURITY_TLS_MSG)
                return
            except requests.exceptions.ConnectionError:
                print("\nImpossibile connettersi all'AE. Assicurati che sia in esecuzione.")
                return

            if response.status_code == 200:
                receipt_data = response.json()
                self.receipt = receipt_data

                receipt_path = f"data/receipts/{self.username}.json"
                os.makedirs(os.path.dirname(receipt_path), exist_ok=True)
                with open(receipt_path, "w", encoding="utf-8") as f:
                    json.dump(receipt_data, f, indent=2, ensure_ascii=False)

                print(f"\nVoto espresso con successo! Ricevuta salvata in {receipt_path}")
                return

            # Se l'errore è PoW invalida, potrebbe essere che la difficoltà è
            # salita mentre la calcolavamo: riprova con la difficoltà aggiornata.
            error_msg = response.json().get("error", "")
            if response.status_code == 400 and "Proof of Work" in error_msg:
                if attempt < MAX_POW_RETRIES:
                    print(f"\n  PoW non più valida (difficoltà cambiata). Ricalcolo...")
                    continue
                else:
                    print(f"\nErrore: PoW invalida dopo {MAX_POW_RETRIES} tentativi. "
                          f"Il server potrebbe essere sotto attacco.")
            else:
                print(f"\nErrore: {error_msg}")
            return

    def show_receipt(self) -> None:
        """
        Mostra la ricevuta di voto salvata per l'utente corrente.
        """
        if self.username:
            receipt_path = f"data/receipts/{self.username}.json"
            if os.path.exists(receipt_path):
                with open(receipt_path, "r", encoding="utf-8") as f:
                    receipt = json.load(f)
                print("\n=== RICEVUTA VOTO ===")
                print(json.dumps(receipt, indent=2, ensure_ascii=False))
            else:
                print("\nNessuna ricevuta trovata per questo utente.")
        else:
            print("\nDevi prima autenticarti!")

    def verify_vote(self) -> bool:
        """
        Verifica che il voto dell'utente sia stato incluso e non modificato nello scrutinio.

        Effettua sette controlli completi (WP2/3 Fase 5 - Verifica individuale):
        1. Verifica che il blocco init sia firmato e che i pin AE siano validi
        2. Verifica che la firma della ricevuta sia valida
        3. Verifica la Merkle Proof della ricevuta contro la root del momento
           del voto, la consistenza del registro (i primi tree_size voti danno
           ancora quella root) e l'inclusione nella Merkle Root finale
        4. Verifica che il blocco 'scrutinio' sia firmato dall'AE
        5. Individua il voto nel blocco 'scrutinio'
        6. CRITTOGRAFICO: verifica la decifratura pubblicata (EM^e mod n == c) e
           riesegue RSA-OAEP con il seed pubblicato per confrontarlo con enc_vote
        7. Mostra il risultato finale

        Returns:
            bool: True se tutte le verifiche sono riuscite, False altrimenti
            (permette ai test di certificare l'esito senza analizzare l'output).
        """
        if self.username:
            receipt_path = f"data/receipts/{self.username}.json"
            if not os.path.exists(receipt_path):
                print("\nNessuna ricevuta trovata per questo utente.")
                return False

            # Carica la ricevuta
            with open(receipt_path, "r", encoding="utf-8") as f:
                receipt = json.load(f)

            # Ricarica il Bulletin Board per ottenere la Merkle Root finale
            self.load_bulletin_board()

            # 1. Ottieni la Merkle Root finale dal Bulletin Board
            merkle_root = None
            for block in self.bb:
                if block['type'] == 'merkle_root':
                    merkle_root = block['data']['merkle_root']
                    break

            if not merkle_root:
                print("\nUrne non ancora chiuse e scrutinio non eseguito.")
                return False

            # 2. Verifica la firma della ricevuta con la chiave pubblica dell'AE
            # La firma copre tutti i campi della ricevuta tranne la firma stessa
            # (compatibile sia con le ricevute nuove, che includono tree_size e
            # merkle_root_at_vote, sia con quelle del formato precedente).
            receipt_data_to_verify = {k: v for k, v in receipt.items() if k != 'ae_signature'}
            receipt_json = json.dumps(receipt_data_to_verify, sort_keys=True).encode('utf-8')
            receipt_signature = bytes.fromhex(receipt['ae_signature'])

            if not verify(self.ae_sign_public, receipt_json, receipt_signature):
                print("\nVerifica firma ricevuta fallita!")
                return False

            # 3. Ottieni il record del voto dal Bulletin Board, nella posizione
            #    indicata dalla ricevuta firmata (leaf_index).
            vote_blocks = [block for block in self.bb if block['type'] == 'vote']
            leaf_index = receipt['leaf_index']
            if not (0 <= leaf_index < len(vote_blocks)) or \
                    vote_blocks[leaf_index]['data']['enc_vote'] != receipt['enc_vote']:
                print("\nScheda non trovata nel Bulletin Board alla posizione indicata dalla ricevuta!")
                return False

            vote_record = vote_blocks[leaf_index]['data']
            record_bytes = json.dumps(vote_record, sort_keys=True).encode('utf-8')
            leaf_hash = merkle_leaf_hash(record_bytes)

            # 4. Verifica Merkle. La proof nella ricevuta è relativa all'albero
            #    AL MOMENTO DEL VOTO (i voti successivi cambiano il percorso),
            #    quindi va verificata contro merkle_root_at_vote, non contro la
            #    root finale. Si controlla poi che il registro non sia stato
            #    riscritto e che il voto sia incluso nella root finale.
            rebuilt = MerkleTree()
            prefix_root = None
            tree_size = receipt.get('tree_size')
            for i, block in enumerate(vote_blocks):
                rebuilt.add_leaf(json.dumps(block['data'], sort_keys=True).encode('utf-8'))
                if tree_size is not None and i + 1 == tree_size:
                    prefix_root = rebuilt.get_root()

            if 'merkle_root_at_vote' in receipt and tree_size is not None:
                # 4a. La proof firmata dimostra l'inclusione nella root del momento del voto
                if not verify_proof(leaf_hash, receipt['merkle_proof'], receipt['merkle_root_at_vote']):
                    print("\nVerifica Merkle Proof della ricevuta fallita!")
                    return False
                # 4b. Consistenza: i primi tree_size voti del Bulletin Board
                #     producono ancora la root firmata nella ricevuta, cioè il
                #     registro non è stato alterato dopo il voto.
                if prefix_root != receipt['merkle_root_at_vote']:
                    print("\nIl Bulletin Board non è coerente con la root registrata al momento del voto!")
                    return False
            else:
                print("\nRicevuta nel formato precedente (senza root al momento del voto): "
                      "si verifica solo l'inclusione nella root finale.")

            # 4c. La ricostruzione dal Bulletin Board produce la root finale
            #     firmata e il voto è incluso in essa.
            if rebuilt.get_root() != merkle_root:
                print("\nLa Merkle Root finale non corrisponde ai voti del Bulletin Board!")
                return False
            if not verify_proof(leaf_hash, rebuilt.get_proof(leaf_index), merkle_root):
                print("\nVerifica Merkle Proof contro la root finale fallita!")
                return False

            # 5. Ottieni e verifica il blocco 'scrutinio'
            scrutinio_block = None
            for block in self.bb:
                if block['type'] == 'scrutinio':
                    scrutinio_block = block
                    break

            if not scrutinio_block:
                print("\nVoto incluso nel Merkle Tree, ma scrutinio non ancora pubblicato.")
                return False

            scrutinio_data = scrutinio_block.get("data")
            scrutinio_signature_hex = scrutinio_block.get("signature")
            if not isinstance(scrutinio_signature_hex, str):
                print("\nVerifica firma scrutinio fallita: firma mancante o non valida.")
                return False

            try:
                scrutinio_signature = bytes.fromhex(scrutinio_signature_hex)
            except ValueError:
                print("\nVerifica firma scrutinio fallita: firma non valida.")
                return False

            scrutinio_data_json = json.dumps(scrutinio_data, sort_keys=True).encode('utf-8')
            if not verify(self.ae_sign_public, scrutinio_data_json, scrutinio_signature):
                print("\nVerifica firma scrutinio fallita!")
                return False

            scrutinated = scrutinio_data.get("voti_verificati", [])
            matching = next(
                (v for v in scrutinated if v.get("enc_vote") == receipt['enc_vote']),
                None
            )

            if not matching:
                print("\nLa tua scheda è nel Merkle Tree ma non risulta tra i voti scrutinati!")
                return False

            # 6. CRITTOGRAFICO: Riesegui RSA-OAEP usando seed pubblicato e voto in chiaro
            print("\n--- VERIFICA CRITTOGRAFICA (WP2 Fase 5) ---")
            print(f"Voto in chiaro pubblicato: {matching.get('voto_chiaro')}")
            print(f"Seed pubblicato: {matching.get('seed')[:30]}...")

            # Converti voto chiaro e seed in bytes
            voto_chiaro_str = matching.get('voto_chiaro')

            # 6a. Decifratura verificabile: l'AE pubblica EM = c^d mod n. Con la
            #     sola chiave pubblica si controlla che EM^e mod n == c e si
            #     decodifica EM in modo indipendente: il contenuto ricavato deve
            #     coincidere con quello dichiarato dall'AE (anche per le nulle).
            em_hex = matching.get('em')
            if em_hex is not None:
                enc_vote_bytes = bytes.fromhex(receipt['enc_vote'])
                em_bytes = bytes.fromhex(em_hex)
                if not verify_raw_decryption(self.ae_encrypt_public, enc_vote_bytes, em_bytes):
                    print("\nERRORE: la decifratura pubblicata (EM) non corrisponde alla tua scheda!")
                    return False
                try:
                    _, plain = oaep_decode(em_bytes, modulus_length(self.ae_encrypt_public))
                except ValueError:
                    plain = b""
                expected = (self.candidates[plain[0]]
                            if len(plain) == 1 and plain[0] < len(self.candidates) else "Scheda nulla")
                print(f"Contenuto ricavato dalla decifratura pubblicata (EM): {expected}")
                if expected != voto_chiaro_str:
                    print("\nERRORE: l'AE dichiara un contenuto diverso da quello della tua scheda!")
                    return False

            if voto_chiaro_str == "Scheda nulla":
                print("\nNota: scheda nulla. Il contenuto è stato verificato tramite EM;"
                      " non c'è un indice di candidato da ricifrare.")
            else:
                voto_chiaro_index = int(self.candidates.index(voto_chiaro_str))  # indice (es: 0,1,2)
                voto_chiaro_bytes = voto_chiaro_index.to_bytes(1, byteorder='big')
                seed_pubblicato_bytes = bytes.fromhex(matching.get('seed'))

            # Only perform cryptographic verification for valid votes, not null ballots
            if voto_chiaro_str != "Scheda nulla":
                # Riesegui encrypt() esattamente come è stato fatto originariamente,
                # usando AES public key e seed_pubblicato come randomness
                enc_vote_verify_bytes = encrypt(self.ae_encrypt_public, voto_chiaro_bytes, seed=seed_pubblicato_bytes)
                enc_vote_verify_hex = enc_vote_verify_bytes.hex()

                print(f"\nEnc_vote ricevuta (client): {receipt['enc_vote'][:50]}...")
                print(f"Enc_vote ricostruito:    {enc_vote_verify_hex[:50]}...")

                if enc_vote_verify_hex != receipt['enc_vote']:
                    print("\nERRORE CRITTOGRAFICO: I ciphertext NON corrispondono!")
                    print("L'AE potrebbe aver modificato il tuo voto durante lo scrutinio!")
                    return False

            # Tutti i controlli passati!
            print("\n✅ Tutte le verifiche sono riuscite!")
            print("   1. Firma ricevuta valida")
            print("   2. Merkle Proof valida (voto incluso nel tree)")
            print("   3. Firma scrutinio valida")
            print("   4. Voto presente nel blocco 'scrutinio'")
            if voto_chiaro_str != "Scheda nulla":
                print("   5. CRITTOGRAFICO: Ciphertext ricostruito corrisponde a quello originale")
            print("\nVoto correttamente conteggiato e non manipolato!")
            print(f"   Voto in chiaro pubblicato: {matching.get('voto_chiaro')}")
            return True

        else:
            print("\nDevi prima autenticarti!")
            return False

    def menu(self) -> None:
        """
        Mostra il menu principale dell'applicazione e gestisce l'interazione con l'utente.
        """
        while True:
            print("\n=== SISTEMA DI VOTO ELETTRONICO ===")
            if self.username:
                print(f"Utente autenticato: {self.username}")
                # Show status information
                if self.can_vote():
                    print("Stato: Modalità completa - Puoi esprimere il voto!")
                else:
                    print("Stato: Modalità sola lettura - Non puoi votare, ma puoi verificare il tuo voto.")
                if self.has_voted():
                    print("   - Hai già espresso il voto.")
                if not self.is_urn_open():
                    print("   - Urne chiuse.")
            else:
                print("Utente autenticato: nessuno")

            print("\nMenu:")
            print("1. Registrati (solo email UNISA)")
            print("2. Autenticati presso il SA")
            if self.can_vote():
                print("3. Esprimi il tuo voto")
            print("4. Visualizza ricevuta")
            print("5. Verifica inclusione del tuo voto")
            print("0. Esci")

            choice = input("\nSeleziona un'opzione: ")

            if choice == '1':
                self.register()
            elif choice == '2':
                self.authenticate()
            elif choice == '3':
                if self.can_vote():
                    self.vote()
                else:
                    print("\nOperazione non permessa in modalità sola lettura!")
            elif choice == '4':
                self.show_receipt()
            elif choice == '5':
                self.verify_vote()
            elif choice == '0':
                print("\nArrivederci!")
                break
            else:
                print("\nOpzione non valida!")


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    try:
        client = Client()
        client.menu()
    except SecurityError as e:
        print(f"\nErrore di sicurezza: {e}")
        print("Il client non può continuare senza pin trusted validi.")
        input("\nPremi Invio per uscire...")

