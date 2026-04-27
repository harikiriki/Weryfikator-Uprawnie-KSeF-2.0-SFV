import requests
import pandas as pd
from pathlib import Path
import base64
import time
from datetime import timedelta
from datetime import datetime
from cryptography.x509 import load_pem_x509_certificate
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
import os
import json
from dotenv import load_dotenv

#Kod zawiera odwołania do wersji KSeF produkcyjnej, w celu zmiany na demo należy podmienić linię 23 ze zmienną base_url
class Ksef2Authenticator:
    def __init__(self, nip, token_ksef):
        self.nip = nip
        self.token_ksef = token_ksef
        self.base_url = "https://api.ksef.mf.gov.pl/v2" #https://api-demo.ksef.mf.gov.pl/v2 #https://api.ksef.mf.gov.pl/v2
        
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0 Safari/537.36"
        }

    def autoryzuj(self):
        # ==========================================================
        # KROK 1: POBRANIE WYZWANIA (CHALLENGE) I TIMESTAMPU
        # ==========================================================
        print(f"[{datetime.now().strftime('%H:%M:%S')}] 1. Pytam KSeF 2.0 o wyzwanie (Challenge)...")
        resp_challenge = requests.post(
            f"{self.base_url}/auth/challenge",
            json={"contextIdentifier": {"type": "NIP", "value": self.nip}},
            headers=self.headers
        )
        
        if resp_challenge.status_code != 200:
            print(f"Błąd Challenge: {resp_challenge.text}")
            return None
            
        dane_challenge = resp_challenge.json()
        challenge = dane_challenge.get("challenge")
        
        # 1. Pobieramy timestamp zwrócony przez KSeF
        timestamp_str = dane_challenge.get("timestamp") 
        
        print(f"   -> Otrzymano Challenge: {challenge}")
        print(f"   -> Otrzymano surowy Timestamp: {timestamp_str}")

        # 2. Konwersja daty ISO 8601 na Unix Timestamp w milisekundach
        if timestamp_str.endswith('Z'):
            timestamp_str = timestamp_str[:-1] + '+00:00'
            
        dt_obj = datetime.fromisoformat(timestamp_str)
        timestamp_ms = int(dt_obj.timestamp() * 1000)
        
        print(f"   -> Obliczony Timestamp (ms): {timestamp_ms}")

        # ==========================================================
        # KROK 2: POBRANIE CERTYFIKATU SZYFRUJĄCEGO
        # ==========================================================
        print(f"[{datetime.now().strftime('%H:%M:%S')}] 2. Pobieram klucz publiczny z serwerów MF...")
        resp_cert = requests.get(f"{self.base_url}/security/public-key-certificates", headers=self.headers)
        
        if resp_cert.status_code != 200:
            print(f"Błąd pobierania certyfikatu: {resp_cert.text}")
            return None
            
        certyfikaty = resp_cert.json()
        klucz_publiczny_str = None
        
        for cert in certyfikaty:
            usages = cert.get("usage", [])
            if "KsefTokenEncryption" in usages:
                klucz_publiczny_str = cert.get("certificate")
                print(f"   -> Znaleziono pasujący certyfikat!")
                break
                
        if not klucz_publiczny_str:
            print("Błąd: Serwer MF nie zwrócił certyfikatu 'KsefTokenEncryption'.")
            return None

        # ==========================================================
        # KROK 3: SZYFROWANIE (Token + Challenge)
        # ==========================================================
        print(f"[{datetime.now().strftime('%H:%M:%S')}] 3. Szyfruję dane algorytmem RSA-OAEP SHA256...")
        wiadomosc = f"{self.token_ksef}|{timestamp_ms}"
        pelny_cert = f"-----BEGIN CERTIFICATE-----\n{klucz_publiczny_str}\n-----END CERTIFICATE-----"
        
        cert_obj = load_pem_x509_certificate(pelny_cert.encode('utf-8'))
        public_key = cert_obj.public_key()
        
        ciphertext = public_key.encrypt(
            wiadomosc.encode('utf-8'),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        zaszyfrowany_token = base64.b64encode(ciphertext).decode('utf-8')
        
        # ==========================================================
        # KROK 4: WYSYŁKA ZASZYFROWANEGO TOKENA I ODBIÓR TOKENA TYMCZASOWEGO
        # ==========================================================
        print(f"[{datetime.now().strftime('%H:%M:%S')}] 4. Uwierzytelniam zaszyfrowanym tokenem...")
        resp_auth = requests.post(
            f"{self.base_url}/auth/ksef-token",
            json={
                "contextIdentifier": {"type": "NIP", "value": self.nip},
                "challenge": challenge,
                "encryptedToken": zaszyfrowany_token
            },
            headers=self.headers
        )
        
        if resp_auth.status_code not in (200, 201, 202):
            print(f"Błąd logowania (Kod {resp_auth.status_code}): {resp_auth.text}")
            return None
            
        dane_logowania = resp_auth.json()
        auth_token = dane_logowania.get("authenticationToken", {}).get("token")
        nr_referencyjny = dane_logowania.get("referenceNumber")
        
        if not auth_token:
            print("Błąd: Serwer nie zwrócił tokena tymczasowego!")
            return None

        # ==========================================================
        # KROK 4.5: OCZEKIWANIE NA ZAŁADOWANIE UPRAWNIEŃ W TLE 
        # ==========================================================
        print(f"[{datetime.now().strftime('%H:%M:%S')}] -> Czekam na weryfikację uprawnień w tle (Ref: {nr_referencyjny})...")
        
        headers_tymczasowe = self.headers.copy()
        headers_tymczasowe["Authorization"] = f"Bearer {auth_token}"
        
        for proba in range(10):
            time.sleep(2)
            resp_status = requests.get(f"{self.base_url}/auth/{nr_referencyjny}", headers=headers_tymczasowe)
            
            if resp_status.status_code == 200:
                dane_statusu = resp_status.json()
                
                # Drukujemy na ekranie, co DOKŁADNIE kryje się w odpowiedzi
                print(f"      -> [DEBUG] Surowa odpowiedź statusu: {dane_statusu}")
                
                # Zabezpieczamy się na różne formaty zwracane przez KSeF 2.0
                stan = None
                if "status" in dane_statusu and isinstance(dane_statusu["status"], dict):
                    stan = dane_statusu["status"].get("code")
                elif "processingCode" in dane_statusu:
                    stan = dane_statusu.get("processingCode")
                else:
                    stan = dane_statusu.get("status") # Wariant awaryjny
                
                if stan == 200:
                    print("   -> Serwer potwierdził autentyczność Twojego konta!")
                    break
                elif stan == 100:
                    print("   -> Przetwarzanie... proszę czekać.")
                else:
                    print(f"   -> Błąd przetwarzania: Otrzymano kod {stan}.")
                    return None
            else:
                print(f"   -> Błąd odpytywania o status (Kod {resp_status.status_code}): {resp_status.text}")
                return None

        # ==========================================================
        # KROK 5: WYMIANA NA DOCELOWY ACCESS TOKEN (Z UPRAWNIENIAMI)
        # Endpoint: POST /auth/token/redeem
        # ==========================================================
        print(f"[{datetime.now().strftime('%H:%M:%S')}] 5. Wymieniam token tymczasowy na pełnoprawny Access Token...")
        
        resp_redeem = requests.post(f"{self.base_url}/auth/token/redeem", headers=headers_tymczasowe)
            
        if resp_redeem.status_code in (200, 201):
            dane_redeem = resp_redeem.json()
            docelowy_token = dane_redeem.get("accessToken", {}).get("token")
                
            print("\n=================================================")
            print(" SUKCES! MASZ PEŁNOPRAWNY TOKEN Z UPRAWNIENIAMI!")
            print("=================================================")
            print(f"Twój Access Token: {str(docelowy_token)[:20]}... \n")
            return docelowy_token
        else:
            print(f"Błąd przy wymianie na Access Token (Kod {resp_redeem.status_code}): {resp_redeem.text}")
            return None
        
    #     return poprawne_selfinvoicing, inne_bledne_uprawnienia
    def pobierz_uprawnienia_samofakturowanie(self, session_token):
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 5. Pobieram WSZYSTKIE nadane uprawnienia...")
        
        # =====================================================================
        # ETAP 1: Pobieranie uprawnień podmiotowych (SelfInvoicing, TaxRep itp.)
        # =====================================================================
        url_auth = f"{self.base_url}/permissions/query/authorizations/grants"
        
        headers_auth = self.headers.copy()
        headers_auth["Authorization"] = f"Bearer {session_token}"
        
        wszystkie_uprawnienia = []
        page_offset = 0   
        page_size = 100   
        has_more = True
        
        while has_more:
            print(f"   -> Pobieram stronę {page_offset} (Uprawnienia Podmiotowe)...")
            
            parametry_url = {"pageOffset": page_offset, "pageSize": page_size}
            payload = {"queryType": "Received"}
            
            response = requests.post(url_auth, json=payload, params=parametry_url, headers=headers_auth)
            
            if response.status_code == 200:
                dane = response.json()
                lista_z_tej_strony = dane.get("authorizationGrants", [])
                
                if not lista_z_tej_strony:
                    for key, value in dane.items():
                        if isinstance(value, list):
                            lista_z_tej_strony = value
                            break
                
                ile_pobrano = len(lista_z_tej_strony)
                wszystkie_uprawnienia.extend(lista_z_tej_strony)
                print(f"      Znaleziono {ile_pobrano} wpisów na tej stronie.")
                
                has_more = dane.get("hasMore", False)
                if has_more:
                    page_offset += 1 
                    time.sleep(0.5) 

            elif response.status_code == 429:
                sekundy = int(response.headers.get("Retry-After", 31))
                print(f"      [!] Limit KSeF (429). Czekam {sekundy} sekund...")
                time.sleep(sekundy)
            else:
                print(f"Błąd krytyczny na stronie {page_offset} (Kod {response.status_code}): {response.text}")
                break
                
        # Rozdzielamy wyniki z pierwszego etapu
        poprawne_selfinvoicing = []
        inne_bledne_uprawnienia = []
        
        for upr in wszystkie_uprawnienia:
            if "SelfInvoicing" in str(upr):
                poprawne_selfinvoicing.append(upr)
            else:
                inne_bledne_uprawnienia.append(upr)

        # =====================================================================
        # ETAP 2: Pobieranie błędnych ról fakturowych (InvoiceWrite/InvoiceRead)
        # =====================================================================
        print(f"\n   [*] Sprawdzam dodatkowy endpoint dla pomyłkowo nadanych ról (InvoiceWrite)...")
        url_entities = f"{self.base_url}/permissions/query/entities/grants"
        
        page_offset_ent = 0   
        has_more_ent = True
        
        while has_more_ent:
            print(f"   -> Pobieram stronę {page_offset_ent} (Zwykłe uprawnienia do faktur)...")
            
            parametry_url_ent = {"pageOffset": page_offset_ent, "pageSize": page_size}
            payload_ent = {} # Pusty JSON pobiera wszystkie role przypięte do naszego NIP-u
            
            response_ent = requests.post(url_entities, json=payload_ent, params=parametry_url_ent, headers=headers_auth)
            
            if response_ent.status_code == 200:
                dane_ent = response_ent.json()
                # KSeF trzyma te dane najczęściej w kluczu 'permissions'
                lista_ent = dane_ent.get("permissions", [])
                
                if not lista_ent:
                    for key, value in dane_ent.items():
                        if isinstance(value, list):
                            lista_ent = value
                            break
                            
                ile_pobrano_ent = len(lista_ent)
                # Wszystko z tego endpointu to błędne nadania w kontekście Samofakturowania
                inne_bledne_uprawnienia.extend(lista_ent)
                print(f"      Znaleziono {ile_pobrano_ent} błędnych przypisań na tej stronie.")
                
                has_more_ent = dane_ent.get("hasMore", False)
                if has_more_ent:
                    page_offset_ent += 1 
                    time.sleep(0.5) 

            elif response_ent.status_code == 429:
                sekundy = int(response_ent.headers.get("Retry-After", 31))
                print(f"      [!] Limit KSeF (429). Czekam {sekundy} sekund...")
                time.sleep(sekundy)
            else:
                # Jeśli np. nie mamy dostępu do endpointu, po prostu ignorujemy i idziemy dalej
                print(f"      [-] Pomijam dodatkowy endpoint (Kod {response_ent.status_code})")
                break

        # =====================================================================
        # PODSUMOWANIE
        # =====================================================================
        print("\n=================================================")
        print(f" SUKCES! Zakończono pobieranie ze wszystkich źródeł.")
        print(f" -> Poprawne (SelfInvoicing): {len(poprawne_selfinvoicing)}")
        print(f" -> Błędne (Inne role + InvoiceWrite): {len(inne_bledne_uprawnienia)}")
        print("=================================================\n")
        
        return poprawne_selfinvoicing, inne_bledne_uprawnienia

    def zapisz_do_excela(self, poprawne, bledne, pelna_sciezka_zapisu):        
        if not poprawne and not bledne:
            print("Brak jakichkolwiek danych do zapisu.")
            return
        
        znacznik_czasu = datetime.now().strftime("%Y-%m-%d_%H-%M")
        nazwa_arkusza_poprawne = f"OK_{znacznik_czasu}" 
        nazwa_arkusza_bledne = f"BLEDNE_{znacznik_czasu}" 
        
        kolumny_do_usuniecia = [
            "id",
            "authorizedEntityIdentifier.type",
            "authorizingEntityIdentifier.type",
            "subjectEntityDetails.subjectDetailsType",
            "subjectEntityDetails.fullName"
        ]
        
        def obrob_dane(lista_json):
            df = pd.json_normalize(lista_json)
            df = df.drop(columns=kolumny_do_usuniecia, errors='ignore')
            if 'startDate' in df.columns:
                df['startDate'] = pd.to_datetime(df['startDate']).dt.tz_localize(None)
            return df
        
        print(f"\nZapisuję wyczyszczone dane do pliku: {pelna_sciezka_zapisu} ...")
        
        try:
            with pd.ExcelWriter(pelna_sciezka_zapisu, engine='openpyxl') as writer:
                if poprawne:
                    df_poprawne = obrob_dane(poprawne)
                    df_poprawne.to_excel(writer, sheet_name=nazwa_arkusza_poprawne, index=False)
                
                if bledne:
                    df_bledne = obrob_dane(bledne)
                    df_bledne.to_excel(writer, sheet_name=nazwa_arkusza_bledne, index=False)
                    
            print(f"Gotowe! Wygenerowano plik Excel.")
            
        except Exception as e:
            print(f"Błąd podczas zapisu do Excela: {e}")
            print("Upewnij się, że plik nie jest obecnie otwarty w innym programie.")

    def pobierz_uprawnienia_pracownikow(self, session_token):
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 5. Pobieram nadane uprawienia pracowników...")
        
        url = f"{self.base_url}/permissions/query/persons/grants"
        
        headers_auth = self.headers.copy()
        headers_auth["Authorization"] = f"Bearer {session_token}"
        
        wszystkie_uprawnienia = []
        page_offset = 0   
        page_size = 100   
        has_more = True
        
        while has_more:
            print(f"   -> Pobieram stronę {page_offset}...")
            
            parametry_url = {
                "pageOffset": page_offset,
                "pageSize": page_size
            }
            
            response = requests.post(
                url, 
                json={}, 
                params=parametry_url, 
                headers=headers_auth
            )
            
            if response.status_code == 200:
                dane = response.json()
                
                lista_z_tej_strony = None
                for key, value in dane.items():
                    if isinstance(value, list):
                        lista_z_tej_strony = value
                        break
                        
                if lista_z_tej_strony is not None:
                    ile_pobrano = len(lista_z_tej_strony)
                    wszystkie_uprawnienia.extend(lista_z_tej_strony)
                    print(f"      Znaleziono {ile_pobrano} wpisów na tej stronie.")
                
                has_more = dane.get("hasMore", False)
                
                if has_more:
                    page_offset += 1 
                    time.sleep(0.5) 
            else:
                print(f"Błąd pobierania uprawnień na stronie {page_offset} (Kod {response.status_code}): {response.text}")
                break
                
        pracownicyUprawnienia = []
        
        for upr in wszystkie_uprawnienia:
            pracownicyUprawnienia.append(upr)

                
        print("\n=================================================")
        print(f" SUKCES! Pobrano łącznie {len(wszystkie_uprawnienia)} uprawnień.")
        print(f" -> pracownicyUprawnienia: {len(pracownicyUprawnienia)}")
        print("=================================================\n")
        print(pracownicyUprawnienia)
        return pracownicyUprawnienia


    def zapisz_do_excela_liste_pracownikow(self, lista_pracownikow, pelna_sciezka_zapisu):        
        if not lista_pracownikow:
            print("Brak jakichkolwiek danych do zapisu.")
            return
        
        znacznik_czasu = datetime.now().strftime("%Y-%m-%d_%H-%M")
        nazwa_arkusza_poprawne = f"employees_{znacznik_czasu}" 
        
        kolumny_do_usuniecia = [
            "id"
        ]
        
        def obrob_dane(lista_json):
            df = pd.json_normalize(lista_json)
            df = df.drop(columns=kolumny_do_usuniecia, errors='ignore')
            if 'startDate' in df.columns:
                df['startDate'] = pd.to_datetime(df['startDate']).dt.tz_localize(None)
            return df
        
        print(f"\nZapisuję wyczyszczone dane do pliku: {pelna_sciezka_zapisu} ...")
        
        try:
            with pd.ExcelWriter(pelna_sciezka_zapisu, engine='openpyxl') as writer:
                if lista_pracownikow:
                    df_lista_pracownikow = obrob_dane(lista_pracownikow)
                    df_lista_pracownikow.to_excel(writer, sheet_name=nazwa_arkusza_poprawne, index=False)
                    
            print(f"Gotowe! Wygenerowano plik Excel.")
            
        except Exception as e:
            print(f"Błąd podczas zapisu do Excela: {e}")
            print("Upewnij się, że plik nie jest obecnie otwarty w innym programie.")

if __name__ == "__main__":
    load_dotenv('keys.env')
    
    MOJ_NIP = "NIP_FIRMY" 
    MOJ_TOKEN = os.getenv('PROD_V2')
    
    ksef = Ksef2Authenticator(nip=MOJ_NIP, token_ksef=MOJ_TOKEN)
    docelowy_token = ksef.autoryzuj()
    
    if docelowy_token:
        poprawne_uprawnienia, bledne_uprawnienia = ksef.pobierz_uprawnienia_samofakturowanie(docelowy_token)
        ksef.zapisz_do_excela(poprawne_uprawnienia, bledne_uprawnienia, "raport_uprawnien_ksef.xlsx")

        
        #lista_pracownikow = ksef.pobierz_uprawnienia_pracownikow(docelowy_token)
        #ksef.zapisz_do_excela_liste_pracownikow(lista_pracownikow, "pracownicy.xlsx")