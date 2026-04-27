import customtkinter as ctk
import threading
import py7zr  
import os
import sys
import tempfile
from datetime import datetime

from KSeF import Ksef2Authenticator 

ctk.set_appearance_mode("System")  
ctk.set_default_color_theme("blue") 

class AplikacjaKSeF(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Konektor KSeF 2.0 do weryfikacji samofakturowania")
        self.geometry("600x420")
        self.resizable(False, False)

        self.label_tytul = ctk.CTkLabel(self, text="Weryfikator nadanych uprawnień w KSeF demo", font=ctk.CTkFont(size=24, weight="bold"))
        self.label_tytul.pack(pady=(30, 10))

        # KONSOLA LOGÓW
        self.textbox_logi = ctk.CTkTextbox(self, width=500, height=250)
        self.textbox_logi.pack(pady=(0, 20))
        self.textbox_logi.insert("0.0", "Gotowy do pracy. Oczekiwanie na reakcję użytkownika...\n")
        self.textbox_logi.configure(state="disabled") 

        # PRZYCISK GŁÓWNY
        self.btn_pobierz = ctk.CTkButton(self, text="Pobierz i Zapisz do Excela", font=ctk.CTkFont(size=14, weight="bold"), height=40, width=250, command=self.uruchom_ksef_w_tle)
        self.btn_pobierz.pack()

    def dopisz_log(self, tekst):
        self.textbox_logi.configure(state="normal")
        self.textbox_logi.insert("end", tekst + "\n")
        self.textbox_logi.see("end") 
        self.textbox_logi.configure(state="disabled")

    def pobierz_sciezke_do_katalogu_roboczego(self):
        """Trik pozwalający namierzyć, gdzie leży plik .exe lub .py"""
        if getattr(sys, 'frozen', False):
            # Jeśli uruchamiamy z pliku .exe
            return os.path.dirname(sys.executable)
        else:
            # Jeśli uruchamiamy w VS Code z pliku .py
            return os.path.dirname(os.path.abspath(__file__))

    def uruchom_ksef_w_tle(self):
        self.btn_pobierz.configure(state="disabled", text="Przetwarzanie...")
        watek = threading.Thread(target=self.wlasciwa_praca_ksef)
        watek.start()

    def wlasciwa_praca_ksef(self):        
        try:
            haslo_do_pliku = "TWOJE_HASLO" 

            self.dopisz_log("\n[*] Szukam zaszyfrowanego tokena w tle...")
            
            katalog_bazowy = self.pobierz_sciezke_do_katalogu_roboczego()
            sciezka_do_pliku_7z = os.path.join(katalog_bazowy, "KSeF_Token.7z")
            
            if not os.path.exists(sciezka_do_pliku_7z):
                self.dopisz_log("[-] BŁĄD: Nie znaleziono pliku!")
                return

            self.dopisz_log("[*] Autoryzacja i wypakowywanie...")
            
            moj_token = None
            try:
                with tempfile.TemporaryDirectory() as bezpieczny_folder:
                    with py7zr.SevenZipFile(sciezka_do_pliku_7z, mode='r', password=haslo_do_pliku) as z:
                        # 1. Pobieramy listę wszystkich plików wewnątrz archiwum 7z
                        lista_plikow_w_archiwum = z.getnames()
                        
                        # 2. Szukamy pierwszego pliku, który kończy się na .txt (niezależnie od wielkości liter)
                        nazwa_pliku_txt = None
                        for nazwa in lista_plikow_w_archiwum:
                            if nazwa.lower().endswith('.txt'):
                                nazwa_pliku_txt = nazwa
                                break
                                
                        if not nazwa_pliku_txt:
                            self.dopisz_log("[-] BŁĄD: W archiwum nie ma żadnego pliku .txt!")
                            return
                            
                        self.dopisz_log(f"[*] Odnaleziono plik z hasłem. Wypakowuję...")
                        
                        # 3. Wypakowujemy tylko ten konkretny, znaleziony plik
                        z.extract(targets=[nazwa_pliku_txt], path=bezpieczny_folder)
                    
                        # 4. Odczytujemy bezpiecznie plik
                        sciezka_txt = os.path.join(bezpieczny_folder, nazwa_pliku_txt)
                        with open(sciezka_txt, 'r', encoding='utf-8') as f:
                            # Pobieramy całą zawartość i ucinamy białe znaki
                            moj_token = f.read().strip() 
                        
            except py7zr.exceptions.PasswordRequired:
                 self.dopisz_log("[-] BŁĄD: Odmowa dostępu. Niepoprawne hasło w kodzie!")
                 return
            except Exception as e:
                 self.dopisz_log(f"[-] BŁĄD ARCHIWUM: {e}")
                 return

            if not moj_token:
                self.dopisz_log("[-] BŁĄD: Plik .txt jest całkowicie pusty!")
                return

            self.dopisz_log("[+] Sukces: Pomyślnie odczytano token dostępu.")
            self.dopisz_log("[*] Rozpoczynam komunikację z KSeF...")

            moj_nip = "TWOJ_NIP" 
            ksef = Ksef2Authenticator(nip=moj_nip, token_ksef=moj_token)
            docelowy_token = ksef.autoryzuj()
            
            if docelowy_token:
                self.dopisz_log("[+] Autoryzacja KSeF zakończona sukcesem!")
                self.dopisz_log("[*] Pobieram i weryfikuję listę uprawnień. Proszę czekać...")
                
                poprawne, bledne = ksef.pobierz_uprawnienia_samofakturowanie(docelowy_token)
                
                self.dopisz_log(f"[+] Znaleziono: {len(poprawne)} prawidłowych, {len(bledne)} innych ról.")
                self.dopisz_log("[*] Trwa korekta danych i generowanie pliku Excel...")
                
                # ksef.zapisz_do_excela(poprawne, bledne, "raport_uprawnien_ksef.xlsx")
                # self.dopisz_log("[+] GOTOWE! Raport zapisano w folderze Pobrane.")
                
                # 1. Tworzymy nazwę pliku z aktualną datą i czasem
                znacznik = datetime.now().strftime("%Y-%m-%d_%H-%M")
                nazwa_pliku = f"raport_uprawnien_ksef_demo_{znacznik}.xlsx"
                
                # 2. Nawigujemy jeden poziom w górę od folderu z plikiem .exe
                #katalog_rodzic = os.path.dirname(katalog_bazowy)

                # 2. Nawigujemy trzy poziomy w górę od folderu z plikiem .exe
                katalog_build = os.path.dirname(katalog_bazowy)       
                katalog_kanal = os.path.dirname(katalog_build)        
                katalog_rodzic = os.path.dirname(katalog_kanal)       
                
                # 3. Wskazujemy na nowy kanał docelowy
                katalog_docelowy = os.path.join(katalog_rodzic, "KSeF -Samofakturowanie - General")
                
                # 4. Fallback 
                if not os.path.exists(katalog_docelowy):
                    self.dopisz_log(f"[-] UWAGA: Nie znaleziono kanału 'General' na dysku. Poproś o dostęp ;)")
                    self.dopisz_log(f"[*] Plik zostanie awaryjnie zapisany obok aplikacji.")
                    katalog_docelowy = katalog_bazowy
                    
                pelna_sciezka_zapisu = os.path.join(katalog_docelowy, nazwa_pliku)
                
                # 5. Wywołujemy zaktualizowaną metodę z nową, pełną ścieżką
                ksef.zapisz_do_excela(poprawne, bledne, pelna_sciezka_zapisu)
                
                self.dopisz_log(f"[+] GOTOWE! Raport zapisano w: \n    {katalog_docelowy}")
            else:
                self.dopisz_log("[-] Błąd autoryzacji.")
                
        except Exception as e:
            self.dopisz_log(f"[-] Wystąpił nieoczekiwany błąd aplikacji: {e}")
            
        finally:
            self.btn_pobierz.configure(state="normal", text="Pobierz i Zapisz do Excela")
        
    
if __name__ == "__main__":
    app = AplikacjaKSeF()
    app.mainloop()