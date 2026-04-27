# 📊 Weryfikator Uprawnień KSeF 2.0 (Samofakturowanie)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)

Aplikacja okienkowa (GUI) napisana w języku Python, służąca do audytu i weryfikacji uprawnień nadanych firmie przez jej kontrahentów w Krajowym Systemie e-Faktur (KSeF). 

Program automatyzuje proces odpytywania API Ministerstwa Finansów, przetwarza skomplikowane struktury JSON, radzi sobie z restrykcyjnymi limitami serwerów państwowych (Rate Limiting) i generuje czytelny raport w formacie Excel, oddzielając uprawnienia poprawne od tych nadanych omyłkowo.

## ✨ Główne funkcjonalności

* **Bezpieczna Autoryzacja:** Token sesyjny jest odczytywany w locie z zaszyfrowanego archiwum `.7z`, co zapobiega przechowywaniu jawnych poświadczeń na dyskach pracowników.
* **Rozszerzony Audyt Uprawnień:** Program uderza w dwa osobne endpointy KSeF, wyłapując sytuacje, w których kontrahent omyłkowo nadał rolę "Wystawiania faktur" (`InvoiceWrite`) zamiast wymaganego do procedury "Samofakturowania" (`SelfInvoicing`).
* **Zarządzanie Limitami KSeF (Anti-Rate-Limit):** Wbudowany mechanizm obsługi kodów `429 Too Many Requests`. Skrypt potrafi zawiesić działanie, przeczekać narzucone przez serwer okno czasowe (np. 30 zapytań/minutę lub 120/godzinę) i automatycznie wznowić pobieranie danych.
* **Raportowanie Excel:** Automatyczne "rozpłaszczanie" zagnieżdżonych struktur JSON i generowanie czytelnych plików `.xlsx` z wykorzystaniem biblioteki `pandas`.

## 📁 Struktura projektu

* `KSeF_App_PROD.py` - Główny plik aplikacji okienkowej (GUI) odpowiedzialnej za interakcję z użytkownikiem i zapis plików (środowisko produkcyjne).
* `KSeF_API.py` - Silnik (backend) komunikujący się z API Ministerstwa Finansów, autoryzujący zapytania i przetwarzający dane.
* `keys.env` - (Plik ignorowany przez repozytorium) - Przechowuje zmienne środowiskowe, NIP oraz hasła konfiguracyjne.
* `setup.py` - Konfiguracja dla kompilatora `cx_Freeze`.

## 🛠️ Technologie

* **Python 3.11+**
* **CustomTkinter** - Nowoczesny interfejs graficzny.
* **Requests** - Komunikacja REST API.
* **Pandas & OpenPyXL** - Przetwarzanie danych i eksport do programu Excel.
* **Py7zr & Cryptography** - Ochrona kryptograficzna tokenów.
* **Python-dotenv** - Zarządzanie konfiguracją środowiskową.

## 🚀 Jak uruchomić projekt lokalnie

1. Sklonuj repozytorium:
2. Zainstaluj poprzez pip wymagane zależności
3. Skonfiguruj środowisko
4. Utwórz plik keys.env w głównym katalogu projektu i zdefiniuj w nim parametry (NIP, token KSeF itp. - zgodnie z konfiguracją odczytywaną przez aplikację), bądź pamiętaj, aby posiadać wygenerowany token dostępny w zaszyfrowanym archiwum KSeF_Token.7z.

## 📦 Kompilacja do pliku .exe
Aby zbudować samodzielny plik wykonywalny dla systemu Windows (niewymagający instalacji środowiska Python u pracownika), wykorzystaj poniższe narzędzie.
1. Kompilacja przez cx_Freeze (zalecana)
   ```bash
   py setup.py build
   
Gotowa paczka wraz ze wszystkimi wymaganymi plikami .dll pojawi się w wygenerowanym folderze build/.

## ⚠️ Zastrzeżenia (Disclaimer)
Kod ma charakter edukacyjny oraz demonstracyjny. Autor nie ponosi odpowiedzialności za nieprawidłowe wykorzystanie integracji z systemem KSeF. Upewnij się, że używasz środowiska produkcyjnego API KSeF ze szczególną ostrożnością i bezwzględnie chronisz swoje poświadczenia dostępowe oraz pliki .env przed nieautoryzowanym dostępem.
