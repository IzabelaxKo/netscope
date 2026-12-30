# NetScope

NetScope is a web application for keeping an inventory of network assets and running authorized, focused diagnostics against them. It brings asset records, scan results, approval requests, and recurring scan schedules into one interface.

**The current app does not provide a PCAP/PCAPNG upload or packet-analysis workflow.** The landing page mentions PCAP analysis, but that capability is not available in the implemented application yet.

## What it does

- Register and sign in with user accounts; administrators have separate account-management tools.
- Record and organize servers, workstations, domains/web apps, network devices, cloud instances, and private pages.
- Run host-reachability, TCP-port, DNS, HTTP/HTTPS, TLS-certificate, host-discovery, and combined full diagnostics.
- Review scan history, filter runs, compare two runs, and inspect structured results.
- Export a scan report as text or JSON, print/save it as PDF, and use a sharing-safe view that hides sensitive details.
- Request administrator approval for restricted assets and review authorization requests.
- Schedule recurring full scans and manage schedules from the app or the optional Telegram bot.

Diagnostics are observations, not proof that a system is secure. Use NetScope only on assets you own or have explicit permission to assess. An approval is tied to the asset's current target and expires; changing the target requires a new request.

## User manual

The [NetScope user manual](docs/USER_MANUAL.md) is available in English and Polish. It covers first-time setup, user and administrator workflows, diagnostics, reports, schedules, and Telegram.

## Technology

- **Frontend:** React 19, JavaScript, Vite
- **Backend:** Python, Flask
- **Database:** SQLite with Flask-SQLAlchemy / SQLAlchemy
- **Network diagnostics:** Scapy, dnspython, HTTPX, Python sockets and TLS

## Run locally (Windows PowerShell)

Requirements: Python, Node.js, and npm.

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
Set-Location frontend
npm install
npm run dev
```

`npm run dev` starts the Vite frontend and Flask backend together. Open the frontend URL printed by Vite (normally `http://localhost:5173`). Vite forwards `/api` requests to the local backend. The backend creates its SQLite tables when started through this development command.

If PowerShell prevents virtual-environment activation, use a PowerShell session where local activation scripts are permitted, or activate the environment using your Python installation's instructions before running `npm run dev`.

Self-registration creates a regular user account. There is no built-in default administrator account or default password; administrator access must be provisioned by an existing administrator/operator. Do not expose a development instance to an untrusted network.

## Configuration and deployment notes

- SQLite is the default database. Plan and protect persistent storage before deploying.
- Set a strong `SECRET_KEY` in the server environment for production. The development fallback is insecure and must not be used in production.
- `CORS_ORIGINS` can be set to a comma-separated list of trusted frontend origins. The development defaults are localhost origins.
- The development server is not a production deployment setup. Use a production-grade WSGI server, HTTPS, a configured reverse proxy, secure secret storage, and a deployment-specific database/backup plan.
- The built-in schedule thread starts when `backend/api/main.py` is run directly. A WSGI deployment needs an equivalent dedicated schedule runner; otherwise due scans will not run automatically.

### Optional Telegram bot

Telegram linking is optional and does not change scan permissions. The bot manages schedules for assets owned by the linked NetScope account; it does not accept arbitrary target addresses. Scan authorization rules still apply. Notifications are disabled by default and report scheduled-scan completion status when enabled.

To enable Telegram:

1. Create a bot with BotFather.
2. Set these backend environment variables; never expose the token to the frontend:
   - `TELEGRAM_BOT_TOKEN` — private Bot API token.
   - `TELEGRAM_BOT_USERNAME` — bot username, with or without `@`.
   - `TELEGRAM_WEBHOOK_SECRET` — high-entropy value using letters, numbers, `_` or `-`.
3. Configure Telegram's webhook to the public HTTPS address `https://<your-host>/api/telegram/webhook`, using the same value as Telegram's `secret_token`. The app checks Telegram's `X-Telegram-Bot-Api-Secret-Token` header. Ensure the reverse proxy routes `/api/telegram/webhook` to the backend's `/telegram/webhook` route.
4. Restart the backend. In NetScope, open **Telegram** → **Link Telegram**, open the link, then press **Start** in the bot within ten minutes.
5. Optionally enable scan notifications in the Telegram menu.

The bot supports `/help`, `/schedules`, `/schedule <asset_id> <scan_type> <interval_minutes> [name]`, `/pause <schedule_id>`, `/resume <schedule_id>`, `/run <schedule_id>`, and `/delete <schedule_id>`. Valid scan types are `full_scan`, `port_scan`, `host_check`, `dns_lookup`, `http_check`, `tls_check`, and `host_discovery`; intervals are 1–43,200 whole minutes. Commands work in a private chat after linking. Unlinking revokes the association. For local development, Telegram still needs a publicly reachable HTTPS webhook URL; use a trusted development tunnel and keep the bot token server-side.

## NetScope — po polsku

NetScope to aplikacja webowa do prowadzenia ewidencji zasobów sieciowych oraz wykonywania autoryzowanej, ukierunkowanej diagnostyki. W jednym miejscu gromadzi zasoby, wyniki skanów, wnioski o autoryzację i harmonogramy.

**Obecna wersja aplikacji nie udostępnia przesyłania plików PCAP/PCAPNG ani analizy pakietów.** Strona główna wspomina o analizie PCAP, ale ta funkcja nie jest jeszcze dostępna w działającej aplikacji.

### Funkcje

- Rejestracja i logowanie użytkowników oraz osobne narzędzia administratora do zarządzania kontami.
- Ewidencja serwerów, stacji roboczych, domen/aplikacji WWW, urządzeń sieciowych, instancji chmurowych i stron prywatnych.
- Diagnostyka dostępności hosta, portów TCP, DNS, HTTP/HTTPS, certyfikatów TLS, wykrywanie hostów oraz skan łączony.
- Historia skanów, filtrowanie, porównanie dwóch wyników i podgląd szczegółów.
- Eksport raportu do tekstu lub JSON, drukowanie/zapis do PDF oraz widok bezpieczny do udostępniania, ukrywający wrażliwe szczegóły.
- Wnioski o autoryzację dla ograniczonych zasobów i ich rozpatrywanie przez administratora.
- Harmonogramy cyklicznych pełnych skanów i ich obsługa w aplikacji lub opcjonalnym bocie Telegram.

Wyniki są obserwacjami, a nie dowodem bezpieczeństwa systemu. Używaj NetScope wyłącznie wobec zasobów, które należą do Ciebie lub do których testowania masz wyraźne uprawnienie. Autoryzacja jest powiązana z aktualnym celem zasobu i wygasa; zmiana celu wymaga ponownego złożenia wniosku.

### Instrukcja użytkownika

[Pełna instrukcja NetScope](docs/USER_MANUAL.md) jest dostępna po polsku i angielsku. Opisuje pierwsze kroki, funkcje użytkownika i administratora, diagnostykę, raporty, harmonogramy oraz Telegram.

### Technologie

- **Frontend:** React 19, JavaScript, Vite
- **Backend:** Python, Flask
- **Baza danych:** SQLite, Flask-SQLAlchemy / SQLAlchemy
- **Diagnostyka sieci:** Scapy, dnspython, HTTPX, gniazda Pythona i TLS

### Uruchomienie lokalne (Windows PowerShell)

Wymagania: Python, Node.js i npm.

W katalogu głównym repozytorium:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
Set-Location frontend
npm install
npm run dev
```

`npm run dev` uruchamia jednocześnie frontend Vite i backend Flask. Otwórz adres frontendu wyświetlony przez Vite (zwykle `http://localhost:5173`). Vite przekazuje żądania `/api` do lokalnego backendu. Backend tworzy tabele SQLite przy uruchomieniu tą komendą deweloperską.

Jeśli PowerShell blokuje aktywację środowiska wirtualnego, użyj sesji PowerShell zezwalającej na lokalne skrypty aktywacyjne albo aktywuj środowisko zgodnie z instrukcją swojej instalacji Pythona przed uruchomieniem `npm run dev`.

Samodzielna rejestracja tworzy zwykłe konto użytkownika. Aplikacja nie ma domyślnego konta administratora ani domyślnego hasła; dostęp administratora musi nadać istniejący administrator/operator. Nie udostępniaj niezaufanym osobom instancji deweloperskiej.

### Konfiguracja i wdrożenie

- Domyślną bazą jest SQLite. Przed wdrożeniem zaplanuj trwałe przechowywanie danych i ich ochronę.
- W środowisku produkcyjnym ustaw silny `SECRET_KEY`. Niezabezpieczony klucz zastępczy jest przeznaczony wyłącznie do developmentu.
- `CORS_ORIGINS` przyjmuje listę zaufanych adresów frontendu rozdzielonych przecinkami. Domyślne wartości dotyczą localhost.
- Serwer deweloperski nie jest konfiguracją produkcyjną. Do wdrożenia użyj produkcyjnego serwera WSGI, HTTPS, skonfigurowanego reverse proxy, bezpiecznego przechowywania sekretów oraz planu dla bazy i kopii zapasowych.
- Wbudowany wątek harmonogramu startuje przy bezpośrednim uruchomieniu `backend/api/main.py`. Wdrożenie WSGI wymaga równoważnego, osobnego procesu harmonogramu; w przeciwnym razie zaplanowane skany nie będą uruchamiać się automatycznie.

#### Opcjonalny bot Telegram

Połączenie z Telegramem jest opcjonalne i nie zmienia uprawnień do skanowania. Bot zarządza harmonogramami zasobów należących do powiązanego konta NetScope; nie przyjmuje dowolnych adresów do skanowania. Nadal obowiązują te same reguły autoryzacji. Powiadomienia są domyślnie wyłączone i po włączeniu informują o zakończeniu skanu uruchomionego z harmonogramu.

Aby włączyć Telegram:

1. Utwórz bota przez BotFather.
2. Ustaw po stronie backendu zmienne środowiskowe; tokenu nie wolno udostępniać frontendowi:
   - `TELEGRAM_BOT_TOKEN` — prywatny token Bot API.
   - `TELEGRAM_BOT_USERNAME` — nazwa użytkownika bota, z `@` lub bez.
   - `TELEGRAM_WEBHOOK_SECRET` — losowa, trudna do odgadnięcia wartość zawierająca litery, cyfry, `_` lub `-`.
3. Skonfiguruj webhook Telegram pod publicznym adresem HTTPS `https://<twoj-host>/api/telegram/webhook`, przekazując tę samą wartość jako `secret_token`. Aplikacja sprawdza nagłówek `X-Telegram-Bot-Api-Secret-Token`. Reverse proxy musi przekazywać `/api/telegram/webhook` do backendowej trasy `/telegram/webhook`.
4. Uruchom ponownie backend. W NetScope wybierz **Telegram** → **Link Telegram**, otwórz link i naciśnij **Start** w bocie w ciągu dziesięciu minut.
5. W razie potrzeby włącz powiadomienia w menu Telegram.

Bot obsługuje `/help`, `/schedules`, `/schedule <asset_id> <scan_type> <interval_minutes> [name]`, `/pause <schedule_id>`, `/resume <schedule_id>`, `/run <schedule_id>` i `/delete <schedule_id>`. Dozwolone typy skanów: `full_scan`, `port_scan`, `host_check`, `dns_lookup`, `http_check`, `tls_check` i `host_discovery`; interwał musi być liczbą całkowitą od 1 do 43 200 minut. Komendy działają na czacie prywatnym po powiązaniu kont. Odłączenie unieważnia powiązanie. Lokalny development również wymaga publicznego webhooka HTTPS — użyj zaufanego tunelu i przechowuj token bota wyłącznie po stronie serwera.