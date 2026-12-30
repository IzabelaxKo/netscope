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

`npm run dev` starts the Vite frontend and Flask backend together. Open the frontend URL printed by Vite (normally `http://localhost:5173`). Vite forwards `/api` requests to the local backend. The development backend binds to `127.0.0.1` and creates its SQLite tables when started through this command.

If PowerShell prevents virtual-environment activation, use a PowerShell session where local activation scripts are permitted, or activate the environment using your Python installation's instructions before running `npm run dev`.

Self-registration creates a regular user account. There is no built-in default administrator account or default password; administrator access must be provisioned by an existing administrator/operator. Do not expose a development instance to an untrusted network.

## Security and deployment

NetScope's development server is for local development only. It binds to loopback; do not expose it directly to a private or public network.

- **Local use:** keep the backend on `127.0.0.1`, use the localhost Vite origin, and keep the development secret out of shared or deployed environments.
- **Private network:** put the app behind HTTPS, restrict access with network firewall rules, set exact allowed frontend origins, and protect the database and backups with OS permissions.
- **Internet-facing production:** use a production WSGI server behind a TLS-terminating reverse proxy; set request-size and rate limits at the proxy, restrict hostnames and origins, keep secrets in a managed secret store, and monitor security events. Do not use Flask's development server.

Production requires these backend environment variables:

- `NETSCOPE_ENV=production`
- `SECRET_KEY` — at least 32 bytes of secret material; generate a fresh value and store it outside the repository.
- `CORS_ORIGINS` — comma-separated exact HTTPS frontend origins, with no wildcard.
- `TRUSTED_HOSTS` — comma-separated hostnames accepted by the Flask app, without schemes or paths.
- `TRUSTED_PROXY_COUNT` — number of reverse-proxy hops whose forwarded host, protocol, and client-IP headers are trusted. Set this accurately and firewall the backend so clients cannot bypass the proxy.

For example, generate a signing key with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Rotate it after suspected exposure; doing so invalidates all existing sessions. Production startup rejects missing or weak secrets, missing host/origin allowlists, missing proxy configuration, and Flask debug mode. Browser sessions use short-lived HttpOnly, SameSite cookies; browser state-changing requests require an allowed `Origin`. After this session change, existing users must sign in again. Serve the frontend and API on the same origin or at least the same site; a truly cross-site frontend needs a deliberate cookie and CSRF redesign before deployment. Non-browser clients can use a bearer token from the login response and should keep it secret.

New account passwords must be at least 12 characters and no more than 72 UTF-8 bytes (the current bcrypt hashing limit).

Initialize a deployment database before serving requests with `python backend\api\main.py --init-db` under the same environment and database location used by the WSGI process. SQLite remains the default; restrict its file and backup permissions, and use a managed database when operational availability, concurrent writes, or backup requirements exceed SQLite's needs.

The app's in-process login and scan limits are per worker. Production deployments must also enforce shared rate limits at the reverse proxy or gateway. Scan schedules are capped at 25 per user and processed in batches of at most 10 due schedules per worker cycle. A WSGI deployment also needs a dedicated schedule runner; do not start a copy of the development server just to run schedules. GitHub Actions runs the security-relevant backend tests, frontend checks, and Python/npm dependency audits for pushes and pull requests.

If a credential or backup is exposed, restrict access first, rotate `SECRET_KEY` and any affected Telegram secrets, invalidate affected integrations, replace exposed backups, and review the privacy-conscious application logs for related account and scan events.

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

`npm run dev` uruchamia jednocześnie frontend Vite i backend Flask. Otwórz adres frontendu wyświetlony przez Vite (zwykle `http://localhost:5173`). Vite przekazuje żądania `/api` do lokalnego backendu. Backend deweloperski nasłuchuje wyłącznie na `127.0.0.1` i tworzy tabele SQLite przy uruchomieniu tą komendą.

Jeśli PowerShell blokuje aktywację środowiska wirtualnego, użyj sesji PowerShell zezwalającej na lokalne skrypty aktywacyjne albo aktywuj środowisko zgodnie z instrukcją swojej instalacji Pythona przed uruchomieniem `npm run dev`.

Samodzielna rejestracja tworzy zwykłe konto użytkownika. Aplikacja nie ma domyślnego konta administratora ani domyślnego hasła; dostęp administratora musi nadać istniejący administrator/operator. Nie udostępniaj niezaufanym osobom instancji deweloperskiej.

### Konfiguracja i wdrożenie

Serwer deweloperski NetScope służy wyłącznie do pracy lokalnej. Nasłuchuje na interfejsie loopback; nie udostępniaj go bezpośrednio w sieci prywatnej ani publicznej.

- **Użytek lokalny:** pozostaw backend na `127.0.0.1`, korzystaj z lokalnego originu Vite i nie używaj klucza deweloperskiego we wdrożeniu.
- **Sieć prywatna:** umieść aplikację za HTTPS, ogranicz dostęp regułami zapory, ustaw dokładne zaufane originy frontendu oraz chroń bazę i kopie zapasowe uprawnieniami systemu operacyjnego.
- **Produkcja dostępna z Internetu:** użyj produkcyjnego serwera WSGI za reverse proxy terminującym TLS; ustaw limity rozmiaru żądań i zapytań w proxy, ogranicz hosty i originy, przechowuj sekrety w bezpiecznym magazynie i monitoruj zdarzenia bezpieczeństwa. Nie używaj serwera deweloperskiego Flask.

Produkcja wymaga następujących zmiennych środowiskowych backendu:

- `NETSCOPE_ENV=production`
- `SECRET_KEY` — co najmniej 32 bajty tajnego materiału; wygeneruj nową wartość i przechowuj ją poza repozytorium.
- `CORS_ORIGINS` — dokładne originy HTTPS frontendu rozdzielone przecinkami, bez wildcardów.
- `TRUSTED_HOSTS` — hosty akceptowane przez Flask, rozdzielone przecinkami, bez schematów ani ścieżek.
- `TRUSTED_PROXY_COUNT` — liczba zaufanych proxy, których nagłówki przekazujące host, protokół i adres klienta będą uwzględniane. Ustaw dokładną wartość i zablokuj możliwość ominięcia proxy przez bezpośredni dostęp do backendu.

Klucz można wygenerować poleceniem `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Po podejrzeniu ujawnienia zmień go; unieważni to wszystkie istniejące sesje. Produkcja odrzuca brakujący lub słaby klucz, brak listy dozwolonych hostów/originów, konfiguracji proxy i tryb debugowania Flask. Sesje przeglądarkowe używają krótkotrwałych ciasteczek HttpOnly i SameSite; żądania zmieniające stan wymagają zaufanego nagłówka `Origin`. Po tej zmianie sesji użytkownicy muszą zalogować się ponownie. Frontend i API powinny działać pod tym samym originem lub przynajmniej w tej samej witrynie; frontend z innej witryny wymaga przemyślenia ustawień cookies i ochrony CSRF. Klienci nieprzeglądarkowi mogą użyć tokenu Bearer z odpowiedzi logowania i muszą chronić go jak sekret.

Nowe hasła muszą mieć co najmniej 12 znaków i maksymalnie 72 bajty UTF-8 (limit używanego haszowania bcrypt).

Zainicjalizuj bazę wdrożeniową przed obsługą żądań poleceniem `python backend\api\main.py --init-db`, w tym samym środowisku i lokalizacji bazy co proces WSGI. Domyślną bazą pozostaje SQLite; ogranicz uprawnienia do jej pliku i kopii zapasowych. Rozważ zarządzaną bazę, gdy wymagana dostępność, równoległy zapis lub kopie zapasowe przekraczają możliwości SQLite.

Limity logowania i skanów w aplikacji działają osobno w każdym workerze. Produkcja musi dodatkowo egzekwować wspólne limity w reverse proxy lub gatewayu. Użytkownik może mieć maksymalnie 25 harmonogramów, a worker przetwarza najwyżej 10 zaległych skanów w jednym cyklu. Wdrożenie WSGI wymaga także osobnego procesu harmonogramu; nie uruchamiaj serwera deweloperskiego tylko po to, by wykonywał harmonogramy. GitHub Actions uruchamia testy backendu związane z bezpieczeństwem, sprawdzenia frontendu oraz audyt zależności Python i npm przy pushach i pull requestach.

W razie ujawnienia danych uwierzytelniających lub kopii bazy najpierw ogranicz dostęp, zmień `SECRET_KEY` i ujawnione sekrety Telegrama, unieważnij powiązane integracje, zastąp ujawnione kopie zapasowe i sprawdź logi zdarzeń kont oraz skanów.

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