# NetScope User Manual

This manual describes the features currently available in NetScope. The interface labels are in English.

## 1. What NetScope does

NetScope helps you keep an inventory of network assets, run focused diagnostics against authorized targets, and review the results later. It supports asset management, scan history, authorization requests, recurring full scans, and an optional Telegram bot.

The current app does **not** provide a PCAP/PCAPNG upload or packet-analysis workflow. Although the public landing page mentions PCAP, there is no in-app capture upload or analyzer yet.

Scan output is evidence to investigate, not a guarantee of security. For example, an open port is an observation, not automatically a vulnerability; a baseline score is not a full security assessment.

## 2. Accounts and roles

### Create an account

1. Open the NetScope landing page and select **Get Started** or **Sign Up**.
2. Enter your email address and a password, then repeat the password.
3. Select **Sign up**. When the account-created confirmation appears, select **Sign in**.
4. Enter the same email address and password to open your dashboard.

Self-registration creates a regular **User** account. There is no default administrator login. Administrators are assigned by an existing administrator/operator.

### Sign in and out

- Select **Sign In**, enter your credentials, and submit the form.
- To end your session, select **Sign out** in the top bar.
- If login fails, check the email/password and try again. If the account was deleted or you still cannot sign in, contact an administrator.

### User and administrator permissions

| Area | User | Administrator |
|---|---|---|
| Assets | View, create, edit, delete own assets | View and manage all assets; assign an asset owner |
| Diagnostics and scan history | Scan own assets and review own runs | Scan/manage assets and review all scan runs |
| Authorization requests | Request approval for own assets; cancel pending requests | Review requests; accept or reject pending requests |
| Accounts | Not available | Create, edit, and delete accounts; assign User or Administrator role |
| Telegram | Link own Telegram account and manage own schedule actions | Same account linking; administrator role does not make another user's Telegram bot commands available |

The dashboard sidebar is responsive: on a narrow window, use the menu button to open it.

## 3. Get oriented

After signing in, use the dashboard navigation:

- **Overview** — a summary of your assets, scan coverage, recent posture, and items to review.
- **Assets** — your saved targets and their available actions.
- **Scans** — the available diagnostics and scan entry points.
- **Requests** — authorization requests and their statuses.
- **Activity** — scan run history, filters, comparisons, and report links.
- **Accounts** — administrator-only account management.

Use **Refresh** in the page header if data may have changed elsewhere. A banner or inline message explains loading failures and action results.

## 4. Add and manage assets

An asset is a saved target that NetScope uses for diagnostics. Keeping assets in your inventory lets results and schedules refer to a named target.

1. Open **Assets** and select **Add Asset**.
2. Enter a recognizable **Asset Name**.
3. Enter the **Target** (an IP address, hostname, or HTTP(S) URL). For Host Discovery, you can optionally enter an authorized local IPv4 subnet in the diagnostic's CIDR field.
4. Choose the closest **Asset Type**:
   - Server
   - Workstation
   - Domain / Web App
   - Router / Firewall
   - Cloud Instance
   - Private Page
5. Administrators may also choose the owner for a new asset.
6. Save the asset. It will appear in the Assets list.

Use the asset row actions to edit, delete, request authorization, or open the **Scans** menu. Deletion requires confirmation. Edit the target if it changes; approvals are bound to the target that was reviewed.

Only add systems that you own or have explicit permission to assess. NetScope does not make a target authorized simply because it has been saved as an asset.

## 5. Authorization requests

Some targets require administrator approval before a regular user can run diagnostics. This applies to assets marked **Private Page** (or equivalent private/internal asset types) and to public targets that resolve to public addresses.

### Submit a request (User)

1. From **Assets**, use the asset's authorization action, or open **Requests** and choose **Request Authorization**.
2. Select the asset.
3. Choose the requested period: 30, 60, 90, or 365 days.
4. Submit the request and check its status under **Requests**.
5. If it is pending, wait for an administrator. You can cancel a pending request from the same page.

The current form does not upload proof documents. Contact your administrator directly if they need supporting evidence.

### Review a request (Administrator)

1. Open **Requests**.
2. Review the asset, current target, requested target, status, and expiration.
3. Select **Accept** only after confirming the request is valid and the target has not changed. Select **Reject** to decline it.

An approval applies only to the reviewed target and expires at the displayed time. If the asset target changes, the owner must submit a new request. An expired or rejected request does not authorize a scan.

## 6. Run diagnostics

1. Open **Assets** or the **Scans** area.
2. Find the asset and select **Scans**.
3. Choose a diagnostic from the menu.
4. Review the target and options. Provide only values within the displayed bounds.
5. Start the scan and wait for its results in the diagnostic panel.

If access is denied, check that you own the asset and, when applicable, that it has current administrator authorization.

### Available diagnostics

| Diagnostic | What it checks |
|---|---|
| **Full Scan** | Runs a chosen group of host, TCP-port, DNS/reverse-DNS, HTTP, and TLS checks |
| **Port Scanner** | Checks the explicitly entered TCP ports and reports open, closed, or unknown states |
| **Host Checker** | Probes configured TCP ports to estimate host reachability and response time |
| **DNS Lookup** | Looks up available DNS records such as A, AAAA, MX, NS, CNAME, and TXT |
| **HTTP Checker** | Reports HTTP(S) status, redirects, response time, content type, and returned headers |
| **TLS Checker** | Inspects the certificate, TLS version, issuer, validity, and expiration |
| **Host Discovery** | Discovers responding hosts on an approved local IPv4 network |

### Full Scan coverage

Choose one of the presets or **Custom**:

- **Quick** — host reachability and TCP ports.
- **Web** — Quick checks plus DNS, HTTP, and TLS.
- **Deep** — all six available full-scan checks, including reverse DNS (PTR).
- **Custom** — select one or more checks: host reachability, TCP ports, DNS records, reverse DNS, HTTP response, and TLS certificate.

Advanced options are optional. The interface validates values such as port numbers, timeouts, worker count, and URL override. Keep any URL override bound to the asset being assessed.

### Interpreting results

- **Open** means the TCP connection was established for that port from the backend's network location. It does not by itself mean the service is vulnerable.
- **Closed** or **Unknown** does not establish that a service is safe; network filtering, routing, and timeouts can affect observations.
- DNS, HTTP, and TLS results describe what the backend observed at scan time.
- A Full Scan may contain failed or skipped modules. Read each module's status and details rather than treating a partial scan as a complete check.

## 7. Scan history and reports

Open **Activity** to review previous scan runs. The table shows the asset, scan type, status, and start/completion times.

- Use the search field and status/type filters to find runs.
- Select **View** to open a report.
- Select up to two rows to compare their basic run details; select a row again or clear the comparison to remove it.
- Use **Run Scan** to return to the diagnostic entry point.

The report page includes an executive summary, observed checks, and scan analysis when the data is available. The score only reflects the HTTP/TLS baseline checks present in that scan; it is not a vulnerability assessment or proof that the asset is secure.

Report actions:

- **Copy report** copies the text report.
- **Download TXT** saves a readable text report.
- **Download JSON** saves the structured results when available.
- **Print / Save PDF** opens the browser's print dialog.
- **Sharing-safe view** hides asset identifiers, addresses, DNS records, and diagnostic error details in the report view and its exports. Review the resulting document before sharing it.

## 8. Recurring scan schedules

The app's schedule controls are available inside **Full Scan** diagnostics for an asset.

1. Open the asset's **Full Scan** diagnostic.
2. Open **Schedules**.
3. Enter a schedule name and an interval from **1 to 43,200 minutes**.
4. Select **Add schedule**. The schedule uses the Full Scan settings selected in that diagnostic panel.
5. Use **Pause**/**Enable**, **Run now**, or **Delete** beside a schedule to manage it.

Due schedules are processed by the backend while its schedule worker is running. If the backend is stopped, due work cannot run until it is running again. Review **Activity** for the resulting scan run. For deployments using a WSGI server, the operator must also run a schedule worker; the built-in thread starts only when `backend/api/main.py` is run directly.

## 9. Optional Telegram integration

Telegram is optional. Linking verifies the Telegram chat associated with your NetScope account and makes bot-based schedule management available; it does not grant permission to scan a target.

### Link or unlink Telegram

1. In the signed-in top bar, open **Telegram**.
2. Select **Link Telegram**.
3. Open the generated bot link and press **Start** in the bot's private chat within ten minutes.
4. Return to NetScope. The account status will update after linking.
5. Notifications are off by default. Turn on **Send scan status notifications to Telegram** only if you want the bot to message you about scheduled scan completion.

To revoke the link, select **Unlink Telegram**. A new link challenge is single-use and expires after ten minutes. If the panel says Telegram is not configured, ask the server administrator to configure the bot and webhook.

### Bot commands

Commands require a private chat and a linked account. Schedule and asset IDs must belong to your saved assets.

| Command | Action |
|---|---|
| `/help` | Show available commands |
| `/schedules` | List up to 20 of your schedules |
| `/schedule <asset_id> <scan_type> <interval_minutes> [name]` | Create an enabled schedule for a saved asset |
| `/pause <schedule_id>` | Pause a schedule |
| `/resume <schedule_id>` | Resume a schedule |
| `/run <schedule_id>` | Run a schedule now |
| `/delete <schedule_id>` | Delete a schedule |

Supported `scan_type` values: `full_scan`, `port_scan`, `host_check`, `dns_lookup`, `http_check`, `tls_check`, and `host_discovery`. The interval is a whole number from 1 to 43,200 minutes. For example, `/schedule 12 full_scan 1440 Daily baseline` creates a daily Full Scan for saved asset 12, if you own it and it is authorized.

Telegram notifications indicate scheduled-scan completion status; open NetScope **Activity** for the report. Bot commands follow the same ownership, schedule validation, and scan authorization rules as the app.

## 10. Administrator tasks

Administrators see the additional **Accounts** area and can manage all registered users:

- **Add User** creates an account and lets the administrator select User or Administrator role.
- Edit a user to change its email or role.
- Delete a user only after checking the confirmation dialog.

Administrators can also assign asset ownership, review and accept/reject authorization requests, and view scan history across accounts. Use least privilege when assigning the Administrator role and verify authorization before approving any target.

## 11. Troubleshooting

| What you see | What to check |
|---|---|
| Sign-in fails | Confirm the email and password. Ask an administrator to verify that the account exists. |
| An asset or report is missing | Refresh the page and check that the correct account owns the asset or scan. |
| A scan is blocked | Check asset ownership and approval status. Public targets and private/internal assets may require active approval. |
| A scan fails or returns partial results | Review the module-level errors, target, timeout, and network reachability; rerun only against an authorized target. |
| A scheduled scan does not run | Confirm that the backend service is running and that the schedule is enabled; inspect the run in Activity. |
| Telegram cannot be linked | Ask the administrator to configure the three Telegram environment variables, public HTTPS webhook, and matching secret; then refresh the Telegram panel. |
| Telegram did not send a notification | Confirm the account is linked and notifications are enabled. Notifications are off by default. |

## 12. Safe and responsible use

- Only diagnose systems you own or have explicit permission to test.
- Do not use a saved asset or Telegram link as a substitute for authorization.
- Keep account credentials and the Telegram bot token private.
- Treat scan output as time-bound observations. Verify important findings independently before making security decisions.
- Check sharing-safe output before sending a report outside your organization.

---

# Instrukcja użytkownika NetScope

Instrukcja opisuje funkcje dostępne w obecnej wersji aplikacji. Etykiety interfejsu są w języku angielskim.

## 1. Do czego służy NetScope

NetScope pomaga prowadzić ewidencję zasobów sieciowych, uruchamiać ukierunkowaną diagnostykę dozwolonych celów oraz później przeglądać jej wyniki. Aplikacja obsługuje zarządzanie zasobami, historię skanów, wnioski o autoryzację, cykliczne pełne skany i opcjonalnego bota Telegram.

Obecna aplikacja **nie udostępnia przesyłania plików PCAP/PCAPNG ani analizy pakietów**. Strona główna wspomina o PCAP, ale w aplikacji nie ma jeszcze przesyłania przechwyconych danych ani analizatora.

Wyniki skanu są materiałem do dalszej weryfikacji, a nie gwarancją bezpieczeństwa. Na przykład otwarty port to obserwacja, a nie automatycznie podatność; wynik bazowy nie jest pełną oceną bezpieczeństwa.

## 2. Konta i role

### Utworzenie konta

1. Otwórz stronę główną NetScope i wybierz **Get Started** lub **Sign Up**.
2. Wpisz adres e-mail, hasło i ponownie to samo hasło.
3. Wybierz **Sign up**. Gdy pojawi się potwierdzenie utworzenia konta, wybierz **Sign in**.
4. Zaloguj się przy użyciu tego samego adresu e-mail i hasła.

Samodzielna rejestracja tworzy konto zwykłego **użytkownika (User)**. Nie ma domyślnego loginu administratora. Uprawnienia administratora nadaje istniejący administrator/operator.

### Logowanie i wylogowanie

- Wybierz **Sign In**, wpisz dane logowania i zatwierdź.
- Aby zakończyć sesję, wybierz **Sign out** na górnym pasku.
- Jeśli logowanie się nie powiedzie, sprawdź adres e-mail i hasło. Jeśli konto zostało usunięte lub nadal nie możesz się zalogować, skontaktuj się z administratorem.

### Uprawnienia użytkownika i administratora

| Obszar | Użytkownik | Administrator |
|---|---|---|
| Zasoby | Podgląd, tworzenie, edycja i usuwanie własnych zasobów | Podgląd i zarządzanie wszystkimi zasobami; przypisanie właściciela |
| Diagnostyka i historia | Skanowanie własnych zasobów i przeglądanie własnych wyników | Skanowanie i zarządzanie zasobami oraz podgląd wszystkich skanów |
| Wnioski o autoryzację | Wnioskowanie o zgodę dla własnych zasobów; anulowanie oczekujących wniosków | Rozpatrywanie wniosków; akceptacja lub odrzucenie oczekujących |
| Konta | Brak dostępu | Tworzenie, edycja i usuwanie kont; przypisywanie roli User lub Administrator |
| Telegram | Powiązanie własnego konta Telegram i zarządzanie własnymi harmonogramami | Takie samo powiązanie; rola administratora nie daje dostępu do komend bota innych użytkowników |

Panel nawigacyjny jest responsywny: na wąskim ekranie otwórz go przyciskiem menu.

## 3. Nawigacja

Po zalogowaniu użyj menu panelu:

- **Overview** — podsumowanie zasobów, pokrycia skanami, ostatnich wyników i elementów wymagających uwagi.
- **Assets** — zapisane cele i dostępne dla nich akcje.
- **Scans** — dostępne rodzaje diagnostyki i punkty rozpoczęcia skanu.
- **Requests** — wnioski o autoryzację i ich statusy.
- **Activity** — historia uruchomień, filtry, porównania i linki do raportów.
- **Accounts** — zarządzanie kontami, dostępne tylko administratorowi.

Użyj **Refresh**, jeśli dane mogły zmienić się w innym miejscu. Komunikaty w panelu informują o błędach ładowania i wyniku wykonanej akcji.

## 4. Dodawanie i zarządzanie zasobami

Zasób to zapisany cel wykorzystywany przez NetScope do diagnostyki. Dzięki nazwie wyniki i harmonogramy są powiązane z konkretnym systemem.

1. Otwórz **Assets** i wybierz **Add Asset**.
2. Wpisz rozpoznawalną nazwę w polu **Asset Name**.
3. Wpisz **Target** (adres IP, nazwę hosta lub URL HTTP(S)). Przy Host Discovery możesz opcjonalnie podać autoryzowaną lokalną podsieć IPv4 w polu CIDR diagnostyki.
4. Wybierz najbliższy typ **Asset Type**:
   - Server
   - Workstation
   - Domain / Web App
   - Router / Firewall
   - Cloud Instance
   - Private Page
5. Administrator może również wskazać właściciela nowego zasobu.
6. Zapisz zasób. Pojawi się on na liście Assets.

Akcje przy zasobie pozwalają go edytować, usunąć, poprosić o autoryzację lub otworzyć menu **Scans**. Usunięcie wymaga potwierdzenia. Po zmianie celu zaktualizuj zasób — autoryzacja dotyczy celu, który został zatwierdzony.

Dodawaj wyłącznie systemy należące do Ciebie lub takie, do których testowania masz wyraźne uprawnienie. Samo zapisanie celu w aplikacji nie oznacza, że masz zgodę na jego skanowanie.

## 5. Wnioski o autoryzację

Niektóre cele wymagają zatwierdzenia przez administratora przed uruchomieniem diagnostyki przez zwykłego użytkownika. Dotyczy to zasobów typu **Private Page** (lub równoważnych typów prywatnych/wewnętrznych), a także celów publicznych, które rozwiązują się do publicznych adresów.

### Złożenie wniosku (użytkownik)

1. W **Assets** wybierz akcję autoryzacji przy zasobie albo otwórz **Requests** i wybierz **Request Authorization**.
2. Wybierz zasób.
3. Wskaż oczekiwany okres: 30, 60, 90 lub 365 dni.
4. Wyślij wniosek i sprawdzaj jego status w **Requests**.
5. Gdy wniosek oczekuje, poczekaj na administratora. Oczekujący wniosek można anulować z tej samej strony.

Obecny formularz nie przesyła dokumentów potwierdzających. Jeśli administrator potrzebuje dodatkowego potwierdzenia, skontaktuj się z nim bezpośrednio.

### Rozpatrzenie wniosku (administrator)

1. Otwórz **Requests**.
2. Sprawdź zasób, bieżący i zgłoszony cel, status oraz datę wygaśnięcia.
3. Wybierz **Accept** tylko po potwierdzeniu zasadności wniosku i niezmienności celu. Wybierz **Reject**, aby odmówić.

Zgoda dotyczy wyłącznie sprawdzonego celu i wygasa w podanym terminie. Jeśli cel zasobu uległ zmianie, właściciel musi złożyć nowy wniosek. Wygasły lub odrzucony wniosek nie uprawnia do skanowania.

## 6. Uruchamianie diagnostyki

1. Otwórz **Assets** lub obszar **Scans**.
2. Znajdź zasób i wybierz **Scans**.
3. Wybierz rodzaj diagnostyki z menu.
4. Sprawdź cel i opcje. Podawaj wartości mieszczące się w widocznych zakresach.
5. Uruchom skan i poczekaj na wynik w panelu diagnostycznym.

Jeśli dostęp zostanie zablokowany, sprawdź, czy jesteś właścicielem zasobu i czy ma on aktualną autoryzację, jeśli jest wymagana.

### Dostępne diagnostyki

| Diagnostyka | Co sprawdza |
|---|---|
| **Full Scan** | Uruchamia wybraną grupę kontroli hosta, portów TCP, DNS/reverse DNS, HTTP i TLS |
| **Port Scanner** | Sprawdza jawnie podane porty TCP i zwraca ich stan: open, closed lub unknown |
| **Host Checker** | Sprawdza dostępność hosta przez skonfigurowane porty TCP i szacuje czas odpowiedzi |
| **DNS Lookup** | Wyszukuje dostępne rekordy DNS, m.in. A, AAAA, MX, NS, CNAME i TXT |
| **HTTP Checker** | Zwraca status HTTP(S), przekierowania, czas odpowiedzi, typ treści i nagłówki |
| **TLS Checker** | Sprawdza certyfikat, wersję TLS, wystawcę, poprawność i datę wygaśnięcia |
| **Host Discovery** | Wykrywa odpowiadające hosty w zatwierdzonej lokalnej sieci IPv4 |

### Zakres Full Scan

Wybierz gotowy profil lub **Custom**:

- **Quick** — dostępność hosta i porty TCP.
- **Web** — kontrole Quick oraz DNS, HTTP i TLS.
- **Deep** — wszystkie sześć dostępnych kontroli Full Scan, w tym reverse DNS (PTR).
- **Custom** — wybór jednej lub wielu kontroli: dostępność hosta, porty TCP, rekordy DNS, reverse DNS, odpowiedź HTTP i certyfikat TLS.

Opcje zaawansowane są opcjonalne. Interfejs waliduje m.in. numery portów, timeouty, liczbę workerów i nadpisany URL. Nadpisany URL powinien nadal wskazywać zasób, który diagnozujesz.

### Interpretacja wyników

- **Open** oznacza, że połączenie TCP z backendu aplikacji zostało nawiązane dla danego portu. Samo w sobie nie oznacza podatności.
- **Closed** lub **Unknown** nie dowodzi, że usługa jest bezpieczna; na obserwację mogą wpłynąć filtrowanie, routing i timeout.
- Wyniki DNS, HTTP i TLS opisują to, co backend zaobserwował w chwili skanowania.
- Full Scan może zawierać nieudane lub pominięte moduły. Sprawdź status i szczegóły każdego modułu — częściowy skan nie jest kompletną kontrolą.

## 7. Historia skanów i raporty

Otwórz **Activity**, aby zobaczyć wcześniejsze uruchomienia. Tabela pokazuje zasób, typ skanu, status oraz czas rozpoczęcia i zakończenia.

- Wyszukiwarka i filtry statusu/typu pomagają znaleźć konkretne wyniki.
- Wybierz **View**, aby otworzyć raport.
- Zaznacz maksymalnie dwa wiersze, aby porównać podstawowe dane uruchomień. Odznacz wiersz lub wyczyść porównanie, aby je usunąć.
- Wybierz **Run Scan**, aby wrócić do dostępnych diagnostyk.

Raport zawiera podsumowanie, zaobserwowane kontrole i analizę skanu, jeśli dane są dostępne. Wynik liczbowy uwzględnia wyłącznie bazowe kontrole HTTP/TLS obecne w danym skanie; nie jest oceną podatności ani dowodem bezpieczeństwa zasobu.

Akcje raportu:

- **Copy report** kopiuje raport tekstowy.
- **Download TXT** zapisuje czytelny raport tekstowy.
- **Download JSON** zapisuje dane strukturalne, jeśli są dostępne.
- **Print / Save PDF** otwiera okno drukowania przeglądarki.
- **Sharing-safe view** ukrywa identyfikatory zasobów, adresy, rekordy DNS i szczegóły błędów w widoku raportu i eksportach. Przed udostępnieniem sprawdź wygenerowany dokument.

## 8. Cykliczne harmonogramy skanów

Kontrolki harmonogramu są dostępne w diagnostyce **Full Scan** konkretnego zasobu.

1. Otwórz diagnostykę **Full Scan** dla zasobu.
2. Rozwiń **Schedules**.
3. Podaj nazwę harmonogramu oraz interwał od **1 do 43 200 minut**.
4. Wybierz **Add schedule**. Harmonogram korzysta z ustawień Full Scan wybranych w tym panelu.
5. Przy harmonogramie użyj **Pause**/**Enable**, **Run now** lub **Delete**.

Backend przetwarza zaplanowane skany, gdy jego worker harmonogramów działa. Gdy backend jest zatrzymany, skan nie zostanie wykonany do czasu ponownego uruchomienia usługi. Wynik sprawdzisz w **Activity**. Przy wdrożeniu przez serwer WSGI operator musi dodatkowo uruchomić worker harmonogramów — wbudowany wątek startuje tylko wtedy, gdy `backend/api/main.py` jest uruchamiany bezpośrednio.

## 9. Opcjonalna integracja z Telegramem

Telegram jest opcjonalny. Powiązanie potwierdza czat Telegram przypisany do konta NetScope i udostępnia zarządzanie harmonogramami przez bota; nie daje uprawnień do skanowania celów.

### Powiązanie lub odłączenie Telegrama

1. Na górnym pasku zalogowanego użytkownika otwórz **Telegram**.
2. Wybierz **Link Telegram**.
3. Otwórz wygenerowany link i naciśnij **Start** w prywatnym czacie z botem w ciągu dziesięciu minut.
4. Wróć do NetScope. Status powinien się zaktualizować po powiązaniu.
5. Powiadomienia są domyślnie wyłączone. Włącz **Send scan status notifications to Telegram** tylko wtedy, gdy chcesz otrzymywać informacje o zakończeniu skanu z harmonogramu.

Aby unieważnić powiązanie, wybierz **Unlink Telegram**. Nowy kod powiązania jest jednorazowy i wygasa po dziesięciu minutach. Jeśli panel zgłasza brak konfiguracji Telegrama, poproś administratora serwera o skonfigurowanie bota i webhooka.

### Komendy bota

Komendy wymagają prywatnego czatu i powiązanego konta. Identyfikatory zasobu i harmonogramu muszą należeć do Twoich zapisanych zasobów.

| Komenda | Działanie |
|---|---|
| `/help` | Wyświetla dostępne komendy |
| `/schedules` | Pokazuje maksymalnie 20 Twoich harmonogramów |
| `/schedule <asset_id> <scan_type> <interval_minutes> [name]` | Tworzy aktywny harmonogram dla zapisanego zasobu |
| `/pause <schedule_id>` | Wstrzymuje harmonogram |
| `/resume <schedule_id>` | Wznawia harmonogram |
| `/run <schedule_id>` | Uruchamia harmonogram od razu |
| `/delete <schedule_id>` | Usuwa harmonogram |

Dozwolone wartości `scan_type`: `full_scan`, `port_scan`, `host_check`, `dns_lookup`, `http_check`, `tls_check` i `host_discovery`. Interwał to liczba całkowita od 1 do 43 200 minut. Przykład: `/schedule 12 full_scan 1440 Daily baseline` tworzy dzienny Full Scan zapisanego zasobu nr 12, jeśli należy on do Ciebie i jest autoryzowany.

Powiadomienia Telegram informują o statusie zakończenia skanu harmonogramu; raport otwórz w **Activity** w NetScope. Komendy bota podlegają tym samym regułom własności zasobu, walidacji harmonogramu i autoryzacji skanu co aplikacja.

## 10. Zadania administratora

Administrator widzi dodatkowy obszar **Accounts** i może zarządzać zarejestrowanymi użytkownikami:

- **Add User** tworzy konto i pozwala wybrać rolę User lub Administrator.
- Edycja użytkownika pozwala zmienić adres e-mail lub rolę.
- Usuwaj konto dopiero po sprawdzeniu okna potwierdzenia.

Administrator może również przypisywać właścicieli zasobów, rozpatrywać wnioski o autoryzację i przeglądać historię skanów wszystkich kont. Nadawaj rolę Administrator tylko wtedy, gdy jest to potrzebne, i przed zatwierdzeniem celu sprawdź jego uprawnienia.

## 11. Rozwiązywanie problemów

| Problem | Co sprawdzić |
|---|---|
| Nie można się zalogować | Sprawdź adres e-mail i hasło. Poproś administratora o potwierdzenie, że konto istnieje. |
| Brakuje zasobu lub raportu | Odśwież stronę i sprawdź, czy jesteś na właściwym koncie oraz czy zasób/skan do niego należy. |
| Skan jest zablokowany | Sprawdź właściciela zasobu i status zgody. Cele publiczne oraz zasoby prywatne/wewnętrzne mogą wymagać aktywnej autoryzacji. |
| Skan nie powiódł się lub ma częściowy wynik | Sprawdź błędy modułów, cel, timeout i dostępność sieci; ponawiaj wyłącznie skanowanie autoryzowanego celu. |
| Zaplanowany skan nie uruchamia się | Sprawdź, czy backend działa i czy harmonogram jest aktywny; w **Activity** sprawdź wynik uruchomienia. |
| Nie można powiązać Telegrama | Poproś administratora o skonfigurowanie trzech zmiennych Telegram, publicznego webhooka HTTPS i zgodnego sekretu; następnie odśwież panel Telegram. |
| Telegram nie wysłał powiadomienia | Sprawdź, czy konto jest powiązane i czy powiadomienia są włączone. Domyślnie są wyłączone. |

## 12. Bezpieczne i odpowiedzialne korzystanie

- Diagnozuj wyłącznie systemy należące do Ciebie lub takie, do których testowania masz wyraźne uprawnienia.
- Zapisanie zasobu ani powiązanie Telegrama nie zastępuje autoryzacji.
- Chroń dane logowania oraz token bota Telegram.
- Traktuj wyniki skanu jako obserwacje z określonej chwili. Przed decyzją dotyczącą bezpieczeństwa niezależnie zweryfikuj istotne ustalenia.
- Przed wysłaniem raportu poza organizację sprawdź widok bezpieczny do udostępniania.
