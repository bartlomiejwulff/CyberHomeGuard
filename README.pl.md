# CyberHomeGuard

**[Deutsch](README.de.md)** · **[English](README.md)** · Polski

Pokazuje, które urządzenie w sieci domowej, kiedy, dokąd i ile przesyła, zgłasza podejrzane zachowanie e-mailem
i na życzenie blokuje. Stworzony dla sieci domowej za FRITZ!Box: działa *obok* routera, nie pomiędzy. Gdy
CyberHomeGuard przestanie działać, internet działa dalej.

Czysty Python bez dodatkowych pakietów, bez chmury, bez telemetrii. Jedyny ruch na zewnątrz to krótkie pobieranie testowe do
samosprawdzenia (patrz niżej), codzienne pobieranie
list zagrożeń i codzienne sprawdzenie na GitHub, czy jest nowa wersja (można wyłączyć w ustawieniach). Interfejs po polsku, niemiecku i angielsku.

<p align="center">
  <img src="docs/overview.png" width="270" alt="Przegląd">
  <img src="docs/incident.png" width="270" alt="Strona incydentu">
  <img src="docs/scan.png" width="270" alt="Alarm skanowania">
</p>

*Zrzuty ekranu z wersji demonstracyjnej z wymyślonymi danymi (`cyberhomeguard demo`).*

## Dwa tryby

| | Monitor (domyślny) | Action |
|---|---|---|
| Zapis, statystyki, alarmy | tak | tak |
| Proponowanie blokad lub blokowanie ręczne | nie | tak |
| Automatyczne blokowanie | nie | tylko dla reguł, które tak ustawisz |

Powrót do trybu Monitor znosi wszystkie blokady. Po przełączeniu na Action istniejące alarmy stają się tylko
propozycjami.

- **Domeny** są blokowane dla wszystkich urządzeń, wszędzie tam, gdzie to skonfigurowano: AdGuard Home, filtr DNS
  FRITZ!Box, własny serwer DNS. Automatycznie robią to tylko reguły oparte na listach (znane zagrożenia, trackery),
  pozostałe to proponują.
- **Całe urządzenia** odcina od internetu FRITZ!Box. Służy do tego osobny przełącznik w sekcji System, domyślnie
  wyłączony. Urządzenia oznaczone „Nigdy nie blokuj internetu” pozostają nietknięte.

Automatycznych blokad nigdy nie jest więcej niż pięć na godzinę.

## Instalacja

### Czego potrzebujesz

Małego komputera, który działa cały czas. Najlepiej podłączyć go do FRITZ!Box kablem LAN: router wysyła cały ruch
internetowy domu po raz drugi do tego komputera. Wi-Fi też działa, ale przy szybkich łączach łatwiej o utratę pakietów,
a sieć Wi-Fi jest bardziej obciążona.

| Komputer | Uwagi |
|---|---|
| Raspberry Pi 4 lub 5, wystarczą 2 GB RAM | tani, cichy, mało prądu; z Raspberry Pi OS Lite (64-bit) |
| Raspberry Pi 3 B+ | działa, raczej dla wolniejszych łączy |
| mini PC lub stary laptop | z Debianem 12 lub 13 |
| istniejący serwer, np. z Proxmoxem | jako kontener LXC lub VM z Debianem 12 lub 13 |

Co najmniej 1 rdzeń, 512 MB RAM, 8 GB pamięci i Python 3.11 lub nowszy (jest w Raspberry Pi OS i Debianie 12/13).
Baza danych zapisuje stale: w Raspberry Pi lepiej użyć dobrej karty pamięci (A2) lub dysku SSD na USB.

### Z Home Assistant

Jeśli masz Home Assistant OS (Raspberry Pi 4/5, Home Assistant Green, mini PC, maszyna wirtualna), nie potrzebujesz
innego komputera ani wiersza poleceń. FRITZ!Box i Home Assistant muszą być w tej samej sieci.

[![Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fbartlomiejwulff%2FCyberHomeGuard)

1. Kliknij przycisk albo dodaj `https://github.com/bartlomiejwulff/CyberHomeGuard` jako repozytorium w sklepie
   z aplikacjami (dawniej dodatki) Home Assistant.
2. Zainstaluj i uruchom CyberHomeGuard. Kod konfiguracji jest w dzienniku (Log).
3. Włącz automatyczne aktualizacje: Home Assistant sam zainstaluje nowe wersje.

Więcej w [dokumentacji aplikacji](homeassistant/cyberhomeguard/DOCS.md) (po angielsku i niemiecku). Reszta tego rozdziału dotyczy innych komputerów.

### Przygotowanie Raspberry Pi

Jeśli masz już komputer z Linuksem, przejdź do następnej sekcji.

1. Zapisz „Raspberry Pi OS Lite (64-bit)” na karcie pamięci za pomocą
   [Raspberry Pi Imager](https://www.raspberrypi.com/software/). W ustawieniach Imagera ustaw nazwę użytkownika i hasło
   oraz włącz SSH.
2. Podłącz Pi do FRITZ!Box, najlepiej kablem LAN, i włącz (dla Wi-Fi wpisz sieć w Imagerze). W FRITZ!Box w Sieć domowa > Sieć (niem. Heimnetz > Netzwerk) edytuj Pi
   (ołówek) i zaznacz „Zawsze przypisuj temu urządzeniu ten sam adres IPv4”
   („Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen”).
3. Zaloguj się z własnego komputera (Windows: PowerShell, Mac: Terminal): `ssh użytkownik@IP-Pi`.
   Następnie `sudo apt install -y git` i dalej jak poniżej.

### Instalacja CyberHomeGuard

1. Pobierz i zainstaluj:

       git clone https://github.com/bartlomiejwulff/cyberhomeguard.git
       cd cyberhomeguard && sudo ./install.sh

2. Na końcu `install.sh` pokazuje adres i kod konfiguracji. Otwórz adres w przeglądarce i wpisz kod.
3. Asystent przeprowadzi cię przez resztę: hasło do interfejsu, FRITZ!Box (ze sprawdzeniem połączenia i testem
   przechwytywania, około 3 minut) oraz e-mail. Wyjaśnia też, jak utworzyć użytkownika FRITZ!Box.

Wszystko można później zmienić w System > Ustawienia; zapisanie na chwilę restartuje CyberHomeGuard. Jeśli wolisz
pliki: `cyberhomeguard config` edytuje `/etc/cyberhomeguard/config.toml`, sprawdza go i restartuje. Ustawienia
z interfejsu mają pierwszeństwo przed plikiem. W wierszu poleceń `cyberhomeguard test-fritzbox` wykonuje ten sam test
co asystent (najpierw zatrzymaj usługę); przesyła około 175 MB do i z speed.cloudflare.com.

O nowej [wersji](https://github.com/bartlomiejwulff/CyberHomeGuard/releases) informuje interfejs i e-mail i pokazuje
polecenie, np. `git fetch --tags && git checkout -q v0.9.21 && sudo ./install.sh` w folderze CyberHomeGuard. Najpierw obejrzeć: `cyberhomeguard demo --port 8091` pokazuje
interfejs z wymyślonymi danymi (hasło: demo). Bez instalacji: `python3 -m cyberhomeguard demo`.

**Przeprowadzka lub usunięcie.** Nowa instalacja przejmuje wszystko z innej: System > Ustawienia > Przeprowadzka albo podczas
konfiguracji. `sudo ./uninstall.sh` usuwa CyberHomeGuard i pyta, czy usunąć też ustawienia i zapisy.

**Przechodzisz z Heimwächter?** `install.sh` znajduje starą instalację i przejmuje konfigurację, bazę danych, hasło
i pliki dowodowe. Stara instalacja zostaje zatrzymana, ale nie usunięta, więc możesz do niej wrócić.

### Przyspieszanie pakietów

Wiele routerów FRITZ!Box kieruje trwające połączenia z pominięciem przechwytywania (przyspieszanie pakietów).
CyberHomeGuard widzi wtedy, kto łączy się z kim, ale prawie nie widzi ilości danych. Rozwiązanie: Pomoc i informacje >
Wsparcie FRITZ!Box > wyłącz przyspieszanie pakietów (niem. Hilfe und Info > FRITZ!Box-Support > Paketbeschleunigung).
Kosztuje to moc obliczeniową routera i działa tylko do jego następnego restartu. CyberHomeGuard sprawdza to sam: po
uruchomieniu, po każdym restarcie routera i gdy brakuje ruchu, pobiera 10 MB z speed.cloudflare.com i liczy, ile z tego
trafia do przechwytywania. Jeśli brakuje większości, przyspieszanie pakietów jest włączone i dostajesz e-mail oraz
informację w interfejsie. Jeśli pobieranie dotarło w całości, brakująca reszta jest nieszkodliwa (VPN, sieć dla gości)
i nie ma żadnej informacji. `self_check = false` w `[module.fritzbox]` wyłącza sprawdzanie.

### Prędkość i zajęte interfejsy

Trwające przechwytywanie może spowolnić FRITZ!Box, bo musi on kopiować każdy pakiet. `test-fritzbox` mierzy prędkość
z przechwytywaniem i bez. Często pomaga `snaplen = 512` w `[module.fritzbox]`; wtedy dla niektórych przeglądarek
brakuje nazw celów.

Router pozwala na jedno przechwytywanie na interfejs. Przed testem i diagnozą: `systemctl stop cyberhomeguard`. Gdy
interfejs jest zajęty, usługa sama kończy stare przechwytywanie, w razie potrzeby wszystkie na routerze (najwyżej co
15 minut), a w międzyczasie przechodzi na `3-0` (System > Ustawienia > FRITZ!Box, „Interfejs zastępczy”; puste pole to
wyłącza, np. jeśli 3-0 nie działa na twoim routerze). Ręcznie: `cyberhomeguard stop-captures`. Jeśli przechwytywanie
przerywa się z innego powodu, `cyberhomeguard diagnose` (około czterech minut) próbuje kolejno różnych wariantów. Wynik zawiera tylko liczby.

## Co jest sprawdzane

**Znane zagrożenia**, dla wszystkich urządzeń i bez fazy nauki: domeny i adresy IP są porównywane z tymi listami.
Pobierane są raz dziennie, porównanie odbywa się lokalnie, nikt nie dowiaduje się, co przeglądasz.

| Lista | Zawartość |
|---|---|
| HaGeZi Threat Intelligence Feeds ([github.com/hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists), GPL-3.0) | około 800 000 domen, 37 000 adresów IP |
| Spamhaus DROP (© The Spamhaus Project, [spamhaus.org/drop](https://www.spamhaus.org/drop/)) | sieci w rękach przestępców |
| ThreatFox od abuse.ch, opcjonalnie z własnym kluczem | serwery C2 z portem i nazwą złośliwego oprogramowania |

Zapytania, które filtr już zablokował (AdGuard, własny DNS albo każda odpowiedź prowadząca donikąd: 0.0.0.0, ::,
NXDOMAIN, REFUSED lub pusta odpowiedź), nie wywołują alarmu, bo do kontaktu nie doszło. Są liczone w Alarmy >
Zablokowane zagrożenia. Alarm pojawia się tylko wtedy, gdy monitorowane urządzenie (telewizor, IoT, kamera) wciąż
próbuje albo gdy włączone jest „Zgłaszaj także zablokowane zagrożenia”. Prawdziwe połączenie z domeną z listy jest
zgłaszane zawsze, nawet jeśli zapytanie zostało zablokowane. Nowe listy są porównywane także z zapisanymi celami
z ostatnich tygodni.

**Analiza zachowania**: w fazie nauki (14 dni) każde urządzenie uczy się swojego normalnego zachowania: celów, portów,
adresów na godzinę i wysyłania na godzinę. Strona urządzenia pokazuje je w sekcji „Normalne zachowanie” wraz z progami.
Potem wyróżnia się:

| Co | Kiedy |
|---|---|
| Skanowanie | 30 adresów na tym samym porcie lub 20 portów na jednym adresie w ciągu 10 minut i nikt nie odpowiada (bez HTTPS) |
| Zgadywanie haseł z zewnątrz | 60 przyjętych połączeń z tego samego adresu internetowego na ten sam port w ciągu 10 minut |
| Podejrzenie residential proxy | kontakt z serwerem znanej sieci proxy albo w dwóch godzinach w ciągu doby urządzenie przekazuje na jeden serwer to, co w tym samym czasie pobiera z co najmniej 20 innych sieci |
| Nietypowo wiele celów | trzykrotność własnego zwykłego maksimum na godzinę, co najmniej 40 (przed 48 godzinami historii: stały limit) |
| Nietypowe wysyłanie | na godzinę więcej niż limit wysyłania i trzykrotność maksimum z ostatnich dwóch tygodni |
| Wysyłanie do nowego celu | 20 MB w ciągu dnia do celu, który urządzenie zna krócej niż tydzień |
| Nowy port | wychodzący port TCP, którego urządzenie nigdy nie używało (nie 53, 80, 443, 853) |
| Stały rytm, losowe nazwy, tunel DNS | kontakt jak w zegarku, wiele nieudanych zapytań, ukryte dane w nazwach DNS |
| Ponadto | Telnet lub wysyłanie poczty, nowe cele, omijanie DNS, stałe adresy IP bez DNS |

Skanowanie, podejrzenie residential proxy, zgadywanie haseł, losowe nazwy i tunele DNS dotyczą każdego urządzenia. Reszta dotyczy kategorii urządzeń
wybranych w zakładce System. Nowe cele nigdy nie są zgłaszane dla telefonów, komputerów i urządzeń sieciowych: tam alarmem
byłaby każda nowo odwiedzona strona.

**Treść**, tylko dla telewizorów, inteligentnego domu i kamer (do wyboru, nigdy dla „Nieznane”; telefony i komputery
wymagają zgody osób, które z nich korzystają):

- nieszyfrowane wysyłanie haseł, identyfikatorów urządzeń, adresu MAC, lokalizacji lub nazwy sieci Wi-Fi
- niewłaściwy protokół na standardowych portach, np. brak TLS na 443
- wzorce złośliwego oprogramowania w tekście jawnym: kopanie kryptowalut, polecenia robaków, proxy SOCKS, IRC,
  zdalne debugowanie Androida (ADB)
- sygnatura oprogramowania (JA4) połączeń TLS, wersja TLS, dla TLS 1.2 także certyfikat serwera
- identyfikator oprogramowania i żądane ścieżki w HTTP, zawarte w nich identyfikatory są zastępowane przez *

Analiza odbywa się w pamięci; zapisywany jest tylko wynik, nigdy hasła, parametry ani dane. Treść szyfrowana pozostaje
zamknięta. Ocena jest wydawana tylko wtedy, gdy początek połączenia został przechwycony bez luk (`snaplen = 1600`).

Nie są wykrywane: zupełnie nowe serwery C2, złośliwy kod za dużymi usługami chmurowymi, ataki między urządzeniami
w sieci domowej.

## Poziomy

Każdy alarm ma jeden z trzech poziomów, każdy z prostym zdaniem w interfejsie i w e-mailach:

| Poziom | Znaczenie |
|---|---|
| Krytyczny | Prawdopodobnie prawdziwy problem. Działaj teraz. (znane zagrożenie, wzorzec złośliwego oprogramowania) |
| Ostrzeżenie | Nietypowe, ale często nieszkodliwe. Warto rzucić okiem. (skanowanie, zgadywanie haseł, nietypowe wysyłanie) |
| Info | Nie ma powodu do obaw, tylko dla informacji. (nowe urządzenie, nowy cel, tracker) |

W System > Alarmy i blokady > „Powiadamiaj od” ustawiasz, od którego poziomu przychodzą e-maile i liczy licznik (domyślnie: ostrzeżenie). Wszystko poniżej jest nadal zapisywane i widoczne w Alarmy > Wszystkie.

Każdy rodzaj alarmu można wyłączyć: przyciskiem „Nie zgłaszaj więcej …” przy alarmie, dla jednego urządzenia lub dla wszystkich, albo w System > Alarmy i blokady. Tam też włączysz go ponownie. Alarmy krytyczne można wyłączyć tylko w zakładce System.

## Incydenty

To, co na jednym urządzeniu wyróżnia się w krótkich odstępach, staje się **incydentem**; ta sama reguła na tym samym
urządzeniu dołącza do otwartego incydentu. E-mailem wysyłany jest tylko pierwszy alarm, później tylko poważniejszy.
Strona incydentu (link w e-mailu) pokazuje:

- **Ocenę** dla każdej reguły: co to znaczy, kiedy zwykle jest nieszkodliwe, co teraz zrobić, polecenia do skopiowania
- **Alarmy** z każdym zdarzeniem: kierunek (pewny lub przypuszczalny), porty, protokół, ilość, czy połączenie przyjęto
- **Adresy zdalne**: nazwa z odwrotnego DNS, operator sieci (ASN) i kraj, lista, inne urządzenia z tym samym adresem,
  linki do AbuseIPDB, Shodan, VirusTotal, URLhaus, ThreatFox (otwierasz je tylko ty)
- **Oś czasu**: cały ruch urządzenia dziesięć minut przed i po, z zaznaczonymi trafieniami
- **Dowód**: przy trafieniach na listach zagrożeń nagłówki pakietów połączenia jako pcap dla Wiresharka, bez treści
- **Ocenę** (otwarte, nieszkodliwe, potwierdzone) i notatkę

Operator sieci i kraj pochodzą z bazy danych [iptoasn.com](https://iptoasn.com), pobieranej codziennie razem z listami
(około 7 MB, `asn = false` to wyłącza).

## Moduły

| Moduł | Zadanie | Potrzebny? |
|---|---|---|
| fritzbox | przechwytywanie, lista urządzeń, blokowanie całych urządzeń | jedno źródło danych jest wymagane |
| interface | przechwytywanie na porcie lustrzanym przełącznika | alternatywa |
| dns | własny serwer DNS: widoczne zapytania, blokowanie domen, listy blokad | opcjonalny |
| adguard | to samo przez istniejący AdGuard Home | opcjonalny |
| threats | pobieranie list zagrożeń, aktywny także bez wpisu | opcjonalny |
| mail | alarmy i raporty | opcjonalny |
| webhook | alarmy jako JSON, np. dla Home Assistant | opcjonalny |
| fritzfilter | blokowanie domen przez filtr DNS FRITZ!Box (FRITZ!OS 8.50+), dla wszystkich urządzeń | opcjonalny |

Blokowanie pojedynczych domen wymaga `dns`, `adguard` lub `fritzfilter`. Jeśli AdGuard Home jest serwerem nadrzędnym FRITZ!Box (urządzenia pytają router), AdGuard widzi tylko router; CyberHomeGuard rozpoznaje to i ustala na podstawie przechwyconego ruchu, które urządzenie pytało. Tryb blokowania ustawiony w AdGuard nie ma znaczenia. Z `fritzfilter` CyberHomeGuard udostępnia pod własnym adresem małą listę blokowanych domen; FRITZ!Box pobiera ją jako jedną ze swoich list filtrów DNS. W System > Filtr DNS FRITZ!Box CyberHomeGuard sprawdza, czy twój router ma filtr, i pokazuje, jak jednorazowo podłączyć listę. Opcjonalnie zawiera ona także pełną listę HaGeZi Pro (reklamy, śledzenie; `hagezi_pro`) i wykryte zagrożenia (`add_detected`), oba tylko w trybie Action. Ograniczeniem jest pamięć wewnętrzna routera: podczas aktualizacji potrzebuje przez chwilę około dwa razy tyle miejsca, ile zajmuje lista. Własne moduły: dziedzicz po `cyberhomeguard.module.Module`
i dodaj przez `[module.nazwa]` oraz `class = "pakiet.plik:Klasa"`.

## Czego nie potrafi

- Czytać treści szyfrowanych. Widoczne są tam cel, ilość, czas i sygnatura oprogramowania.
- Nazywać celów, które ukrywają swoją nazwę (Encrypted Client Hello).
- Blokować pojedynczych adresów IP. Do tego CyberHomeGuard musiałby być bramą sieciową.
- Oceniać ruchu między urządzeniami w sieci domowej.
- Niezawodnie rozpoznawać urządzeń, które zmieniają adres MAC.

Przechwytywanie korzysta z funkcji diagnostycznej FRITZ!Box bez oficjalnego interfejsu. Aktualizacja może ją zmienić.

## Prywatność

Zapisywane są urządzenie, cel, ilość, czas, powyższe wyniki i jako dowód nagłówki pakietów, bez danych. Mimo to można
z nich odczytać codzienne życie wszystkich domowników. Współlokatorzy powinni o tym wiedzieć i się zgodzić, goście
powinni korzystać z sieci dla gości. Interfejs używa HTTP i nie powinien być dostępny z internetu; z zewnątrz tylko
przez VPN. Monitorowanie cudzych urządzeń może być prawnie ograniczone w zależności od kraju.

## Rozwój

    python3 -m unittest          # testy, bez dostępu do sieci
    python3 -m cyberhomeguard demo

Tłumaczenia znajdują się w `cyberhomeguard/i18n/{en,de,pl}.json`; wszystkie trzy muszą mieć te same klucze i symbole
zastępcze (testy to sprawdzają). Wkład jest mile widziany, zobacz [CONTRIBUTING.md](CONTRIBUTING.md). Luki
bezpieczeństwa: zobacz [SECURITY.md](SECURITY.md).

## Licencja

Copyright © 2026 Bartlomiej Wulff. Licencja [GNU General Public License v3.0](LICENSE).

CyberHomeGuard jest niezależnym projektem i nie jest powiązany z AVM. FRITZ!Box jest znakiem towarowym AVM GmbH. Listy
zagrożeń udostępniają ich twórcy na własnych warunkach; są pobierane w trakcie działania, a nie rozpowszechniane
z tym projektem.
