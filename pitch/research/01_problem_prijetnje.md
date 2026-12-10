# 01 — Problem i prijetnje (istraživanje za pitch)

Stanje na dan: **25. 11. 2026.** Sve brojke su provjerene u izvorima navedenima uz svaku činjenicu.
Oznake pouzdanosti: **[visoka]** = primarni izvor ili više neovisnih uglednih izvora; **[srednja]** = jedan
ugledan sekundarni izvor ili izvori se malo razilaze; **[niska]** = jedan slabiji izvor, ne koristiti na pozornici.

---

## 1. Napadi na lanac opskrbe softvera (npm, NuGet, PyPI...)

### 1a. Studeni 2026: niz napada, a ne jedan

Nisam našao **jedan** napad koji je ovaj mjesec istovremeno pogodio npm, NuGet i "sve ostalo". Osnivač vjerojatno
pamti **niz napada iz studenog 2026.**, koji zajedno pokrivaju Node (npm), .NET (NuGet), Python (PyPI) i druge
registre. Kronološki:

| Datum | Incident | Registri | Opseg | Tko je prijavio |
|---|---|---|---|---|
| 8.–9. 11. | **bee-js / Swarm Desktop** (Ethersphere): kroz njihov vlastiti release pipeline objavljen je zlonamjerni `@ethersphere/bee-js` 13.3.0 koji krade Ethereum keystoreove i ključeve novčanika te instalira backdoor (C2 adresa čita se iz Ethereum smart contracta) | npm + GitHub releases | bee-js je ~75 min bio "latest" na npm-u; Swarm Desktop ~8,5 h | Socket, StepSecurity, The Hacker News |
| od 10. 11. | **wfx-loot**: s ukradenim GitHub računima u repozitorije je ubačen kradljivac CI tajni | GitHub Actions; pogođeni maintaineri objavljuju na npm, PyPI, crates, Go, Packagist | 4.837 kompromitiranih računa, probe PR-ovi u 61.764 repozitorija, payload se izvršio u 1.800+ repozitorija | Aikido; Help Net Security, 12. 11. 2026 [visoka] |
| 17. 11. | **Microsoft `agent-framework`**: zlonamjerne verzije 1.26.1 i 1.26.2 sa `.pth` hookom koji pri svakom pokretanju Pythona krade Azure, CI i npm/Git vjerodajnice | PyPI | paket ima ~192.534 preuzimanja mjesečno; verzije su bile online oko 40 min | OX Security, Wiz, Socket, JFrog; BleepingComputer, 18. 11. 2026 [visoka] |
| 23. 11. | **13 zlonamjernih NuGet paketa** koji .NET developerima podmeću lažne "zadatke za posao"; kampanja je počela na **npm-u** (6 paketa u srpnju) i cilja kripto developere (lažni "Crypto Wallet Analyzer", paket `Web3TotalButton`, oglas za posao na LaborX-u) | NuGet + npm + GitHub | 13 paketa, 28 verzija, 4 računa | Socket, 23. 11. 2026 [visoka] |

Izvori:
- Socket — bee-js: https://socket.dev/blog/bee-js-compromise (studeni 2026); The Hacker News: https://thehackernews.com/2026/11/hackers-compromise-etherspheres-bee-js.html
- Help Net Security — wfx-loot, 12. 11. 2026: https://www.helpnetsecurity.com/2026/11/12/wfx-loot-github-actions-secret-stealer/
- OX Security — agent-framework, 17. 11. 2026: https://www.ox.security/blog/breaking-hijacked-releases-of-microsofts-official-agent-framework-steals-azure-and-ci-credentials/
- BleepingComputer, 18. 11. 2026: "Microsoft's Agent Framework PyPI package compromised to steal credentials" (popis na https://www.bleepingcomputer.com/tag/supply-chain-attack/)
- Socket — NuGet, 23. 11. 2026: https://socket.dev/blog/malicious-nuget-packages-fake-job-assessments

**Zašto je ovo bitno za BreachZero:** dva od četiri studenska incidenta ciljaju upravo **Web3/kripto developere**
(bee-js krade Ethereum ključeve; NuGet kampanja koristi kripto "zadatke"). Developerski alati i ovisnosti su ulaz.

### 1b. Koliko su česti postali (2025.–2026.)

- **Shai-Hulud, val 1 (rujan 2025.):** samorazmnožavajući crv na npm-u, "kompromitirao je više od 500 paketa".
  CISA, 23. 9. 2025: https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem [visoka]
- **Shai-Hulud 2.0 (21.–24. 11. 2025.):** ~700 npm paketa (Zapier, ENS Domains, PostHog, Postman), tajne izložene
  u 25.000+ GitHub repozitorija u 3 dana. Wiz: https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack ;
  The Register, 24. 11. 2025: https://www.theregister.com/2025/11/24/shai_hulud_npm_worm/ [visoka; broj paketa varira 180–800 ovisno o izvoru]
- **2026., vrhunac:** "Mini Shai-Hulud" valovi (172 paketa na npm + PyPI za 48 h, 11.–12. 5. 2026.), Miasma (lipanj,
  pogodio i 73 Microsoftova GitHub repozitorija), TrapDoor (prva kampanja istovremeno na npm, PyPI i crates.io, svibanj 2026.).
  Security Boulevard/Mend: https://securityboulevard.com/2026/05/mini-shai-hulud-is-back-172-npm-and-pypi-packages-compromised-in-latest-wave/ ;
  The Hacker News (TrapDoor): https://thehackernews.com/2026/05/trapdoor-supply-chain-attack-spreads.html [visoka]
- **ChainDrop (4. 8. 2026.):** crv baziran na Shai-Huludu, 1.300+ npm paketa (Aikido: najmanje 868), ~**2 milijarde
  preuzimanja mjesečno**, s valjanim provenance potpisima jer je objavljen kroz legitimne GitHub Actions.
  BleepingComputer, 4. 8. 2026: https://www.bleepingcomputer.com/news/security/massive-chaindrop-npm-supply-chain-attack-infects-hundreds-of-packages/ [visoka]
- **Učestalost:** korpus Phoenix Securityja broji 6 kampanja u 2024., 14 u 2025. i **37 samo u prvoj polovici 2026.**
  (svibanj 2026. = 14 novih kampanja, rekordni mjesec). Phoenix Security, 8. 6. 2026:
  https://phoenix.security/accelerating-supply-chain-attacks-npm-pypi-vsx-ai-enabled-2026/ [srednja: vendorski korpus, njihova metodologija]

---

## 2. Gubici od hakova u kriptu / DeFi-ju

### 2a. Cijela 2025.

| Izvor | Ukupno 2025. | Napomena | Datum |
|---|---|---|---|
| Chainalysis | **>3,4 mlrd $** | Bybit (~1,5 mlrd $) ≈ 44 % godine; Sjeverna Koreja 2,02 mlrd $ | The Block, 18. 12. 2025: https://www.theblock.co/post/382477/crypto-hack-2025-chainalysis |
| CertiK Hack3d | **3,35 mlrd $** (+37 % u odnosu na 2024.) | "Supply chain" (Bybit) 1,45 mlrd $ u 2 incidenta; phishing 723 mil. $ u 248 incidenata; ranjivosti koda 240 incidenata | CertiK, 23. 12. 2025: https://www.certik.com/blog/hack3d-the-web3-security-report-2025 |
| Hacken | **~4,0 mlrd $** | kontrola pristupa 53 % (~2,12 mlrd $), phishing 23,8 %, **ranjivosti smart contracta 12,8 % (~512 mil. $)**, rug pull 7,9 % | Hacken, izvješće za 2025. (preneseno preko Cointelegrapha/CoinMarketCapa): https://hacken.io/insights/2025-security-report/ |

[visoka za ukupne iznose; srednja za Hackenovu raspodjelu jer stranicu nisam mogao otvoriti izravno]

### 2b. 2026. do danas: rekordna godina

- **TRM Labs: 8,7 mlrd $ ukradeno hakovima u 2026. do kraja listopada, "najviše ikad"; 85 % ide na Sjevernu Koreju (7,4 mlrd $).**
  TRM Labs, 30. 10. 2026: https://www.trmlabs.com/resources/blog/north-korea-has-stolen-usd-128-billion-in-crypto-usd-74-billion-of-it-in-2026 [visoka]
- **DefiLlama:** 8,78 mlrd $ u 328 hakova (početak studenog), najviše u njihovim podacima. Altcoin Buzz, 12. 11. 2026:
  https://www.altcoinbuzz.io/8-78-billion-lost-to-328-hacks-crypto-s-record-2026 [srednja]
- **PeckShield:** ~8,6 mlrd $ do 31. 10. 2026; samo listopad = 6,48 mlrd $ (56 hakova). Incrypted / PeckShieldAlert:
  https://incrypted.com/es/las-perdidas-por-ataques-de-hackers-en-octubre-alcanzaron-los-648-mil-millones-un-745-mas-que-en-septiembre/ [srednja]
- Prije Binancea: CertiK H1 2026 = **1,32 mlrd $ u 344 incidenta** (https://www.certik.com/blog/certik-hack3d-h1-2026-report, 6. 7. 2026);
  Immunefi H1 2026 = 972 mil. $ u 207 hakova, **najveći broj incidenata ikad** (The Block, 9. 7. 2026:
  https://theblock.co/post/407707/crypto-hack-losses-fall-below-1-billion-in-h1-2026-even-as-attack-volume-hits-record-immunefi);
  CertiK Q3 2026 = 1,26 mlrd $ (Cointelegraph: https://cointelegraph.com/news/bitget-hack-q3-industry-losses-1-26-billion). [visoka]
- Napomena: CertiK dashboard (ažuriran 25. 11. 2026.) prikazuje i "adjusted" gubitke umanjene za zamrznuta sredstva, pa je zbroj
  manji (~6,2 mlrd $ za siječanj–studeni po mom zbrajanju mjesečnih vrijednosti). Studeni 2026. do danas: 251,5 mil. $ u 56 incidenata.
  https://www-cn.certik.com/certik-report/dashboard [srednja]

### 2c. Najveći hakovi 2026. i **što je zapravo bio uzrok**

| Datum | Žrtva | Iznos | Vektor napada (kategorija) | Izvor |
|---|---|---|---|---|
| 29. 10. | **Binance** | **~6,36–6,4 mlrd $** (najveća krađa u povijesti kripta); većina izašla u **~20 minuta** | Kompromitirana **infrastruktura za potpisivanje hot walleta** (Binance: počelo s laptopom DevOps inženjera); na Ethereumu je napadač kroz EIP-7702 delegaciju dao zlonamjernom ugovoru kontrolu nad hot walletom. **Nije bug u smart contractu.** Pripisano TraderTraitoru (DPRK); zamrznuto ~2,7–2,8 mlrd $ | TRM Labs, 30. 10. 2026: https://www.trmlabs.com/resources/blog/north-korea-steals-usd-6-36-billion-from-binance-in-the-largest-hack-in-history ; Chainalysis, 30. 10. 2026: https://www.chainalysis.com/blog/binance-exploit-latest-findings-and-response/ [visoka] |
| 24. 9. | Bitget | 387,5 mil. $ | Zero-day u sigurnosnim uređajima treće strane → interne vjerodajnice → lažni nalozi za isplatu (**infrastruktura**). Testni transferi prošli su ispod praga za uzbunu, a velike isplate krenule su 30 min kasnije | BleepingComputer: https://bleepingcomputer.com/news/security/bitget-hacked-via-zero-day-in-third-party-security-products ; The Block, 24. 9. 2026 [visoka] |
| 6. 9. | Liquid Network (Bitcoin sidechain) | ~319–320 mil. $ (~85 % vraćeno) | **Bug u kodu** (keš za provjeru range proofa u softveru Elements), ali to nije Solidity smart contract | TRM Labs: https://trmlabs.com/resources/blog/2026s-biggest-hack-to-date-attackers-drained-usd-319-million-in-bitcoin-from-liquid-network-then-returned-85-of-funds [visoka] |
| 18. 4. | Kelp DAO (rsETH bridge) | ~291–293 mil. $ | Lažne cross-chain poruke kroz kompromitiran RPC ispod LayerZero DVN-a (**infrastruktura/konfiguracija**); CertiK ga vodi kao "wallet compromise" | CertiK H1 2026; Cointelegraph Magazine, 23. 4. 2026: https://cointelegraph.com/magazine/exploits-uncovered-by-ai-could-kill-defi-unless-projects-act-now [visoka] |
| travanj | Drift Protocol (Solana) | ~285 mil. $ | **Socijalni inženjering + malware** (prema Cointelegraphu je pripremano 6 mjeseci) | isto [srednja za root cause] |

### 2d. Udio pojedinih kategorija (precizno)

- **Ranjivosti koda su NAJČEŠĆI vektor po broju napada, ali ne i najskuplji.**
  - CertiK H1 2026: *code vulnerability* = **204 od 344 incidenta (59 %)**, ali "samo" 151,6 mil. $ (11,5 % gubitaka).
    *Wallet compromise* = 444,5 mil. $ u 33 incidenta (najskuplje); *phishing* = 366,3 mil. $ u 63 incidenta. [visoka]
  - CertiK 2025: ranjivosti koda = 240 incidenata, a phishing = 248 (najčešći). [visoka]
  - Hacken 2025: ranjivosti smart contracta = 12,8 % gubitaka (~512 mil. $); kontrola pristupa (ključevi, privilegije) = 53 %. [srednja]
- **Kompromitacija ključeva i infrastrukture** odnosi većinu dolara: Bybit 2025., Binance, Bitget i Kelp DAO 2026.
  TRM: ~88 % vrijednosti koju je ukrala Sjeverna Koreja dolazi iz napada na infrastrukturu, a samo ~1 % iz exploita koda (13 od 100 incidenata). [visoka]
- **Socijalni inženjering/phishing** je ulaz za mnoge napade na infrastrukturu (lažni regruteri, lažni zadaci za posao → malware → ključevi).
- Zaključak za pitch: kod je **najčešće napadana površina** (zato BreachZero radi pentest prije deploymenta), a najveći gubici nastaju
  u **minutama nakon proboja** (zato BreachZero ima monitor u stvarnom vremenu). **Ne tvrditi** da bi BreachZero spriječio hak Binancea.
- Podatak za monitor: Hacken procjenjuje da se kod Cetusa (223 mil. $, 2025.) moglo spasiti **do 90 % sredstava** uz praćenje TVL-a u
  stvarnom vremenu i automatsko pauziranje. Cointelegraph, 24. 7. 2025: https://cointelegraph.com/news/crypto-losses-hit-3-1b-in-2025-as-access-control-fails [srednja: procjena samog Hackena]

---

## 3. Nepromjenjivost: zašto se ugovor ne može naknadno zakrpati

- ethereum.org: smart contracti su *"immutable by design, which prevents any updates to the business logic once the contract is deployed"*.
  https://ethereum.org/en/developers/docs/smart-contracts/upgrading/ [visoka]
- Nadogradivost (proxy obrasci, `delegatecall`, diamond) ima cijenu, opet prema ethereum.org: korisnici moraju vjerovati developerima da
  neće samovoljno mijenjati ugovor, a sama logika nadogradnje *"adds another layer of complexity and increases the possibility of critical flaws"*.
  Ključ za nadogradnju postaje nova meta (loša kontrola pristupa omogućuje neovlaštenu nadogradnju). [visoka]
- Dakle: ili je kod nepromjenjiv (bug ostaje zauvijek), ili je promjenjiv, pa admin ključ postaje točka napada. U oba slučaja greška
  se mora uhvatiti **prije** deploymenta.

### Audit nije dovoljan

- **H1 2026 (ack3 + ČVUT u Pragu, arXiv preprint 2608.13792):** od 135 incidenata (939,86 mil. $) njih **68 (≈50 %)** pogodilo je projekte
  koji su imali javni audit prije napada. Na te projekte otpada **721,24 mil. $ (≈77 % svih gubitaka)**. Kod 46 od 68 napad je bio
  **izvan opsega audita**, a to je 94,4 % gubitaka auditiranih žrtava.
  CryptoSlate, 13. 9. 2026: https://cryptoslate.com/audited-defi-protocols-lost-885m-to-attacks-that-occurred-completely-outside-their-audit-scopes/
  [srednja: preprint, autori dijelom iz firme koja prodaje auditove; sami autori kažu da to nije mjera učinkovitosti auditova. Naslov članka (885 mil. $) ne odgovara brojkama u tekstu.]
- **Povijesno (Halborn, top 100 DeFi hakova 2014.–2024.):** samo 20 % hakiranih protokola imalo je audit, a na njih otpada 10,8 % gubitaka.
  https://www.halborn.com/reports/top-100-defi-hacks-2025 [visoka, ali NIJE podatak za 2025./2026.]
- Pouka: audit je jednokratan i ograničen opsegom. Napadači idu u ono što nije pregledano, a AI dodatno skraćuje rok trajanja audita.

---

## 4. AI napadi na smart contracte

### 4a. Anthropic: SCONE-bench (1. 12. 2025.)

Izvor: Anthropic Frontier Red Team (MATS + Anthropic Fellows), objavljeno 1. 12. 2025. (dopunjeno 2. i 8. 12.):
https://www.anthropic.com/research/smart-contracts [visoka, primarni izvor]

- **405 stvarnih ugovora** koji su exploitani 2020.–2025. (iz repozitorija DefiHackLabs; Ethereum, BSC, Base).
- 10 modela napravilo je exploite za **207 od 405 (51,11 %)**, ukupno **550,1 mil. $ simuliranih ukradenih sredstava**.
- Na 34 ugovora exploitana *nakon* znanja modela (poslije ožujka 2025.): Opus 4.5, Sonnet 4.5 i GPT-5 riješili su **19 od 34 (55,88 %)**,
  do **4,6 mil. $**. Sam Opus 4.5 riješio je 13 od 20 ugovora nakon 1. 6. 2025., u vrijednosti 3,7 mil. $.
- **Zero-day test:** 2.849 nedavno deployanih BSC ugovora bez poznatih ranjivosti → **2 nova zero-daya**, exploiti vrijedni 3.694 $.
  Cijeli GPT-5 prolaz po svih 2.849 ugovora koštao je **3.476 $**, odnosno **1,22 $ po pokretanju agenta** i 1.738 $ po pronađenom ranjivom ugovoru.
- **Četiri dana** nakon što ga je agent pronašao, stvarni napadač neovisno je iskoristio isti zero-day (~1.000 $).
- Prihod od exploita na benchmarku **udvostručuje se otprilike svakih 1,3 mjeseca**; broj tokena potrebnih za uspješan exploit pao je 70,2 %
  kroz četiri generacije Claude modela.
- Anthropic izrijekom predlaže da se isti agenti koriste za **audit prije deploymenta**. To je točno ono što radi BreachZero.

### 4b. Ostali dokazi iz 2026.

- **OpenAI + Paradigm, EVMbench (18. 2. 2026.):** GPT-5.3-Codex u "exploit" načinu postiže **71,0 %** (GPT-5: 33,3 %), na ranjivostima iz 40 auditova.
  https://openai.com/index/introducing-evmbench/ [visoka; kasnija izvješća navode 72,2 %]
- **Anthropic, Project Glasswing / Claude Mythos Preview (7. 4. 2026.):** model koji nalazi zero-dayeve "u svakom većem operacijskom sustavu i
  web pregledniku" i često sam piše exploite. Već je našao "thousands of high-severity vulnerabilities". https://www.anthropic.com/glasswing [visoka]
- **Manuel Aráoz** (suosnivač OpenZeppelina), 26. 5. 2026.: *"I now consider all of DeFi unsafe"*. Agenti su po njemu "superhuman" u nalaženju bugova.
  CoinDesk, 27. 5. 2026: https://www.coindesk.com/tech/2026/05/27/openzeppelin-ceo-says-ai-makes-defi-unsafe-as-over-usd1-billion-hacked-from-defi-in-last-year
  [visoka; OpenZeppelin se službeno ogradio od izjave]
- **Protuargument (bitno za poštenost pitcha):** Haseeb Qureshi (Dragonfly), 14. 7. 2026.: "hackpocalypse" se još nije dogodio. Medijan
  hakova pao je ispod 500.000 $ (s >2 mil. $ u 2025.), ali je **broj incidenata rekordan**, a napadači s AI-jem gađaju **male protokole i napušteni kod**.
  Cointelegraph: https://cointelegraph.com/news/dragonfly-defi-ai-hackpocalypse-fears [visoka]
- Nijedan veliki DeFi hak u 2026. **nije potvrđeno** pripisan exploitu koji je pronašao AI. Sumnje postoje (Kelp DAO, Truebit), ali nema dokaza.
  Cointelegraph Magazine, 23. 4. 2026 (gore). Ista priča: Cosmos Labs bilježi **900 % više** bug-bounty prijava godišnje (20–50 dnevno). [srednja]

### 4c. Autonomni AI napadi u stvarnom svijetu (izvan kripta)

- **Anthropic, 13. 11. 2025.:** kineska državna skupina koristila je Claude Code protiv ~30 meta, a **80–90 % posla odradio je AI**.
  "Prvi dokumentirani slučaj velikog kibernetičkog napada izvedenog bez značajnog ljudskog sudjelovanja." https://www.anthropic.com/news/disrupting-AI-espionage [visoka]
- **FBI flash advisory o alatu ARTEX** (TechCrunch, 16. 11. 2026.): open-source AI pentest framework koji napadači koriste protiv financijskog
  sektora, državne uprave i drugih. Od mete do kompromitacije u nekim slučajevima prođe **manje od 3 sata**.
  https://techcrunch.com/2026/11/16/fbi-says-artex-ai-open-source-hacking-tool-used-to-breach-networks-in-under-three-hours/ [visoka]
- **Google GTIG + Mandiant (studeni 2026.):** otkriven `exploit_agent`, prvi poznati napadački multi-agentni sustav koji **bez čovjeka** pretvara
  sigurnosne zakrpe u exploite. Kampanja na PaperCut pokrenuta je 4 dana nakon objave ranjivosti, uz vjerojatnu upotrebu AI-ja.
  CSO Online, 17. 11. 2026: https://www.csoonline.com/article/4249595/google-spots-the-first-hacker-ai-system-that-finds-and-exploits-flaws-autonomously.html [visoka]

### 4d. Koliko brzo dolazi exploit

- **Decurity (time-to-hack):** najbrži exploit nakon deploymenta bio je **10 minuta** u 2024. (YON, BSC) i **52 minute** u 2025. (Zoth, Ethereum),
  dok je 2021. trebalo 16 sati. https://time-to-hack.decurity.io/ [srednja: na stranici nedostaju medijan i postoci]
- Anthropic: od AI otkrića zero-daya do stvarnog napada prošla su **4 dana**. Binance: većina od 6,4 mlrd $ izašla je u **~20 minuta**.
  Bitget: **30 minuta** između testnih i velikih transfera.

---

## Što NISAM mogao potvrditi

- **Jedan napad koji je "prije par dana" pogodio i npm i NuGet i sve ostalo.** Takav događaj ne postoji u izvorima koje sam pronašao. Najbliže
  je Socketovo izvješće od 23. 11. 2026. (NuGet + npm, cilja kripto developere), uz PyPI napad na Microsoft agent-framework (17. 11.) i wfx-loot
  (od 10. 11., više ekosustava). Na pozornici reći "samo ovaj mjesec" i nabrojati ih, a ne "jedan napad na sve".
- Precizan dolarski udio ranjivosti smart contracta u gubicima za cijelu 2026. Nitko ga još nije objavio za razdoblje nakon Binancea.
  Za H1 2026. postoji (CertiK: 11,5 % gubitaka, 59 % incidenata).
- Potvrđen DeFi hak u 2026. za koji je dokazano da ga je AI pronašao ili izveo.
- "11 organizacija u 26 sekundi" (Android Headlines, 23. 11. 2026., poziva se na Google): CSO Online taj podatak ne spominje. [niska]
- Brojka od 63 % uspješnosti AI agenata koja kruži blogovima ne odgovara Anthropicovim brojkama (51,11 % / 55,88 %). Ne koristiti.

---

## Za pitch

> **Napomena iz druge provjere (25. 11. 2026.):** brojke „8,7 mlrd $ u 2026.” i „204 od 344 incidenta” nisu neovisno potvrđene. TRM-ov H1 2026. izvještaj navodi 972 mil. $ u 207 incidenata, a do 8,7 mlrd $ dolazi se tek s Binanceom (29. 10.), koji **nije bug u pametnom ugovoru**. Zato te brojke nisu u govoru (`../PITCH_HR.md`).

1. **"Prije točno mjesec dana iz Binancea je u dvadesetak minuta ukradeno 6,4 milijarde dolara. To je najveća krađa u povijesti kripta."**
   TRM Labs i Chainalysis, 30. 10. 2026.
2. **"2026. je već rekordna godina: 8,7 milijardi dolara ukradeno, a još nije ni prosinac."**
   TRM Labs, 30. 10. 2026. (DefiLlama: 8,78 mlrd $ u 328 hakova)
3. **"Bug u kodu je najčešći napad u Web3-u, 204 od 344 incidenta u prvoj polovici godine. A ugovor se nakon deploymenta ne može zakrpati."**
   CertiK Hack3d H1 2026; ethereum.org
4. **"Audit nije štit: polovica protokola hakiranih ove godine imala je audit, a na njih otpada tri četvrtine ukradenog novca."**
   ack3 / ČVUT Prag, H1 2026 (CryptoSlate, 13. 9. 2026)
5. **"AI agent pregleda ugovor za 1,22 dolara. Na 405 stvarnih ugovora Anthropicovi agenti 'ukrali' su 550 milijuna simuliranih dolara, a ta se brojka udvostručuje svakih 1,3 mjeseca."**
   Anthropic, SCONE-bench, 1. 12. 2025.

Rezervna rečenica (supply chain): *"Samo ovog mjeseca napadači su ubacili malware u Ethereum biblioteku na npm-u, u Microsoftov paket na PyPI-ju i u
13 NuGet paketa koji ciljaju kripto developere."* (Socket, 9. i 23. 11. 2026.; OX Security, 17. 11. 2026.)
