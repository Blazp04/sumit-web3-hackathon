# 04 – Konkurencija i on-chain zaštita (BreachZero)

Istraživanje: 25. 11. 2026. Svaka tvrdnja ima izvor (naziv + URL + datum objave).
Oznake: **[vendor]** = tvrdnja same tvrtke, nije neovisno provjerena; **[≤2025]** = podatak iz 2025. ili ranije, mogao je zastarjeti; **[1 izvor]** = potvrđeno samo jednim izvorom.

---

## 0. Ukratko

- Tržište se dijeli na tri skupine: **ručni auditi i natjecanja** (skupi, spori, jednokratni), **AI auditori** (brzi, ali većinom samo *pronalaze* i *predlažu*) i **runtime zaštita** (monitoring i pauza, bez ikakvog rada na kodu prije deploya).
- Nijedan provjereni konkurent ne nudi u jednom proizvodu ovo četvero: **(1)** obvezni exploit kao dokaz za svaki nalaz, **(2)** automatski popravak koda, **(3)** ponovni napad u petlji dok ne prođu kriteriji prihvaćanja, **(4)** monitoring nakon deploya.
- Najbliže tome su: Olympix (PoC za svaki nalaz, bez fix petlje), V12 (radni exploiti, bez popravaka), OpenAI Codex Security (sandbox validacija i patch, ali općeniti alat, ne EVM) i Hypernative/Forta (samo runtime).
- 2026. je godina konsolidacije: S&P Global kupio je OpenZeppelin, Defender je ugašen, Code4rena se gasi, Almanax je pripojen depthfirstu, a timovi Zellica i Cantine prelaze na AI agente.

## 1. Kontekst tržišta (za uvodni slajd)

- U 2025. ukradeno je oko **3,4 mlrd. USD** u kriptu, a 3 hakiranja čine 69 % toga (najveće je Bybit, ~1,5 mlrd.). Izvor: Chainalysis preko The Blocka, https://www.theblock.co/post/382477/crypto-hack-2025-chainalysis, 18. 12. 2025. [≤2025]
- **Travanj 2026.** bio je mjesec s najviše hakiranja u povijesti (prema broju incidenata) i gubicima od ~630–650 mil. USD (KelpDAO ~292 mil., Drift ~285 mil.). Izvori: Crowdfund Insider, https://www.crowdfundinsider.com/2026/05/276717-defi-hacks-report-april-2026-becomes-most-hacked-month-in-crypto-history-by-number-of-incidents/, svibanj 2026.; Cointelegraph, https://cointelegraph.com/news/crypto-hacks-cause-630m-losses-in-april-highest-since-february-2025, svibanj 2026.
- **EVMbench** (OpenAI + Paradigm) mjeri tri sposobnosti AI agenata na EVM ugovorima: *detect*, *patch* i *exploit*. Najbolji rezultat je u modu exploit (GPT-5.3-Codex 71,0 %). Patch je najteži, jer treba ukloniti ranjivost, a sačuvati funkcionalnost. Izvor: OpenAI, https://openai.com/index/introducing-evmbench/, 18. 2. 2026. OpenZeppelin je u ožujku 2026. objavio da benchmark ima metodološke propuste i kontaminaciju podataka: https://www.openzeppelin.com/news/tag/ai, ožujak 2026.
  - **Pitch argument:** AI je najjači u napadu, a najslabiji u popravku. Zato BreachZero napadom provjerava popravak.
- Cijena ručnog audita je obično **15–40 tis. USD** za standardni pregled i **50–100+ tis. USD** za složeni DeFi. Izvor: Sherlock, „Smart Contract Audit Pricing: 2026 Market Reference“, https://sherlock.xyz/post/smart-contract-audit-pricing-a-market-reference-for-2026, 2026. [vendor]

---

## 2a. Ručni auditi i platforme za natjecanja

| Tvrtka | Što radi | Cijena | Financiranje / veličina | Što NE radi u odnosu na BreachZero |
|---|---|---|---|---|
| **OpenZeppelin** | Auditi, biblioteka Contracts i „Continuous Security Program“ s internim AI Auditorom (OZ tvrdi da ~1 od 3 skena nađe high/critical) | Nije javna | S&P Global objavio akviziciju 17. 9. 2026., zatvoreno 26. 10. 2026. | Nema automatske petlje exploit → fix → retest. **Defender (monitoring + automatski odgovor) ugašen je 1. 7. 2026.** Ostaju open-source Monitor i Relayer koje korisnik sam hostira |
| **Trail of Bits** | Premium ručni pregledi. Autor je Slithera, Echidne i Meduse (alata koje BreachZero koristi). Buttercup, 2. mjesto na DARPA AIxCC (3 mil. USD), radi za općeniti softver, ne za EVM | Nije javna (premium) | Privatna tvrtka | Nismo našli AI proizvod za pametne ugovore. Nema runtime monitoringa |
| **CertiK** | Auditi, **AI Auditor** (javno od 7. 4. 2026., tvrdi 88,6 % pogodaka na 35 incidenata iz 2026.) i **Skynet** monitoring i ocjene | Nije javna | 88 mil. USD uz valuaciju 2 mlrd. USD (2022.) [≤2025] | Ne dokazuje nalaze exploitom, ne popravlja kod, nema retest petlje. Skynet upozorava, ne blokira |
| **Consensys Diligence** | Ručni auditi i Diligence Fuzzing. MythX ugašen 31. 3. 2026. (prema trećim izvorima) | Nije javna | Dio Consensysa | Nema AI petlje ni monitoringa |
| **Cyfrin** | Auditi, edukacija (Updraft), Aderyn statički analizator (na njihovoj stranici označen kao „retired“, datum nepoznat) | Nije javna | Nema javnih podataka | Nema AI fix petlje ni monitoringa |
| **Spearbit / Cantina** | Mreža istraživača (9.000+) i natjecanja. Cantina je 30. 7. 2026. izašla iz stealtha s 8 mil. USD (ukupno 16,5 mil.) i fokusom na *agentsko* otkrivanje, prioritizaciju i **remedijaciju** ranjivosti (općenito, ne samo EVM) | Nije javna | Spearbit 7 mil. USD (2023.), Cantina 8 mil. (2026.) | Monitoringa nema. **Treba ih pratiti**, jer idu prema automatskoj remedijaciji |
| **Zellic** | Auditi. Kupili su Code4renu 2024. Osnivači su pokrenuli V12 (vidi 2b) | Nije javna | Nema javnih podataka | Ručni rad, bez petlje i bez monitoringa |
| **Halborn** | Auditi i ofenzivna sigurnost | Nije javna | 90 mil. USD Serija A (srpanj 2022.) [≤2025] | Isto: ručni rad, bez petlje i bez monitoringa |
| **Code4rena** | Platforma za audit natjecanja. **Gasi se** (objava 13. 5. 2026.), a Immunefi preuzima klijente bug bountyja | Naknada po natjecanju | 6 mil. USD (Paradigm, 2023.), Zellic 2024. | Nalazi dolaze od ljudi, bez popravka i bez monitoringa |
| **Sherlock** | Natjecanja, Sherlock AI (beta rujan 2025.) i **Audit Engine** (18. 8. 2026.): orkestrira LLM-ove, AI auditore i ljude, uz judging i deduplikaciju | Nije javna | ~5,5 mil. USD (2021.–22.) [≤2025] | Ne popravlja kod automatski, nema retest petlje. Monitoring nije potvrđen |
| **Immunefi** | Bug bounty (>100 mil. USD isplaćeno do 2024.), platforma Magnus (velj. 2025.), **Immunefi Firewall** (Dedaub, modifikator u jednoj liniji, pre-execution simulacija) | Bounty se plaća po nalazu, uz naknadu platforme | Nema provjerenih podataka | Bounty radi **nakon** deploya. Nema pentesta prije deploya ni automatskog popravka |

Izvori za 2a:
- OpenZeppelin, Defender sunset: https://www.openzeppelin.com/news/doubling-down-on-open-source-and-phasing-out-defender, 30. 6. 2025. Akvizicija: The Block, https://theblock.co/news/business/2026-09-17-sp-global-agrees-to-acquire-openzeppelin-in-onchain-security-push-415360, 17. 9. 2026. Zatvaranje: S&P Global 10-Q, https://www.sec.gov/Archives/edgar/data/0000064040/000006404026000058/spgi-20260930.htm, Q3 2026. Continuous Security / AI Auditor: https://www.openzeppelin.com/news/introducing-continuous-security-program, 2026. [vendor]
- Trail of Bits Buttercup: https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/, 9. 8. 2025.
- CertiK AI Auditor: https://www.certik.com/blog/certik-expands-ai-native-security-with-agent-integrations-and-ai-auditor, 7. 4. 2026. [vendor] Financiranje: https://b2broker.com/news/blockchain-security-firm-certik-confirms-88m-raise-at-2b-valuation/, 2022.
- MythX: DEV Community, https://dev.to/h33min/mythx-shutdown-migration-guide-for-smart-contract-security-teams-1phg, 2026. [1 izvor, treća strana]
- Cyfrin: https://www.cyfrin.io/case-studies (pristupljeno 25. 11. 2026.)
- Spearbit: TechCrunch, https://techcrunch.com/2023/08/10/spearbit-raises-7m-to-improve-security-audits-in-crypto-through-its-open-marketplace, 10. 8. 2023. Cantina: PR Newswire, https://www.prnewswire.com/news-releases/cantina-launches-from-stealth-backed-by-8-million-to-automate-security-for-the-age-of-autonomous-attacks-302838963.html, 30. 7. 2026.
- Zellic i Code4rena: The Block, https://www.theblock.co/news/deals/2024-08-22-zellic-code4rena-312583, 22. 8. 2024. Gašenje Code4rene: The Block, https://www.theblock.co/post/401179, 13. 5. 2026.
- Halborn: The Block, https://www.theblock.co/post/158597/blockchain-security-firm-halborn-raises-90-million-in-series-a-funding, 19. 7. 2022.
- Sherlock: CoinDesk, https://hotfix.coindesk.com/business/2022/09/14/crypto-auditing-platform-sherlock-raises-4m-in-funding, 14. 9. 2022. Sherlock AI: https://sherlock.xyz/post/introducing-sherlock-ai, rujan 2025. Audit Engine: Decrypt (sponzorirano), https://decrypt.co/375876/sherlock-unveils-audit-engine-as-ai-security-race-accelerates, 18. 8. 2026.
- Immunefi: The Block, https://www.theblock.co/amp/post/301025/web3-immunefi-ethical-hacker-payouts, 2024. Magnus: https://www.theblock.co/post/343177/immunefi-rolls-out-magnus-an-ai-powered-command-center-to-streamline-onchain-security, 25. 2. 2025. Firewall: https://dedaub.com/firewall/ i crypto.news, https://crypto.news/immunefi-and-dedaub-join-forces-to-bring-onchain-firewall-to-magnus/, svibanj 2025. [vendor]

---

## 2b. AI i automatizirani auditori

Ključna pitanja su tri: tko **dokazuje** nalaz exploitom, tko **popravlja** kod i tko **ponovno testira u petlji**.

| Alat | Opis | Cijena | Financiranje | Dokaz exploitom | Auto-fix | Retest petlja |
|---|---|---|---|---|---|---|
| **V12** (osnivači Zellica) | Autonomni Solidity auditor (Zellic ga je predstavio 25. 9. 2025.), od 2026. zasebna tvrtka. Navodno je zaradio bug bounty od 2,5 mil. USD | Self-serve, 200 USD besplatnih kredita | 10 mil. USD seed, vodi Electric Capital (srp./kol. 2026.) | **Da** („produces working exploits“) | Nije navedeno | Ne |
| **Olympix** | Statička analiza, generiranje unit testova, mutation testing u CI-ju. **BugPoCer** generira Foundry PoC test za svaki nalaz | Nije javna | 4,3 mil. USD seed (2023.) [≤2025] | **Da** (BugPoCer) | Djelomično (prijedlozi „one-click“) | Ne (ljudi pregledavaju nalaze) |
| **Octane** | AI analiza PR-ova i CI-ja, „Code Fix Engine“, tvrdi 97,4 % točnih nalaza | Pretplata, nije javna | 6,75 mil. USD seed (Archetype, Winklevoss; travanj 2025.) | Djelomično (PoC ili regresijski test samo za odabrane nalaze) | Djelomično (predlaže diff, ne otvara PR sam) | Djelomično (ponovno analizira nove commitove) |
| **Almanax** | AI „security engineer“ koji otkriva, trijažira i krpa ranjivosti. **Pripojen depthfirstu 26. 6. 2026.** [1 izvor] | Nije javna | 1 mil. USD seed (siječanj 2025.) | ? | Djelomično (patch prijedlozi) | ? |
| **Nethermind AuditAgent** | AI skener koji Nethermind koristi uz ručne audite | 0 USD (1 sken mjesečno), 49 USD i 149 USD po skenu, Pro 199 USD/mj. | Dio Nethermind grupe | Nije potvrđeno | Nije potvrđeno | Ne |
| **Sherlock AI / Audit Engine** | AI auditor i orkestracija više AI-ja i ljudi u jednom izvještaju | Nije javna | vidi 2a | Nije potvrđeno | Ne | Ne |
| **CertiK AI Auditor** | Skeniranje i praćenje koda | Nije javna | vidi 2a | Nije navedeno | Ne | Ne |
| **Cyfrin Aderyn** | Open-source statički analizator (Rust). Na stranici Cyfrina označen kao „retired“ | Besplatno | – | Ne | Ne | Ne |
| **Hound** (B. Mueller, sada voditelj AI istraživanja u Sherlocku) | Open-source AI auditor temeljen na grafovima znanja (arXiv 2510.09633) | Besplatno | – | Ne | Ne | Ne (iterativno rasuđuje, ali ne popravlja) |
| **Savant (savant.chat)** | Višeagentski Solidity auditor, 6. mjesto na Sherlock natjecanju (rujan 2025.), 1inch ga koristi za pred-audit | Plaća se po korištenju | Nema javnih podataka | Djelomično (PoC piše SWE agent u završnom koraku) | Ne | Ne |
| **OpenAI Codex Security** (bivši Aardvark) | Općeniti AI istraživač sigurnosti: modelira prijetnje, skenira commitove, **potvrđuje exploit u sandboxu**, Codex piše patch koji se ponovno skenira | Research preview za ChatGPT Enterprise/Business/Edu (od 6. 3. 2026.) | OpenAI | **Da** (sandbox) | **Da** (patch na ljudski pregled) | Djelomično (jedan ponovni sken patcha). **Ne cilja posebno EVM** |
| **Google DeepMind CodeMender** | Agent koji pronalazi i popravlja ranjivosti (fuzzing, statička analiza, diferencijalno testiranje). 72 popravka upstream | Istraživački projekt, nije proizvod | Google | Djelomično | **Da** (ljudi pregledavaju svaki patch) | Djelomično (validira da nema regresija). Nije za EVM |

Izvori za 2b:
- V12: Zellic, https://www.zellic.io/blog/introducing-v12, 25. 9. 2025. Dealroom, https://dealroom.co/news/142671-v12-lands-10m-seed-after-its-ai-agent-won-a-2-5m-bug-bounty/, 3. 8. 2026. KuCoin News, https://www.kucoin.com/news/flash/ai-security-tool-v12-completes-10m-seed-round-led-by-electric-capital, srpanj 2026. (Dealroom navodi i 6,47 mil., izvori se ne slažu.)
- Olympix: Fortune, https://fortune.com/crypto/2023/07/11/olympix-seed-cybersecurity-crypto-boldstart/, 11. 7. 2023. BugPoCer: https://olympix.github.io/CLI/BugPoCer/ (pristupljeno 25. 11. 2026.) [vendor]
- Octane: SecurityWeek, https://www.securityweek.com/octane-raises-6-75m-for-smart-contract-security-tech/, travanj 2025. Proizvod: https://www.octane.security/ (pristupljeno 25. 11. 2026.) [vendor]
- Almanax: The AI Insider, https://theaiinsider.tech/2025/01/27/almanax-secures-1m-to-advance-ai-driven-web3-security-solutions/, 27. 1. 2025. depthfirst: Inven, https://www.inven.ai/data/companies/depthfirst-com, 26. 6. 2026. [1 izvor]
- AuditAgent cijene: https://docs.auditagent.nethermind.io/pay-per-scan i https://docs.auditagent.nethermind.io/pricing/subscription-plans (pristupljeno 25. 11. 2026., stranice se međusobno ne slažu u potpunosti).
- Hound: arXiv, https://arxiv.org/html/2510.09633v1, 29. 9. 2025.
- Savant: Cointelegraph (press release), https://cointelegraph.com/press-releases/savant-chat-achieves-a-historic-top-6-ranking-in-the-sherlock-defi-audit-contest, rujan 2025. [vendor]
- Codex Security / Aardvark: OpenAI, https://openai.com/index/introducing-aardvark/, 30. 10. 2025., ažurirano 6. 3. 2026.
- CodeMender: Google DeepMind, https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/, 6. 10. 2025.

**Zaključak 2b:** Exploit kao dokaz nude V12, Olympix i Codex Security. Auto-fix nude Codex Security i CodeMender, ali to su općeniti alati izvan EVM-a. **Kod Web3 AI auditora nismo našli nijednog koji radi zatvorenu petlju napad → popravak → ponovni napad do eksplicitnih kriterija prihvaćanja**, niti onog koji agentu za popravak zabranjuje izmjenu testova.

---

## 2c. Runtime monitoring i zaštita

| Proizvod | Što radi | Cijena | Financiranje / status | Što NE radi u odnosu na BreachZero |
|---|---|---|---|---|
| **Forta Firewall** | Provjerava transakciju **prije izvršenja**. Na rollupu filtrira prije sequencera. Na razini protokola ugovor traži on-chain atestaciju, a rizična transakcija je ne dobije i **revertira**. Model FORTRESS daje ocjenu rizika 0–1 za <60 ms [vendor] | Nije javna | Forta (podrška a16z). Firewall pokrenut u studenom 2024. | Ne radi audit ni popravak koda |
| **Hypernative** | Detekcija prijetnji, **automatska pauza** (korisnik dodijeli ulogu za pauzu njihovoj adresi) i Guardian za simulaciju prije potpisivanja | Nije javna (demo) | 40 mil. USD Serija B (lipanj 2025.) [≤2025] | Ne testira i ne popravlja kod prije deploya |
| **Hexagate** (Chainalysis) | Detekcija i ublažavanje prijetnji u stvarnom vremenu (klijenti: Coinbase, Consensys) | Nije javna | Chainalysis ga je kupio u prosincu 2024. (~60 mil. USD, nepotvrđeno) [≤2025] | Nema pre-deploy pentesta ni auto-fixa |
| **CertiK Skynet** | Monitoring, upozorenja i sigurnosne ocjene projekata | Nije javna | CertiK | Ne blokira i ne popravlja |
| **OpenZeppelin Defender** | **Ugašen 1. 7. 2026.** Zamjena su open-source Monitor i Relayer (korisnik ih sam hostira) | – | Ugašen | Više ne postoji kao upravljana usluga |
| **Tenderly** | Upozorenja i **Web3 Actions** (serverless funkcije koje se pokreću na upozorenje, npr. za slanje pauze) | Upozorenja na plaćenim planovima | Nema provjerenog podatka | Nema gotovih detektora napada. Općenita dev platforma |
| **Cyvers** | AI detekcija napada u stvarnom vremenu (on-chain i off-chain) | Nije javna | 8 mil. USD (prosinac 2022.) [≤2025] | Nema rada na kodu prije deploya |
| **Venn Network** (Ironblocks) | On-chain firewall: modifikatori u ugovoru i politike koje odobravaju sigurnosni operateri, sumnjive transakcije blokiraju se prije izvršenja | Nije javna | Ironblocks ukupno ~7 mil. USD | Nema audita ni popravka |
| **BlockSec Phalcon** | Monitoring, **automatska pauza ili front-running napada** (gas bidding). Tvrde >20 blokiranih napada i >20 mil. USD spašeno [vendor] | Pretplata, nije javna | BlockSec (radi i audite, odvojeno) | Nema petlje fix → retest |

Izvori za 2c:
- Forta: Forta Docs, https://docs.forta.network/en/latest/what-is-forta-firewall/ (pristupljeno 25. 11. 2026.). Forta blog, https://www.forta.org/blog/forta-firewall-is-live-ushering-in-a-new-era-of-onchain-security-and-compliance, studeni 2024. The Block, https://www.theblock.co/post/327244/a16z-forta-firewall-smart-contract-exploits, 19. 11. 2024.
- Hypernative: The Block, https://www.theblock.co/post/357627/crypto-security-startup-hypernative-series-b, 10. 6. 2025. Guardian: https://hypernative.io/products/hypernative-guardian [vendor]
- Hexagate: Cointelegraph, https://cointelegraph.com/news/chainalysis-acquires-web3-security-firm-hexagate, 19. 12. 2024.
- Skynet: https://skynet.certik.com/quest/certiks-ai-auditor-and-agent-security (pristupljeno 25. 11. 2026.)
- Tenderly: https://docs.tenderly.co/monitoring/alerts/destinations/web3-action (pristupljeno 25. 11. 2026.)
- Cyvers: The Block, https://www.theblock.co/post/191068/cyvers-raises-8-million-to-bring-security-solutions-to-web3-companies, prosinac 2022.
- Venn: PR Newswire, https://prnewswire.com/il/news-releases/venn-network-launches-web3s-only-decentralized-security-network-302188044.html, 2024. Ironblocks: https://www.cbinsights.com/company/ironblocks
- Phalcon: BlockSec, https://blocksec.com/blog/ten-most-frequently-asked-questions-about-phalcon-block, 15. 12. 2023. https://blocksec.com/blog/blocksec-phalcon-2.0-hack-monitoring-prevention-platform [vendor]

---

## 3. Usporedna tablica (za slajd)

| | Pre-deploy audit | Dokaz exploitom | Auto-fix | Retest petlja | Runtime monitoring | Blokiranje |
|---|---|---|---|---|---|---|
| **BreachZero** | **Da** (AI agent + Foundry/Slither/Mythril/Echidna/Medusa) | **Da, obvezno** (harness sam ponovno pokreće) | **Da** (agent smije mijenjati samo izvorni kod, nikad testove) | **Da**, dok ne prođu kriteriji prihvaćanja | **Da** | Djelomično (pauza ili blokada adrese uz ovlaštenje, bez provjere prije izvršenja) |
| OpenZeppelin (S&P) | Da (ručno + AI) | Djelomično (ručno) | Ne | Djelomično (ručni pregled popravka) | Djelomično (Defender ugašen, ostao self-host Monitor) | Ne |
| CertiK | Da (ručno + AI) | Ne | Ne | Djelomično (ručni re-audit) | Da (Skynet) | Ne |
| Sherlock | Da (natjecanja + AI) | Djelomično (PoC-ove pišu ljudi) | Ne | Djelomično (pregled popravka) | Ne | Ne |
| V12 | Da (AI) | **Da** | Ne | Ne | Ne | Ne |
| Olympix | Da (AI + statička analiza) | **Da** (BugPoCer) | Djelomično | Ne | Ne | Ne |
| Octane | Da (CI/PR) | Djelomično | Djelomično (prijedlozi) | Djelomično | Ne | Ne |
| OpenAI Codex Security | Da (općenito, ne EVM) | **Da** (sandbox) | **Da** | Djelomično (jedan ponovni sken) | Ne | Ne |
| Hypernative | Ne | Ne | Ne | Ne | **Da** | **Da** (automatska pauza, pre-tx simulacija) |
| Forta Firewall | Ne | Ne | Ne | Ne | **Da** | **Da** (prije izvršenja) |
| BlockSec Phalcon | Djelomično (zasebna audit usluga) | Ne | Ne | Ne | **Da** | **Da** (pauza, front-run) |

Iskreno o slabosti: kod **blokiranja** su Forta, Venn i Immunefi/Dedaub ispred nas, jer provjeravaju transakciju *prije izvršenja*. BreachZero zasad reagira *nakon* prve sumnjive transakcije. U pitchu to treba reći jasno, a integraciju s firewallom navesti kao sljedeći korak.

---

## 4. Kako on-chain „blokiranje“ napadača stvarno radi

**Osnovno pravilo:** pametni ugovor je nepromjenjiv i nitko izvana ne može „zaustaviti“ transakciju na Ethereumu. Monitor može blokirati **samo ono što je ugovor unaprijed omogućio** (pauzu, popis blokiranih adresa ili zaštitni modifikator). Ugovor bez takvih kuka monitor može samo prijaviti. Upravo zato je važno što BreachZero radi i **prije deploya**: može provjeriti i ugraditi te kočnice.

### 4.1 Pauza (emergency stop) + bot
- Ugovor nasljeđuje npr. OpenZeppelin `Pausable`, a kritične funkcije (`withdraw`, `borrow`, `swap`) dobiju `whenNotPaused`. Izvor: OpenZeppelin Docs, https://docs.openzeppelin.com/contracts/5.x/api/utils#Pausable (dokumentacija, bez datuma).
- Ulogu `PAUSER` dobiva adresa monitoring bota, s pravom **samo za pauzu**: bez unpausea, povlačenja novca i nadogradnje. Unpause ide preko multisiga ili timelocka. Zaustavljanje je dakle brzo, a ponovno pokretanje sporo i namjerno.
- Kod Parallela je uloga pauze dodijeljena **izravno adresi Hypernativea, a ne multisigu**, jer bi odobrenje preko multisiga trajalo predugo. Izvor: Hypernative, https://www.hypernative.io/blog/how-an-automated-pause-prevented-a-1-52m-exploit-on-parallel, 26. 5. 2026. [vendor]
- **Utrka s napadačem:** ako je napadačeva transakcija u javnom mempoolu, bot je vidi i šalje pauzu s višom naknadom kako bi bila uključena prije nje (front-run). BlockSec to radi „gas biddingom“, s ciljem reakcije unutar jednog bloka. Izvor: BlockSec, https://blocksec.com/blog/ten-most-frequently-asked-questions-about-phalcon-block, 15. 12. 2023.
- **Privatni mempool (Flashbots Protect):** transakcije idu izravno builderima i ne vide se javno. Napadači to koriste, pa bot često ne vidi napad dok ne bude u bloku. I bot može poslati pauzu privatno, ali uključenje nije zajamčeno i može potrajati nekoliko blokova. Izvor: Blockworks, https://blockworks.co/news/flashbots-frontrunning-protection, 2021. [≤2025]
- **Najbolji rani signal je deploy napadačkog ugovora**, koji često prethodi napadu za nekoliko minuta. Kinetic je imao ~7 minuta upozorenja, a Parallel je zaustavljen već pri deployu napadačkog ugovora (vidi 4.7).

### 4.2 Popisi blokiranih i dopuštenih adresa (blocklist / allowlist)
- U ugovoru: `mapping(address => bool) blocked` i modifikator `notBlocked`. Bot s ulogom `BLOCKER` dodaje adresu napadača (EOA i njegov napadački ugovor).
- **Ograničenje:** napadač za sekundu napravi novu adresu, pa blocklist pomaže uglavnom kod napada u više koraka i protiv već poznatih ugovora. Allowlist (smiju samo odobreni pozivatelji) je jača zaštita, ali ruši otvorenost i kompozabilnost DeFi-ja.

### 4.3 Firewall / guard modifikator s vanjskim provjeravanjem (pre-execution)
- Kritična funkcija prije izvršenja pita vanjski ugovor ili provjerava atestaciju: „je li ova transakcija odobrena?“. Off-chain simulator unaprijed izvrši transakciju i ocijeni rizik.
  - **Forta Firewall:** transakcija bez atestacije revertira. Na rollupu filtrira prije sequencera. Izvor: Forta Docs, https://docs.forta.network/en/latest/what-is-forta-firewall/.
  - **Venn:** modifikatori i politike koje odobravaju operateri. Izvor: PR Newswire (2024.), vidi 2c.
  - **Immunefi Firewall (Dedaub):** modifikator u jednoj liniji. U restriktivnom modu ugovor prihvaća samo unaprijed odobrene pozive. Izvor: https://dedaub.com/firewall/ [vendor]
- **Ovo je jedini način da se zaustavi napad u jednoj atomskoj transakciji**, npr. flash loan koji posudi, manipulira, isprazni i vrati u istom bloku.
- **Cijena:** ovisnost o trećoj strani (dostupnost, cenzura), dodatna latencija i gas, lošiji UX za korisnike i lažno pozitivni rezultati koji blokiraju poštene korisnike.

### 4.4 Circuit breaker (ERC-7265)
- Ugovor ograničava **ukupni odljev** po imovini u vremenskom prozoru. Iznad praga se isplate zadržavaju ili revertiraju. Radi potpuno on-chain, bez bota, pa ograničava štetu **i unutar jedne transakcije**. Izvor: Ethereum Magicians, https://ethereum-magicians.org/t/eip-7265-circuit-breaker-standard/14909, 2023. [≤2025]
- **Ograničenje:** ostao je prijedlog s malo usvajanja, pragove je teško podesiti, a može zaključati i poštene korisnike (npr. kod bijega likvidnosti). Izvor (mišljenje): DEV Community, https://dev.to/ohmygod/defi-circuit-breakers-in-2026-from-erc-7265-to-aave-shield-five-patterns-that-actually-work-4650, 2026.

### 4.5 Timelock
- Kašnjenje (npr. 24–48 h) na admin akcije (nadogradnje, promjene parametara, nove uloge) daje monitoru i zajednici vremena da uoče zloćudnu promjenu, npr. kad je admin ključ kompromitiran. **Ne štiti od izravnog exploita** logike.

### 4.6 Ograničenja koja treba reći naglas
1. **Atomski napad u jednoj transakciji ne može se zaustaviti naknadno.** Pauza nakon njega štiti samo *sljedeće* korake. Spriječiti ga može samo provjera prije izvršenja (4.3), ograničenje odljeva (4.4) ili, najbolje, **uklanjanje ranjivosti prije deploya**.
2. **Centralizacija:** tko drži ključ za pauzu? Zloupotreba, regulatorna pitanja i „cenzura“. Kompromitirani ključ bota omogućuje napadaču da zlonamjerno pauzira protokol (griefing), zato bot nikad ne smije moći povući novac ni ponovno pokrenuti protokol.
3. **Lažni alarmi** znače zastoj za korisnike. Hypernative zato drži prag za upozorenje odvojeno od praga za pauzu (vidi izvor u 4.7).
4. **Vremenski ograničena pauza:** kod Balancera su stariji poolovi bili izvan perioda u kojem se pauza mogla aktivirati, pa ih **nije bilo moguće pauzirati** (vidi 4.7).

### 4.7 Stvarni slučajevi gdje su monitoring i pauza spasili novac
- **Parallel (7. 5. 2026.):** napadač se 57 dana pripremao za ERC-4626 inflation napad. Hypernative je napadački ugovor označio pri deployu i automatski, bez čovjeka, pauzirao ugovore u roku od nekoliko sekundi. Zaštićeno je **>1,52 mil. USD** i ništa nije pomaknuto. Izvor: Hypernative, https://www.hypernative.io/blog/how-an-automated-pause-prevented-a-1-52m-exploit-on-parallel, 26. 5. 2026. [vendor]
- **Venus Protocol (2. 9. 2025.):** korisnik je phishingom izgubio ~13,5 mil. USD. Hexagate i Hypernative označili su transakciju u roku od nekoliko minuta, Venus je pauzirao protokol, a glasanjem je odobrena likvidacija pozicije napadača. Sredstva su vraćena u manje od 12 sati. Izvori: The Block, https://www.theblock.co/news/defi/2025-09-02-venus-protocol-pauses-after-user-loses-27-million-in-suspected-phishing-attack-369040, 2. 9. 2025.; Cointelegraph, https://cointelegraph.com/news/venus-protocol-recovers-13-5m-stolen-phishing-attack, rujan 2025. [≤2025]
- **Balancer V2 (3. 11. 2025.), pouka s obje strane:** Composable Stable **v6** poolovi automatski su pauzirani preko Hypernativeovih hitnih kontrola, a **v5** poolovi više se nisu mogli pauzirati (istekao period pauze) pa su ispražnjeni. Prema post-mortemu ukradeno je ~94,8 mil. USD (mediji navode 116–128 mil.). Izvor: Balancer, https://medium.com/balancer-protocol/nov-3-exploit-post-mortem-51dcbeb6b020, studeni 2025. [≤2025]
- **Kinetic, Flare (31. 10. 2024.):** ~7 minuta upozorenja prije napada, tržište pauzirano, spašeno ~5 mil. USD. Izvor: Hypernative, https://hypernative.io/blog/how-kinetic-stopped-a-hack-and-saved-5m-with-hypernative, 26. 11. 2024. [vendor] [≤2025]

---

## 5. Diferencijacija (preporuka)

**Engleski (jedna rečenica):** “Other tools tell you what *might* be wrong; BreachZero proves every bug with a working exploit, fixes the code, and re-attacks it until it passes – before deployment – then keeps guarding it on-chain.”

Zašto ovo drži:
- Dokaz exploitom imaju i drugi (V12, Olympix), ali **nitko od Web3 alata ne zatvara petlju** popravak → ponovni napad → kriteriji prihvaćanja.
- Runtime igrači (Hypernative, Forta, Phalcon) **ne diraju kod prije deploya**. Audit firme nakon gašenja Defendera **više nemaju upravljani monitoring s automatskim odgovorom**.
- Pravilo da agent za popravak **ne smije mijenjati testove** sprječava da AI „popravi“ problem tako da obriše test. To je jedinstven i lako objašnjiv detalj.
- EVMbench pokazuje da je AI najjači u exploitu, a najslabiji u patchu. Mi napadom kontroliramo popravak.

---

## Za pitch

**Rečenica diferencijacije:**
> Drugi alati vam kažu što *bi moglo* biti krivo. BreachZero svaku ranjivost dokaže stvarnim napadom, popravi kod i napada ga ponovno dok ne prođe, i to prije deploya, a nakon deploya nastavlja čuvati ugovor.

**Kako BreachZero blokira napadača nakon deploya (2 rečenice):**
> Prije deploya BreachZero provjerava da ugovor ima „kočnicu“: funkciju pauze (i po potrebi popis blokiranih adresa) koju smije aktivirati samo unaprijed ovlašteni ključ, koji nikad ne može povući novac. Kad monitor uoči napad u tijeku, npr. flash loan s velikim odljevom ili niz sumnjivih poziva s iste adrese, uz ovlaštenje šalje transakciju koja pauzira ugovor ili blokira napadačevu adresu, pa sljedeći koraci napada propadaju. Napad sažet u jednu transakciju ne može se poništiti naknadno, i zato ga BreachZero lovi prije deploya.

**Pazi u pitchu (iskreno i provjerljivo):**
- Ne govori „blokiramo svaki napad“. Pauza zaustavlja *nastavak* napada, a ne prvu atomsku transakciju. Za to služi pre-deploy dio, a kao budući korak integracija s firewallom (Forta, Venn).
- U trenutnom kodu responder (`src/breachzero/monitor/responder.py`) podržava samo akcije bez argumenata, poput `pause()`. Na pravom lancu traži datoteku s ovlaštenjem i ručnu potvrdu operatera. **Blokiranje adrese još nije implementirano**: treba funkcija u ugovoru (npr. `blockAddress(address)`) i podrška za argumente u responderu. Primjer `CommunityVault.sol` ima samo `pause()`.
