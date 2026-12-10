# BreachZero: tržište i poslovni model (istraživanje za pitch)

Stanje podataka: **25. 11. 2026.** Svaka brojka ima izvor, URL i datum. Procjene analitičkih kuća označene su kao **procjene** (metodologije su iza paywalla i međusobno se jako razlikuju). Brojke koje smo sami izračunali iz javnih podataka označene su s **[izračun]**. Pretpostavke za poslovni model označene su s **[pretpostavka]**.

---

## 1. Veličina tržišta

### 1.1 Tržište audita pametnih ugovora: analitičke procjene

| Izvješće (izdavač, datum) | Baza | Prognoza | CAGR |
|---|---|---|---|
| Stratistics MRC, "Smart Contract Audit Market", 1. 1. 2026. ([GII](https://www.giiresearch.com/report/smrc1925152-smart-contract-audit-market-forecasts-global.html)) | 0,67 mlrd. USD (2025.) | 2,78 mlrd. USD (2032.) | 22,5 % |
| Intel Market Research, "Smart Contract Audit and Security Firm Market", 6. 5. 2026. ([link](https://www.intelmarketresearch.com/smart-contract-auditsecurity-firm-market-44513)) | 0,82 mlrd. USD (2025.), 1,02 mlrd. USD (2026.) | 5,47 mlrd. USD (2034.) | 23,2 % (stranica je interno nekonzistentna; FAQ navodi 24,5 %) |
| Marketintelo, "Smart Contract Audit Market", ažurirano 17. 5. 2026. ([link](https://marketintelo.com/report/smart-contract-audit-market)) | 1,8 mlrd. USD (2025.) | 9,6 mlrd. USD (2034.) | 20,4 % |
| Dataintelo, "Smart Contract Security Audit Services" (datum nije naveden) ([link](https://dataintelo.com/report/smart-contract-security-audit-services-market)) | 1,8 mlrd. USD (2025.) | 7,6 mlrd. USD (2034.) | 17,3 % |
| Marketintelo, "Smart Contract Auditing **AI** Market", ažurirano 11. 6. 2026. ([link](https://marketintelo.com/report/smart-contract-auditing-ai-market)) | 1,4 mlrd. USD (2025.) | 9,8 mlrd. USD (2034.) | 25,3 % |
| Šire, MarketsandMarkets, "Blockchain Security Market", rujan 2024. ([link](https://www.marketsandmarkets.com/Market-Reports/blockchain-security-market-197708696.html)) | 1,82 mlrd. USD (2023.) | 37,42 mlrd. USD (2029.) | 65,5 % |

**Zaključak:** procjene tržišta audita za 2025. kreću se od **0,7 do 1,8 mlrd. USD**, uz rast od **~17 do 23 % godišnje**. Za pitch je sigurnije koristiti raspon nego jednu brojku.

### 1.2 Koliko vrijednosti danas živi u pametnim ugovorima

| Metrika | Vrijednost | Izvor, datum |
|---|---|---|
| DeFi TVL (glavni prikaz DeFiLlame) | **67,5 mlrd. USD** (25. 11. 2026.); 111,0 mlrd. 1. 1. 2026.; vrh 2025. bio je 167,0 mlrd. (7. 10. 2025.); ATH 177,5 mlrd. (9. 11. 2021.) | DeFiLlama API, [api.llama.fi/v2/historicalChainTvl](https://api.llama.fi/v2/historicalChainTvl), preuzeto 25. 11. 2026. [izračun] |
| Udio EVM lanaca u DeFi TVL-u | **~76 %** (51,5 od 67,7 mlrd. USD; lanci s EVM chainId) | DeFiLlama API, [api.llama.fi/v2/chains](https://api.llama.fi/v2/chains), 25. 11. 2026. [izračun] |
| Stablecoini (ukupna ponuda) | **284,2 mlrd. USD**, od toga 282,4 mlrd. USD-vezanih (25. 11. 2026.); vrh oko 309,7 mlrd. u svibnju 2026. | DeFiLlama, [stablecoins.llama.fi](https://defillama.com/stablecoins), 25. 11. 2026.; [Crypto Briefing](https://cryptobriefing.com/stablecoin-market-cap-drops-21b-since-may/), studeni 2026. |
| Tokenizirana stvarna imovina (RWA, bez stablecoina) | **41,19 mlrd. USD** "Distributed Asset Value", −3,2 % u 30 dana; 5,93 mil. vlasnika | [rwa.xyz](https://app.rwa.xyz/), 25. 11. 2026. (napomena: Token Terminal navodi 46,3 mlrd., a Bernstein 51 mlrd. jer metodologije nisu iste) |
| Broj DeFi protokola | 9.110 na popisu; **~4.010 EVM protokola s TVL > 0**; 740 s TVL > 1 mil. USD; 351 s > 10 mil. USD | DeFiLlama API, [api.llama.fi/protocols](https://api.llama.fi/protocols), 25. 11. 2026. [izračun] |

Napomena: DeFi TVL je 2026. pao ~40 %, ali stablecoini i RWA ostaju na razinama blizu rekordnih. Vrijednost pod zaštitom pametnih ugovora pomiče se iz spekulativnog DeFi-ja prema "ozbiljnim" izdavateljima (stablecoini, RWA, institucije), koji su upravo kupci kojima trebaju dokazivi auditi.

### 1.3 Razvojna aktivnost: koliko se ugovora objavljuje

| Metrika | Vrijednost | Izvor, datum |
|---|---|---|
| Novi ugovori na Ethereumu, Q4 2025. | **8,7 mil.** (rekord, prethodni vrh 6 mil. u Q2 2021.) | Token Terminal via [Cointelegraph](https://cointelegraph.com/news/ethereum-record-smart-contract-deployments-q4-2025), prosinac 2025. (Etherscan za isto razdoblje pokazuje ~9,1 mil.) |
| Novi (deployani) ugovori na 6 EVM lanaca (Ethereum, Base, Arbitrum, OP, BNB, Polygon) | **~10,7 mil./mj.** (prosjek sij.–lis. 2026., raspon 8,6–13,7 mil.); sam Ethereum ~1,76 mil./mj. | Etherscan-obitelj, "Deployed Contracts" CSV ([etherscan.io/chart/deployed-contracts](https://etherscan.io/chart/deployed-contracts), basescan, arbiscan, optimistic.etherscan, bscscan, polygonscan), preuzeto 25. 11. 2026. [izračun] |
| **Verificirani** ugovori (objavljen izvorni kod) na 4 lanca (Ethereum, Base, Arbitrum, BNB) | **~52.300/mj.** (prosjek sij.–lis. 2026.); Ethereum ~10.850/mj.; listopad 2026.: 50.272 ukupno | [etherscan.io/chart/verified-contracts](https://etherscan.io/chart/verified-contracts) i ekvivalenti na basescan/arbiscan/bscscan, preuzeto 25. 11. 2026. [izračun] |
| Aktivni kripto developeri (Electric Capital) | 23.613 mjesečno aktivnih (2024.), 39.148 novih u 2024.; više od pola Ethereum developera radi na L2 | Electric Capital Developer Report via [PANews](https://panews.io/articles/esf13uvy), prosinac 2024. |
| Ethereum ekosustav (L1 + L2), 2025. | **31.869 aktivnih developera**; 16.181 novih u razdoblju sij.–ruj. 2025. (najviše od svih ekosustava; Solana 17.708, Bitcoin 11.036) | Electric Capital, citira Ethereum Foundation, [Cointelegraph](https://cointelegraph.com/news/ethereum-attracted-16k-new-developers-9-months), 17. 10. 2025. |

Napomena: većina deployanih ugovora su klonovi tokena i tvornički (factory) ugovori. Kao proxy za ugovore koji su kandidati za audit bolje je uzeti **verificirane** ugovore (~50 tis. mjesečno).

### 1.4 Problem: gubici od hakova

| Metrika | Vrijednost | Izvor, datum |
|---|---|---|
| Ukradeno u 2025. | **3,4 mlrd. USD** (Bybit 1,5 mlrd. = ~44 %) | Chainalysis via [The Block](https://www.theblock.co/post/382477), 18. 12. 2025. |
| Gubici 2025. (CertiK) | **~3,3 mlrd. USD**, uz manje incidenata | CertiK via [CoinMarketCap](https://coinmarketcap.com/academy/article/crypto-hacks-hit-dollar33b-despite-162-fewer-incidents-certik-reports), siječanj 2026. |
| Gubici 2026. do kraja rujna | **2,68 mlrd. USD**; samo Q3 2026. 1,26 mlrd. (247 incidenata) | CertiK via [Cointelegraph](https://cointelegraph.com/news/bitget-hack-q3-industry-losses-1-26-billion), listopad 2026. |
| Struktura Q3 2026. | ~77 % štete od kompromitiranih dobavljača, developerskih alata i nezakrpanih komponenti **izvan opsega standardnih audita** | Hacken via [AMBCrypto](https://ambcrypto.com/crypto-losses-hit-1-18b-in-q3-what-drove-77-of-the-damage/), listopad 2026. |
| AI kao napadač | Anthropic SCONE-bench: AI agenti iskoristili 207/405 stvarno hakiranih ugovora (51 %, simulirano 550,1 mil. USD); na 2.849 novih ugovora pronađena 2 zero-daya uz **1,22 USD po pokretanju agenta** | [Anthropic Frontier Red Team](https://www.anthropic.com/research/smart-contracts), 1. 12. 2025. |

Poruka: napadači već koriste AI za skeniranje ugovora za nekoliko dolara po ugovoru. Obrana mora biti jednako jeftina, brza i stalno uključena. Jednokratni audit ne pokriva ugovore koji su već deployani (vidi Hacken: 77 % je izvan opsega audita).

### 1.5 Tržišni signali (validacija)

- **S&P Global** je 17. 9. 2026. potpisao ugovor o preuzimanju **OpenZeppelina**, koji postaje dio S&P Global Ratings. Sigurnost pametnih ugovora tako ulazi u kreditne rejtinge. ([S&P Global press](https://press.spglobal.com/2026-09-17-S-P-Global-Announces-Agreement-to-Acquire-OpenZeppelin), 17. 9. 2026.; uvjeti nisu objavljeni)
- **OpenZeppelin Continuous Security Program**, pretplatnički model s AI auditorom i nadzorom nakon deploya. Pokrenut 11. 5. 2026., cijena nije javna. ([OpenZeppelin](https://www.openzeppelin.com/news/introducing-continuous-security-program)) Time je potvrđeno da tržište prelazi s jednokratnog audita na pretplatu.
- **Code4rena se gasi** (najava 13. 5. 2026.); Immunefi preuzima klijente bug bountyja. ([The Block](https://www.theblock.co/post/401179), 13. 5. 2026.) Tržište natjecateljskih audita se konsolidira.
- **Sherlock Audit Engine** (AI orkestracija više modela) predstavljen je 18. 8. 2026., a self-serve je od listopada 2026. ([Decrypt](https://decrypt.co/375876/sherlock-unveils-audit-engine-as-ai-security-race-accelerates); [Sherlock](https://sherlock.xyz/post/audit-engine-october-2026-update)). AI audit je postao glavni smjer razvoja industrije.

### 1.6 Regulatorni pokretači

| Propis | Što traži / zašto je bitno | Izvor |
|---|---|---|
| **MiCA**: RTS (EU) 2025/305, čl. 9(2) | U zahtjevu za CASP licencu: opis audita kibernetičke sigurnosti treće strane (ako postoji), penetracijski testovi i, **ako podnositelj koristi ili razvija pametne ugovore, pregled njihovog izvornog koda**. | [Springlex, RTS čl. 9](https://www.springlex.eu/sv/packages/mica/rts-ca-regulation/article-9/), SL L 31. 3. 2025. |
| MiCA: kraj prijelaznog razdoblja | Od **1. 7. 2026.** nijedan CASP bez licence ne smije poslovati u EU, bez produljenja. | [ESMA izjava](https://www.esma.europa.eu/sites/default/files/2026-04/ESMA75-113276571-1679_Statement_on_the_end_of_transitional_periods_under_MiCA.pdf), travanj 2026. |
| **DORA** | Primjenjuje se od 17. 1. 2025. na CASP-ove s MiCA licencom i izdavatelje ART tokena: programi testiranja ICT otpornosti, za odabrane subjekte i TLPT, uz upravljanje rizikom ICT trećih strana. | [CryptoSlate, DORA profil](https://cryptoslate.com/crypto-laws/eu-digital-operational-resilience-act-dora/) |
| **EU Data Act**, čl. 36 | Bitni zahtjevi za pametne ugovore u ugovorima o dijeljenju podataka (robusnost, kontrola pristupa, sigurno prekidanje), uz ocjenu sukladnosti i EU izjavu o sukladnosti. Uredba se općenito primjenjuje od 12. 9. 2025. | [Springlex, Data Act čl. 36](https://www.springlex.eu/en/packages/data-act/data-act-regulation/article-36/) |
| **US GENIUS Act** | Potpisan 18. 7. 2025. OCC je objavio konačno pravilo 21. 10. 2026., koje stupa na snagu **18. 1. 2027.** Traži okvir upravljanja rizicima i pisane politike. **Izričitu obvezu audita pametnih ugovora nismo pronašli**, pa je ovo neizravni pokretač. | [MoFo](https://www.mofo.com/resources/insights/261028-occ-finalizes-rule-implementing), listopad 2026.; [OCC](https://occ.gov/news-issuances/news-releases/2026/nr-occ-2026-9.html) |

---

## 2. Cjenovni benchmarkovi

### 2.1 Ručni audit: cijena po veličini

| Kategorija | Cijena | Trajanje | Izvor |
|---|---|---|---|
| Jednostavan ERC-20 token / NFT | 5.000–20.000 USD (Sherlock); 5.000–15.000 USD (Zealynx) | 2–5 dana | [Sherlock](https://sherlock.xyz/post/smart-contract-audit-pricing-a-market-reference-for-2026), 18. 2. 2026. (ažur. 13. 11. 2026.); [Zealynx](https://www.zealynx.io/research/audit-ops/audit-pricing-2026), 6. 1. 2026. (ažur. 16. 5. 2026.) |
| Srednji DeFi protokol (DEX, lending) | 40.000–100.000 USD (Sherlock); 50.000–100.000 USD (Zealynx) | 3–6 tjedana | isto |
| Složeno (bridge, L1, ZK, multi-chain) | > 150.000 USD; 150.000–500.000+ USD | 2–6 mjeseci | isto |
| Re-audit nakon popravaka | 5.000–20.000 USD po prolazu | n/a | Sherlock, isto |
| Doplate | Hitni termin +20–40 %; Rust/Solana +25–40 %; ZK +80–120 % | n/a | Sherlock, isto |
| Godišnji sigurnosni budžet protokola sa značajnim TVL-om | 150.000–500.000 USD/god. | n/a | Sherlock, isto |

Napomena: oba izvora su prodavači audita, pa su brojke orijentacijske.

### 2.2 Tjedne stope vrhunskih kuća

- **OpenZeppelin → Venus:** 554.400 USD za **24 istraživačka tjedna**, što daje **~23.100 USD po istraživač-tjednu** (prijedlog izglasan 29.–30. 6. 2023.). ([Venus forum](https://community.venus.io/t/openzeppelin-security-partnership-proposal-for-continuous-audits/3629), primarni izvor)
- **Trail of Bits / OpenZeppelin:** ~25.000 USD po inženjer-tjednu (prijedlog Arbitrum DAO-u, 32 inž.-tjedna = 800.000 USD). **Sekundarni izvor**: [Spark](https://www.spark.money/tools/smart-contract-audit-firm-comparison), 2026.
- **Spearbit:** ~32.500–48.000 USD po tjednu tima (sekundarno, isti izvor). **Zealynx** (butik): 6.000 USD po auditor-tjednu.

### 2.3 Čekanje i trajanje

- Vrhunske kuće (OpenZeppelin, Trail of Bits, Spearbit, Cantina, Zellic): **4–12 tjedana** od upita do početka rada. ([Zealynx glossary](https://www.zealynx.io/glossary/audit-timeline), 2026.)
- Traženi ponuđači: 6–8 tjedana; preporuka je javiti se kad je kod 70–80 % gotov. ([Sherlock](https://sherlock.xyz/post/smart-contract-audit-cost))
- "Top-tier firme imaju liste čekanja od 2–3 mjeseca." ([Zealynx](https://www.zealynx.io/research/audit-ops/audit-pricing-2026), 2026.)
- Ukupno: **1–3 mjeseca čekanja + 3–6 tjedana rada** za srednji DeFi. BreachZero isti posao radi u satima.

### 2.4 Natjecateljski auditi (contest)

- Tipični nagradni fondovi su **40.000–100.000 USD** ([Zealynx](https://www.zealynx.io/research/audit-ops/audit-pricing-2026), 2026.). Primjer: Code4rena Jupiter Lend, **107.000 USD** (veljača 2026.) ([GitHub](https://github.com/code-423n4/2026-02-jupiter-lend)). Na jedan scope dolazi 100–500 istraživača ([Sherlock](https://sherlock.xyz/post/smart-contract-audit-pricing-a-market-reference-for-2026)).
- Bug bounty: Immunefi je isplatio > 110 mil. USD kroz više od 400 programa (Sherlock, isto).

### 2.5 AI / automatizirani alati

| Alat | Cijena | Izvor, datum |
|---|---|---|
| Nethermind AuditAgent | Pro **199 USD/mj.** (23.000 kredita), Business **990 USD/mj.** (130.000 kredita), Custom; Full-Depth Scan **0,05 USD po BLoC** (do 20.000 BLoC, do 5 h analize); PR skeniranje u CI-ju min. 2 USD | [docs.auditagent.nethermind.io](https://docs.auditagent.nethermind.io/pricing/subscription-plans), [scan pricing](https://docs.auditagent.nethermind.io/pricing/scan-pricing), preuzeto 25. 11. 2026. |
| Zellic V12 | primjer: **18,40 USD** za ~2.800 linija; 100 USD početnih kredita | [Stablecoin Insider](https://stablecoininsider.org/best-ai-smart-contract-security-tools/), 16. 11. 2026. |
| Octane, Olympix, Sherlock AI, Cantina Apex, Almanax | cijene nisu javne (prodaja ili krediti) | isto |
| Zealynx pretplata (ljudi + AI) | od **1.500 USD/mj.**, min. 3 mjeseca | [Zealynx](https://www.zealynx.io/research/audit-ops/audit-pricing-2026) |
| OpenZeppelin AI Auditor u Continuous Security Programu | cijena nije javna | [OpenZeppelin](https://www.openzeppelin.com/news/introducing-continuous-security-program), 11. 5. 2026. |

### 2.6 Runtime monitoring

| Alat | Cijena | Izvor |
|---|---|---|
| Hypernative (DAO prijedlozi) | stake.link **25.000 USD/god.** (do 45 adresa, 5 lanaca, 3 automatske akcije); Beets 24.000 USD/god.; Parallel 42.500 USD/12 mj. | [stake.link forum](https://talk.stake.link/t/slurp-21-proposal-to-procure-hypernative-services-for-enhanced-security-and-monitoring/162), 15. 7. 2024.; [Goverland: Beets](https://gl.app/dao/beets.eth/proposals/0x53b296c2adee7ff617d13ab78cd7ed99a29bcf4f097432dc168c4c8e1fdeeb3c), [Parallel](https://gl.app/dao/parallel-protocol.eth/proposals/0x06a301423d764b190d7058e26c398688bbd34fa884e449dc9fca430f863c7656) |
| Forta Firewall | fiksna mjesečna naknada, iznos nije objavljen | [The Block](https://www.theblock.co/post/327244/a16z-forta-firewall-smart-contract-exploits), 19. 11. 2024. |
| CertiK Skynet, Hexagate, Cyvers | prilagođene cijene, nisu javne | [QuickNode](https://www.quicknode.com/builders-guide/tools/certik-by-certified-kernel-tech) |
| Tenderly (Monitor, Web3 Actions) | Free plan; timski "Console" po dogovoru | [tenderly.co/pricing](https://tenderly.co/pricing), 25. 11. 2026. |
| Tržišni raspon (procjena prodavača) | kontinuirani monitoring **2.000–10.000 USD/mj.**; retaineri 5.000–30.000 USD/mj. | [Zealynx](https://www.zealynx.io/research/audit-ops/audit-pricing-2026), 2026. |

---

## 3. Prijedlog poslovnog modela za BreachZero

**Pozicioniranje:** BreachZero cijenom i brzinom stoji između AI skenera (10–200 USD po skeniranju, puno lažno pozitivnih nalaza) i ručnog audita (5.000–500.000 USD, tjedni čekanja). Razlikuje se time što **svaki nalaz ima reproducibilan exploit test**, popravak radi AI, petlja se ponavlja dok ne prođu kriteriji prihvaćanja, a monitoring nastavlja nakon deploya.

### 3.1 (a) Single Pass: jednokratni audit, cijena po veličini (nSLOC)

| Paket | Opseg | Cijena | Usporedba |
|---|---|---|---|
| S | ≤ 500 nSLOC (token, vesting, jednostavan vault) | **990 USD** | ručni audit: 5.000–20.000 USD, tj. **5–20× jeftinije** |
| M | ≤ 2.000 nSLOC (tipičan DeFi modul) | **2.900 USD** | ručni audit: 40.000–100.000 USD, tj. **14–34× jeftinije** |
| L | ≤ 6.000 nSLOC | **6.900 USD** | ručni audit: > 150.000 USD |
| XL | > 6.000 nSLOC, više lanaca | od 12.000 USD (po dogovoru) | n/a |

Svaki paket uključuje: izvještaj (PDF/MD), Foundry PoC test za svaki nalaz, patch kao PR i **jedan besplatni ponovni prolaz u 14 dana**. Rezultat je u satima, bez liste čekanja. Prema AI skenerima (AuditAgent 0,05 USD/BLoC, tj. ~100 USD za 2.000 BLoC) cijena je 10–30× viša. To opravdavaju verificirani exploiti bez lažno pozitivnih nalaza, automatski popravak i ponovno testiranje.

### 3.2 (b) Mjesečna pretplata: kontinuirani audit i monitoring

| Tier | Cijena | Sadržaj |
|---|---|---|
| **Starter** | **490 USD/mj.** (godišnje 390 USD/mj.) | 1 repozitorij do 2.000 nSLOC; skeniranje svakog PR-a (diff); 1 puni Single Pass mjesečno; monitoring do 5 ugovora na 1 lancu; upozorenja na Slack, Telegram i e-mail |
| **Pro** | **1.990 USD/mj.** (godišnje 1.590 USD/mj.) | do 5 repozitorija i 10.000 nSLOC; puni prolaz na svaki release (fair use 6/mj.); monitoring do 50 ugovora na 5 lanaca; automatska reakcija (pauza preko guardiana / Safe modula); izvještaj spreman za vanjske auditore i contestove |
| **Enterprise** | **od 6.000 USD/mj.** (~72.000 USD/god.) | neograničeno; VPC/self-hosted; SSO; SLA 24/7; vlastite invarijante; paket dokaza za MiCA/DORA; opcionalni ljudski review preko partnerskih revizorskih kuća |

Opravdanje: Pro (~23.900 USD/god.) košta otprilike koliko **samo monitoring** kod Hypernativea za srednji DAO (24.000–42.500 USD/god.). Uz to uključuje i kontinuirani audit, a ispod je cijene jednog ručnog audita srednjeg DeFi-ja (40.000–100.000 USD) i daleko ispod godišnjih sigurnosnih budžeta (150.000–500.000 USD). Starter je između čistog AI skenera (AuditAgent Pro 199 USD/mj.) i ljudske pretplate (Zealynx od 1.500 USD/mj.).

### 3.3 Jedinična ekonomija (LLM trošak)

Cijene modela (Anthropic, [platform.claude.com/docs/en/about-claude/pricing](https://platform.claude.com/docs/en/about-claude/pricing), preuzeto 25. 11. 2026.):
- Claude Opus 5.5: 4 USD / 20 USD za 1M ulaznih / izlaznih tokena; cache read 0,20 USD/MTok.
- Claude Sonnet 5.5: 2 USD / 10 USD; cache read 0,10 USD.
- Batch API: −50 %.

Javne referentne točke troška po ugovoru:
- Anthropic SCONE-bench: **1,22 USD** po pokretanju agenta (GPT-5, jedan pokušaj); 3.476 USD za 2.849 ugovora ([Anthropic](https://www.anthropic.com/research/smart-contracts), 1. 12. 2025.).
- Broj tokena po uspješnom exploitu pao je **70,2 %** kroz četiri generacije modela (isti izvor).
- Maloprodajne cijene AI alata: V12 18,40 USD za ~2.800 linija; AuditAgent 0,05 USD/BLoC.

Naša procjena troška po Single Passu (napad, PoC, popravak i ponovni test, ~3 iteracije, Opus 5.5, 80 % ulaza iz cachea) **[pretpostavka]**:

| Paket | Tokeni (ulaz / izlaz) | LLM trošak | S rezervom ×1,5 | Cijena | Bruto marža |
|---|---|---|---|---|---|
| S | 3M / 0,25M | ~8 USD | ~12 USD | 990 USD | ~98 % |
| M | 12M / 1M | ~32 USD | ~50 USD | 2.900 USD | ~98 % |
| L | 40M / 3M | ~98 USD | ~150 USD | 6.900 USD | ~97 % |

Sandbox (Anvil/Foundry kontejner, nekoliko sati) košta manje od 1 USD po prolazu; za referencu, Anthropic Managed Agents naplaćuje 0,08 USD po satu sesije (isti izvor cijena). Raspon troška **5–100 USD po prolazu** za male i srednje ugovore u skladu je s javnim brojkama, a za velike ide do ~150 USD.

Pretplata pri tipičnoj potrošnji **[pretpostavka]**:
- **Starter:** 1 puni prolaz (~50 USD), ~20 PR skeniranja × ~2 USD i infrastruktura za monitoring (RPC/mempool, ~60 USD). Ukupno ~150 USD troška, **bruto marža ~70 %**.
- **Pro:** 2 puna prolaza (100–300 USD), ~60 PR skeniranja (~120 USD) i monitoring (~250 USD). Ukupno 470–670 USD, **bruto marža ~66–76 %**.
- Cilj je **70 % i više**. Trošak tokena pada sa svakom generacijom modela (Opus 5.5 je 4/20 USD naspram 5/25 USD za Opus 5), pa marža s vremenom raste.

### 3.4 TAM / SAM / SOM

- **TAM, ~1–2 mlrd. USD godišnje (2026.):** globalna potrošnja na audit pametnih ugovora prema analitičkim procjenama (0,67–1,8 mlrd. za 2025.; Intel MR 1,02 mlrd. za 2026.), uz rast ~20 % godišnje. Runtime monitoring nije uključen (dodatni potencijal).
- **SAM, ~0,8–1,4 mlrd. USD:** EVM/Solidity dio tržišta. Pretpostavka je da udio potrošnje prati udio EVM lanaca u DeFi TVL-u (~76 %, DeFiLlama). Provjera odozdo: ~4.010 EVM protokola s TVL-om (740 s > 1 mil. USD) i ~52.000 novih verificiranih ugovora mjesečno, uz izdavatelje tokena, RWA i stablecoina te enterprise timove.
- **SOM, ~4,7 mil. USD godišnje na kraju 3. godine** **[pretpostavka]**, odnosno ~0,3–0,6 % SAM-a:
  - 100 Starter × 5.880 USD = 0,59 mil.
  - 80 Pro × 23.880 USD = 1,91 mil.
  - 20 Enterprise × 72.000 USD = 1,44 mil.
  - 300 Single Passova godišnje × ~2.500 USD = 0,75 mil.
  - 200 pretplatnika je ~5 % EVM protokola s TVL-om.

### 3.5 Go-to-market

1. **GitHub App / Action (PLG):** BreachZero komentira svaki PR i blokira merge kod kritičnih nalaza. Besplatni tier za open-source (npr. 1 prolaz mjesečno) kao lijevak prema Starteru.
2. **Ekosustavi i grantovi:**
   - Arbitrum Audit Program subvencionira audite projekata (10 mil. USD budžeta, ~30 mil. ARB kroz 12 mjeseci) ([The Block](https://www.theblock.co/amp/post/364348/arbitrum-foundation-10-million-in-arb-subsidize-security-audits); [forum](https://forum.arbitrum.foundation/t/arbitrum-audit-program/28368)). Cilj: postati odobreni ponuđač.
   - Avalanche već integrira Nethermind AuditAgent u builder hub ([Avalanche](https://build.avax.network/integrations/nethermind-auditagent)), što je presedan za partnerstva s L2 i L1 ekosustavima (Base, Optimism, Polygon).
   - Launchpadovi: oznaka "BreachZero verified" za nove tokene.
3. **Contest platforme i revizorske kuće:**
   - "Pre-contest cleanup": BreachZero uklanja lako uočljive bugove prije contesta, pa nagradni fond od 40.000–100.000 USD ide na teške bugove.
   - White-label za butik revizorske kuće.
   - Tržište se konsolidira (Code4rena se gasi, Immunefi i Sherlock rastu), pa je ovo trenutak za partnerstva.
4. **Usklađenost (EU i SAD):** paket dokaza za MiCA CASP zahtjev (RTS 2025/305 čl. 9: pregled izvornog koda pametnih ugovora) i DORA testiranje; izdavatelji stablecoina u SAD-u prije 18. 1. 2027. (GENIUS Act).
5. **Rejtinzi i osiguranje:** S&P–OpenZeppelin pokazuje da audit ulazi u rejtinge. Ideja **[pretpostavka]**: partnerstva s pokrićem u stilu Nexus Mutuala ili bug bounty platformama, uz popust na premiju za kontinuirani monitoring.

---

## 4. Za pitch

**One-lineri za slajd o tržištu (provjereno):**

1. **"U pametnim ugovorima danas je 284 mlrd. USD u stablecoinima, 67 mlrd. USD u DeFi-ju i 41 mlrd. USD tokenizirane imovine."** (DeFiLlama i rwa.xyz, 25. 11. 2026.)
2. **"Hakeri su 2025. ukrali 3,4 mlrd. USD, a 2026. već 2,68 mlrd. USD samo do kraja rujna."** (Chainalysis, 12/2025; CertiK, 10/2026)
3. **"Samo na četiri najveća EVM lanca svaki mjesec se objavi ~52.000 novih verificiranih ugovora, a vrhunske revizorske kuće imaju 1–3 mjeseca čekanja i naplaćuju ~23.000–25.000 USD po inženjer-tjednu."** (Etherscan-obitelj, sij.–lis. 2026.; Venus–OpenZeppelin prijedlog, 2023.; Zealynx/Sherlock, 2026.)
4. **"Tržište audita pametnih ugovora procjenjuje se na 0,7–1,8 mlrd. USD uz rast ~20 % godišnje, a S&P Global u rujnu 2026. kupuje OpenZeppelin."** (Stratistics MRC 1/2026, Marketintelo 5/2026; S&P Global, 17. 9. 2026.)

**Slajd o poslovnom modelu (odlomak):**

> BreachZero naplaćuje na dva načina. **Single Pass** je jednokratni AI pentest prije deploya i košta od 990 USD za mali ugovor do 6.900 USD za veliki protokol. To je 10–30 puta jeftinije od ručnog audita (5.000–100.000+ USD), gotovo je u satima umjesto nakon mjeseci čekanja, a svaki nalaz ima reproducibilan exploit i gotov popravak. **Pretplata** (Starter 490 USD, Pro 1.990 USD, Enterprise od 6.000 USD mjesečno) pokriva kontinuirani audit svakog PR-a i releasea te nadzor deployanih ugovora u stvarnom vremenu. Pro košta otprilike koliko konkurenti traže samo za monitoring. LLM trošak jednog prolaza je 10–150 USD, što daje bruto maržu od preko 95 % na Single Passu i oko 70 % na pretplati, a trošak modela pada sa svakom generacijom.

---

## 5. Ograde (što nije potvrđeno)

- Analitička izvješća o veličini tržišta međusobno se jako razlikuju (0,67–1,8 mlrd. USD) i dolaze od manje poznatih izdavača s plaćenim pristupom. U pitchu koristiti raspon i reći da je riječ o procjeni.
- Cijene audita najčešće objavljuju sami prodavači audita (Sherlock, Zealynx), a tjedne stope ToB/OZ od 25.000 USD su sekundarne. Primarna je samo Venus–OZ (~23.100 USD/tjedan, 2023.).
- Najnoviji ukupni broj developera (Electric Capital za 2025.) nismo uspjeli potvrditi. Zadnja pouzdana ukupna brojka je 23.613 (2024.).
- Deployani i verificirani ugovori izračunati su iz CSV-ova Etherscan-obitelji (25. 11. 2026.). Deployani uključuju puno klonova i botova; studeni 2026. je nepotpun mjesec.
- Za GENIUS Act nismo našli izričitu obvezu audita pametnih ugovora, a za MiCA je zahtjev dio dokumentacije za licencu (RTS čl. 9), ne samostalna obveza audita.
- Sve cijene BreachZeroa i projekcije troška, marže i SOM-a su **naše pretpostavke**, ne tržišni podaci.
