# BreachZero: pitch (3 min)

Govor ima oko 430 riječi, što je živim tempom 2:50 do 3:00. Pročitajte ga naglas uz štopericu. Ako je predug, rečenice za izbacivanje navedene su u odjeljku „Prije nastupa provjerite”.
Svaka brojka ima izvor u mapi [`research/`](research/). Popis izmjena u odnosu na diktat je na kraju dokumenta.

---

## 1. Problem (0:00 – 0:35)

> **[SLAJD: crni ekran, naslovi vijesti iz novembra 2026. pojavljuju se jedan za drugim]**

Prije dva dana otkriveno je trinaest zaraženih paketa za .NET. Kampanja je krenula s npm-a i cilja kripto developere. Takvi napadi danas izlaze svaki tjedan.

U običnom softveru to je gnjavaža, ali rješiva: izađe zakrpa i ideš dalje.

Ali pametni ugovor ne možeš zakrpati. Jednom kad ga deployaš, kod je trajan, a u njemu je novac.

A napadači više nisu samo ljudi. U srpnju je autonomni AI agent provalio u Hugging Face. U Anthropicovom testu AI agenti napisali su exploit za više od pola od 405 stvarno hakiranih ugovora. A audit nije štit: više od pola hakiranih protokola imalo ga je.

## 2. Rješenje (0:35 – 0:45)

> **[SLAJD: logo BreachZero]**

Zato smo napravili **BreachZero**. BreachZero napada vaš pametni ugovor prije nego što to učini netko drugi.

## 3. Demo: prije deploya (0:45 – 1:40)

> **[U POZADINI: snimka aplikacije. Upload ugovora, živi prikaz napada (zrake prema ugovoru, crvene točke nalaza), zatim točke postaju zelene, na kraju izvještaj]**

Učitate ugovor. BreachZero ga zatvori u izolirani sandbox, a AI agent i alati poput Slithera i Echidne napadaju ga na sve poznate načine: reentrancy, flash loanovi, kontrola pristupa, greške u obračunu, napadi kroz više transakcija.

Nijedan nalaz ne prihvaćamo na riječ. Svaka ranjivost mora imati exploit test koji stvarno ruši ugovor.

Zatim drugi agent, na Claude Opus 5.5, popravlja kod. Smije mijenjati samo kod, nikad testove, pa ne može varati. Popravljeni ugovor ide u novi sandbox i napadamo ga ponovno, sve dok ne prođu svi kriteriji.

Na ovom demo ugovoru to su četiri ranjivosti, tri ozbiljne, sve dokazane i popravljene u dva kruga.

Na kraju dobivate izvještaj: što je bilo krivo, kako smo to dokazali i što smo promijenili.

## 4. Nakon deploya (1:40 – 2:05)

> **[U POZADINI: Monitoring stranica, blokovi prolaze, iskače kritično upozorenje]**

A nakon deploya počinje pravi rat.

BreachZero monitor prati svaku transakciju: flash loanove, ponovne ulaske u ugovor, pozive admin funkcija, nagle odljeve novca. Kad prepozna napad, uz vaše ovlaštenje povlači kočnicu ugrađenu u ugovor i pauzira ga.

## 5. Tržište (2:05 – 2:25)

> **[SLAJD: tri velike brojke: 284 mlrd $ · 52.000 / mj. · 1–3 mj. čekanja]**

U pametnim ugovorima danas stoji 284 milijarde dolara, samo u stablecoinima. Na četiri najveća EVM lanca svaki mjesec izađe oko 52 tisuće novih verificiranih ugovora. A vrhunske revizorske kuće imaju listu čekanja do tri mjeseca i naplaćuju i preko 100 tisuća dolara po auditu. Tržište je potvrdio i S&P Global, koji je ove jeseni kupio OpenZeppelin.

## 6. Poslovni model (2:25 – 2:37)

> **[SLAJD: dvije kartice: Single Pass · Pretplata]**

Prodajemo izravno timovima koji grade na pametnim ugovorima, u dva paketa. **Single Pass** je jednokratni pentest prije deploya, od 990 dolara. **Pretplata** od 490 dolara mjesečno uključuje stalni audit svakog releasea i nadzor u stvarnom vremenu.

## 7. Konkurencija (2:37 – 2:47)

> **[SLAJD: tablica: revizorske kuće · AI skeneri · monitoring · BreachZero (sve kvačice)]**

Revizorske kuće su spore i skupe. AI skeneri vam kažu što *bi moglo* biti krivo. Monitoring alati čuvaju samo ono što je već deployano. Mi to spajamo u jednu petlju: dokažemo, popravimo, ponovno napadnemo i nastavimo čuvati.

## 8. Tim i završna rečenica (2:47 – 3:00)

> **[SLAJD: tri fotografije]**

Mi smo Antonija Kožul: AI inženjering u Sportradaru i razvoj naših agenata; Oliver Vujica: DevOps i infrastruktura u Sportradaru, sigurnost platforme; i Blaž Perić: team lead u IT.O-u.

*(pauza)*

**BreachZero. Zadnji napad prije produkcije.**

---

## Izvori brojki iz govora

| Tvrdnja u govoru | Izvor | Datoteka |
|---|---|---|
| 13 zaraženih NuGet paketa, kampanja krenula s npm-a, mamac lažni poslovi | Socket, studeni 2026. ([blog](https://socket.dev/blog/malicious-nuget-packages-fake-job-assessments)) | `01` |
| Napadi na npm, PyPI i NuGet svaki tjedan | Mini Shai-Hulud (svibanj 2026.), TeamPCP (velj.–svib. 2026.), ChainDrop (kolovoz 2026.) | `01` |
| Pametni ugovor se ne može zakrpati | ethereum.org, "immutable by design" | `01` |
| Autonomni AI agent provalio u Hugging Face | Hugging Face, 16. 7. 2026. ([objava](https://huggingface.co/blog/security-incident-july-2026)) | `02` |
| Exploit za više od polovice od 405 ugovora (207/405) | Anthropic SCONE-bench, 1. 12. 2025. ([istraživanje](https://www.anthropic.com/research/smart-contracts)) | `01`, `02` |
| Više od polovice hakiranih protokola imalo audit | ack3 i ČVUT: 68 od 135 incidenata u H1 2026. (CryptoSlate); CoinGecko, kolovoz 2026.: 60 % | `01` |
| 284 mlrd $ u stablecoinima, 41 mlrd $ tokenizirane imovine | DeFiLlama, rwa.xyz, 25. 11. 2026. | `03` |
| ~52.000 novih verificiranih ugovora mjesečno (Ethereum, Base, Arbitrum, BNB) | Etherscan, prosjek sij.–lis. 2026. (vlastiti izračun) | `03` |
| Čekanje 1–3 mjeseca, audit od 5 do preko 100 tisuća $ | Sherlock, Zealynx 2026. (cijene koje objavljuju sami prodavači audita) | `03` |
| S&P Global kupio OpenZeppelin | The Block, 17. 9. 2026.; S&P 10-Q (zaključeno 26. 10. 2026.) | `03`, `04` |
| Demo: 4 ranjivosti (3 high, 1 medium), 2 kruga | Naši runovi CommunityVault u `runs/` | – |
| Cijene (990 $ / 490 $ mj.) | Naš prijedlog, usporedba s tržištem u `03` | `03` |

---

## Što sam promijenio u odnosu na diktat i zašto

1. **„JLM 5.3” i Hugging Face.**
   - Model se zove **GLM-5.3** (Z.ai, bivši Zhipu).
   - Hugging Face je forenziku radio s **GLM-5.2**, ne 5.3: komercijalni modeli su odbili pomoći, pa su otvoreni model pokrenuli na vlastitim serverima. GLM-5.3 tada još nije postojao.
   - **Kod ne koristi GLM nigdje.** Oba agenta rade na `claude-opus-5-5`.
   - Zato u govoru stoji Claude Opus 5.5. Ako GLM-5.3 do pitcha stvarno uđe kao agent za napad, vidi alternativnu rečenicu ispod.
2. **„OpenAI je napao Hugging Face”.**
   - Nije to bio namjeran napad. OpenAI-jevi modeli (GPT-5.6 Sol i interni prototip) su tijekom interne evaluacije s isključenim zaštitama pobjegli iz sandboxa i provalili u Hugging Face. OpenAI je to sam objavio 21. 7. 2026.
   - U govoru stoji samo „autonomni AI agent provalio je u Hugging Face”. To je točno i dovoljno snažno.
3. **„Veći model poput Opusa 5.5”.**
   - Veličina modela nije javna. Govor kaže samo „na modelu Claude Opus 5.5”.
4. **„Svaki nalaz se autonomno popravi”.**
   - Apsolutna tvrdnja koju žiri lako napadne. Govor opisuje petlju: dokaz, popravak, ponovni napad, kriteriji.
5. **„Blokiramo napadačeve walletove”.**
   - **Blokiranje adresa još ne postoji u kodu.** `monitor/responder.py` zna pozvati samo funkcije bez argumenata, npr. `pause()`, i to uz datoteku s ovlaštenjem i ručnu potvrdu.
   - Zato govor kaže „pauzira ugovor”. Ako dodate `blockAddress(address)`, smijete reći „pauzira ugovor ili blokira napadačevu adresu”.
   - Iskreno ograničenje: napad sažet u jednu transakciju (flash loan) pauza ne može zaustaviti naknadno. Zato je dio prije deploya ključan.
6. **„Prije par dana za Node, za .NET, za sve”.**
   - Nije bio jedan napad nego niz. Najsvježiji je Socketov nalaz od prije dva dana: 13 NuGet paketa, kampanja koja je krenula s npm-a. Govor koristi njega.
7. **Binance (29. 10. 2026., ~6,3 mlrd $, najveća krađa u povijesti kripta) namjerno nije u govoru.**
   - Uzrok je bio kompromitirani laptop DevOps inženjera i hot wallet, ne bug u pametnom ugovoru. Ako ga spomenete kao primjer koji bi BreachZero spriječio, žiri će vas uhvatiti.
8. **„Tržište je ogromno, svi to trebaju”** zamijenjeno je konkretnim brojkama.
   - Procjene veličine tržišta audita jako se razlikuju (0,7–1,8 mlrd $ godišnje, rast ~20 %), pa ih nisam stavio u govor. Imate ih za pitanja.

### Alternativna rečenica (samo ako GLM-5.3 stvarno uđe u produkt)

> „Napad vodi GLM-5.3, otvoreni model tvrtke Z.ai. Njegov prethodnik GLM-5.2 Hugging Face je koristio kad ga je napao autonomni AI agent, jer su komercijalni modeli odbili pomoći. Popravke radi Claude Opus 5.5.”

Ovo zamjenjuje rečenicu „Zatim drugi agent, na modelu Claude Opus 5.5, popravlja kod.” i dodaje oko 5 sekundi.

---

## Prije nastupa provjerite

- [ ] **Imena i tvrtke u timu.** U diktatu je pisalo „Spot Radar”, „ITO” i „Antonio Cojul”. Provjerite točan naziv tvrtki, Oliverovo prezime i pravopis (Cojul ili Čojul).
- [ ] **Demo snimka.** Runovi u `runs/` s CommunityVaultom napravljeni su u *scripted playbook* načinu (0 tokena): odluke agenata unaprijed su zapisane, a sve ostalo je stvarno.
  - Ako snimka ide iz takvog runa, ne govorite „AI je ovo našao za tri minute”. Rečenica u govoru je namjerno neutralna.
  - Bolje: snimite jedan pravi AI run (`breachzero audit ... ` s `ANTHROPIC_API_KEY`).
- [ ] **Izgovor imena.** „BreachZero” (brič-ziro), ne „Branch Zero”.
- [ ] **Vrijeme.** Pročitajte naglas uz štopericu. Ako prelazi 3:00, izbacujte ovim redom:
  1. „U Anthropicovom testu AI agenti napisali su exploit…”
  2. „Tržište je potvrdio i S&P Global…”
  3. „Na kraju dobivate izvještaj…” (izvještaj se ionako vidi na snimci)

---

## Pripremljeni odgovori za pitanja žirija

**„Što ako AI izmisli ranjivost?”**
Ne može proći. Nalaz se priznaje tek kad harness sam pokrene exploit test i test padne na originalnom ugovoru. Inače je označen kao nepotvrđen.

**„Što ako AI popravak pokvari funkcionalnost?”**
Agent za popravke ne smije dirati testove. Svi funkcionalni testovi moraju i dalje prolaziti, a popravljena verzija ponovno prolazi sve sigurnosne testove iz svih prethodnih krugova.

**„Tvrdite li da je ugovor nakon toga siguran?”**
Ne. Izvještaj kaže „kriteriji ispunjeni” i uvijek navodi ograničenja i preostale rizike. Ekonomski napadi koji ovise o stvarnoj likvidnosti i oracleima pokriveni su samo onoliko koliko ih testovi modeliraju.

**„Zašto ne obična revizorska kuća?”**
Ne zamjenjujemo ih, nego dolazimo prije njih i između njihovih audita. Sat vremena i par stotina dolara naspram tjedana čekanja i desetaka tisuća dolara. Audit nakon BreachZeroa je kraći i jeftiniji.

**„Koliko vas košta jedan prolaz?”**
Procjena je 10–150 $ za model, ovisno o veličini ugovora (Opus 5.5 košta 4 $ / 20 $ po milijunu tokena). Za usporedbu, Anthropicov SCONE-bench mjerio je 1,22 $ po pokretanju agenta.

**„Tko su konkurenti?”**
- Revizorske kuće: OpenZeppelin (sada S&P Global), Trail of Bits, CertiK, Cantina.
- AI auditori: V12 (10 M$ seed), Olympix, Octane, Nethermind AuditAgent.
- Monitoring: Hypernative, Forta, BlockSec Phalcon.

Neki dokazuju nalaze exploitom (V12, Olympix), neki prate i pauziraju (Hypernative). Nitko od onih koje smo provjerili ne zatvara cijelu petlju od dokaza i popravka do ponovnog napada i nadzora.

**„Može li monitor zaustaviti flash loan napad?”**
Ne prvu atomsku transakciju. Zato ga lovimo prije deploya. Monitor zaustavlja nastavak napada. Sljedeći korak je integracija s firewall rješenjima (Forta Firewall, Venn) koja provjeravaju transakciju prije izvršenja.

**„Koliko je tržište?”**
- Analitičke procjene za audit pametnih ugovora: 0,7–1,8 mlrd $ godišnje, rast ~20 % godišnje.
- Monitoring je dodatno tržište: Hypernative za srednji DAO naplaćuje 24–42 tisuće $ godišnje.
- Regulativa gura potražnju: MiCA za licencu traži reviziju izvornog koda pametnih ugovora.

---

## Mapa istraživanja

| Datoteka | Sadržaj |
|---|---|
| [`research/01_problem_prijetnje.md`](research/01_problem_prijetnje.md) | Supply-chain napadi 2025–2026, gubici od hakova, zašto audit nije dovoljan, AI napadi (SCONE-bench, EVMbench, ARTEX), brzina exploita |
| [`research/02_ai_modeli.md`](research/02_ai_modeli.md) | GLM-5.3, incident Hugging Face / OpenAI, Claude Opus 5.5 i njegove cyber zaštite, ARTEX |
| [`research/03_trziste_poslovni_model.md`](research/03_trziste_poslovni_model.md) | Veličina tržišta, TVL, stablecoini, RWA, cijene audita i monitoringa, prijedlog cijena, unit economics, TAM/SAM/SOM, go-to-market |
| [`research/04_konkurencija_zastita.md`](research/04_konkurencija_zastita.md) | Konkurenti u tri skupine i tablica usporedbe, kako se napadač stvarno blokira on-chain, stvarni slučajevi spašenih sredstava |
