# BreachZero: community audit, taskovi

## Što se mijenja

Do sada je BreachZero alat koji tim sam pokrene na svom ugovoru. Novi slučaj: audit pametnog ugovora može platiti vlasnik projekta sam ili ga može financirati zajednica. Novac stoji u našem pametnom ugovoru (escrow), audit se pokreće kad je cilj skupljen, a popravak stiže vlasniku kao pull request na GitHubu.

Cijeli tok, od prvog klika do kraja:

1. Korisnik dođe na javnu landing stranicu i kroz wizard doda ugovor (GitHub repo, Solidity datoteke ili adresa ugovora).
2. Odabere: **platim cijeli audit sam** ili **pokrenem community prikupljanje**.
3. Za prikupljanje dobije javnu stranicu kampanje koju dijeli linkom ili ugrađuje na svoju stranicu.
4. Ljudi spoje novčanik i doniraju; svaka donacija je transakcija na naš ugovor i pojavi se na popisu donatora.
5. Kad je cilj skupljen, backend pokreće postojeći audit pipeline na kodu povučenom s GitHuba.
6. GitHub agent otvara pull request s popravkom i regresijskim testovima, ugovor isplaćuje BreachZero, a izvještaj se objavljuje kad je sigurno.

Za demo sve radi na lokalnom Anvilu (s premotavanjem vremena), a isti ugovori su deployani na Base Sepolia da se vidi da je stvarno na javnom testnetu. Pravi novac se ne koristi. Podloga za odluke je u `research_notes/ZK dokaz ranjivosti i community financiranje/`.

---

## T1. Landing stranica i onboarding wizard

**Cilj.** Javna stranica proizvoda s koje posjetitelj u par koraka doda svoj ugovor i krene u testiranje. Danas aplikacija odmah otvara interni dashboard (`/`); landing to postaje prvi dojam proizvoda.

**Što korisnik vidi.**
- Landing: što BreachZero radi u jednoj rečenici, jak vizual (ugovor u sandboxu pod napadom, isti motiv kao živi prikaz audita), kako radi u tri koraka, cijene (Single Pass 990 $, Pretplata 490 $/mj.) i glavni gumb „Testiraj svoj ugovor”.
- Wizard u 3–4 koraka:
  1. **Izvor koda:** spoji GitHub repo (preporučeno), učitaj `.sol` datoteke ili upiši adresu deployanog ugovora.
  2. **Pregled:** koje smo ugovore i testove pronašli, mreža i je li ugovor već deployan (to određuje koliko strogo skrivamo nalaze, vidi T4).
  3. **Plaćanje:** „Platim cijeli audit” ili „Pokreni community prikupljanje” (cilj, rok, naslov, kratki opis, slika projekta).
  4. **Potvrda:** za plaćanje sam ide izravno u audit; za kampanju dobije link na stranicu kampanje i kod za ugradnju (T5).

**Opseg.**
- Nove rute: `/` postaje landing, dashboard se seli pod `/app` (ili obrnuto, dogovoriti); `/start` za wizard.
- Wizard koristi postojeći upload iz `NewAudit.tsx` za opciju datoteka; GitHub opcija koristi T6.
- Stanje wizarda se čuva dok se korisnik ne prijavi novčanikom (T3), pa se ne gubi na refreshu.

**Gotovo kada.** Posjetitelj s landinga, bez ikakvog objašnjenja, dođe do pokrenutog audita ili do linka na svoju kampanju. Radi na mobitelu.

**Ovisi o.** T3 za prijavu i plaćanje, T6 za GitHub izvor. Dizajn i landing mogu krenuti odmah.

---

## T2. Pametni ugovor za financiranje audita (escrow)

**Cilj.** Jedan ugovor koji definira cijela pravila novca: tko može uplatiti, kada je kampanja financirana, kada se novac isplaćuje BreachZero i kada se vraća donatorima. Ovo je temelj za T3, T4 i T7, pa sučelje (funkcije i eventi) treba dogovoriti prvog dana.

**Pravila (stanja kampanje).**
- `Open` → skuplja donacije do cilja ili roka.
- `Funded` → cilj dosegnut; uplata cijelog iznosa od jedne osobe („platim sam”) odmah prebacuje kampanju ovdje.
- `AuditRunning` → backend je preuzeo kampanju i pokrenuo audit.
- `Completed` → audit završen, na lanac je zapisan hash izvještaja (dokaz da je posao napravljen, bez otkrivanja nalaza), BreachZero se isplaćuje.
- `Failed` → rok prošao, cilj nije dosegnut; svaki donator sam povlači svoj povrat.

**Opseg.**
- Funkcije: `createCampaign(goal, deadline, metadataURI)`, `donate(campaignId, amount, message)`, `startAudit`, `completeAudit(campaignId, reportHash)`, `claimRefund(campaignId)`, `reveal(campaignId, reportURI)` nakon roka embarga.
- Valuta: USDC (cilj i cijene ostaju stabilni u dolarima). Minimalna donacija npr. 1 USDC protiv spama.
- Eventi za svaki korak (`CampaignCreated`, `Donated`, `Funded`, `AuditStarted`, `AuditCompleted`, `Refunded`, `Revealed`); popis donatora i animacije na frontendu čitaju se iz njih.
- Povrati su „pull” (svaki donator povlači sam), nikad petlja po svim donatorima.
- `startAudit`/`completeAudit` smije zvati samo BreachZero backend ključ. To je centralizirani verifikator i to iskreno kažemo; ZK dokaz i više verifikatora su roadmap.
- Foundry testovi za sva stanja i rubne slučajeve, deploy skripta za Anvil i Base Sepolia, verifikacija na exploreru. Naravno, ugovor provučemo i kroz sam BreachZero.

**Gotovo kada.** Testovi prolaze, ugovor je na Anvilu i Base Sepolia, a cijeli tok (kreiraj → doniraj → financirano → audit → završeno, te neuspjeh → povrat) može se odvrtjeti skriptom.

**Ovisi o.** Ničemu. Kreće prvi.

---

## T3. Prijava novčanikom i plaćanje

**Cilj.** Korisnik se prijavljuje novčanikom (adresa je identitet, nema lozinki) i može platiti audit ili donirati u par klikova.

**Opseg.**
- Frontend: RainbowKit 2.2 + wagmi v2 + viem (ne wagmi v3, RainbowKit ga ne podržava).
- Backend: Sign-In with Ethereum (`/api/auth/nonce`, `/api/auth/verify`), provjera potpisa sa siwe-py, sesija u HttpOnly cookieju, tablice `users` i `nonces` u postojećoj bazi.
- Plaćanje: USDC `approve` + `donate` (dvije transakcije, jasno prikazano korisniku kao koraci). Gasless plaćanje preko paymastera samo ako ostane vremena.
- Za demo: testni USDC i ETH s faucet-a, unaprijed napunjeni demo računi na Anvilu.

**Gotovo kada.** Korisnik spoji novčanik, potpiše prijavu, uplati i vidi potvrđenu transakciju; backend zna tko je prijavljen.

**Ovisi o.** T2 za adresu i ABI ugovora.

---

## T4. Stranica kampanje (community prikupljanje)

**Cilj.** Javna stranica jedne kampanje koja izgleda moćno, jasno kaže što zajednica financira i čini doniranje nagrađujućim iskustvom. Ovo je stranica koja se dijeli, pa mora sama prodati ideju.

**Što korisnik vidi.**
- **Hero:** ime i logo projekta, vizual ugovora zatvorenog u sandbox (postojeći Shield motiv), prsten napretka koji se puni kako novac dolazi, iznos „skupljeno X od Y USDC”, broj donatora i preostalo vrijeme.
- **Što se financira:** što audit radi (AI agent napada ugovor, svaki nalaz dokazan testom, popravak kao PR), u tri kratke kartice.
- **Doniranje:** odabir iznosa (brzi gumbi + vlastiti iznos), opcionalna poruka, gumb „Doniraj”.
- **Animacija plaćanja:** dok se potpisuje i čeka potvrda, novčić ili zraka putuje prema štitu; kad je transakcija potvrđena, prsten skoči na novi postotak, štit zasvijetli, a donator se pojavi na vrhu popisa s istaknutim retkom. Kratko, na brendu, s linkom na transakciju. Jasna stanja i za grešku i odbijen potpis.
- **Popis donatora:** svi koji su donirali, iz `Donated` eventa na lancu (provjerljivo). ENS ime ili skraćena adresa, iznos, poruka, vrijeme. Sortiranje po najnovijima i po iznosu. Nove donacije stižu uživo.
- **Status audita:** kad je kampanja financirana, stranica prelazi u prikaz napretka: financirano → audit u tijeku → audit završen → popravak predan vlasniku → izvještaj objavljen.

**Važno pravilo: stranica ne smije pomoći napadaču.** Javna objava „u ugovoru X postoji kritična ranjivost” napadaču (i AI agentu) uklanja najskuplji dio posla, a pravi napadi dolaze 3–5 dana nakon takve objave. Zato:
- Dok popravak nije deployan, stranica izgleda isto bez obzira je li audit našao 0 ili 10 ranjivosti: samo „audit završen” i hash izvještaja.
- Broj i opis nalaza postaju javni tek nakon popravka (ili nakon roka embarga za kod koji još nije deployan).
- Detaljan izvještaj vidi samo verificirani vlasnik (T6).

**Opseg.** Ruta `/c/:campaignId`, backend endpointi za kampanju i donatore (T7), uživo osvježavanje preko postojećeg SSE mehanizma ili praćenjem eventa.

**Gotovo kada.** Netko tko nikad nije čuo za BreachZero otvori link, za 10 sekundi razumije što financira, donira i osjeti da je nešto napravio. Na demo kampanji je vidljiv popis donatora i cijeli prijelaz do „audit završen”.

**Ovisi o.** T2, T3. Dizajn i animacija mogu krenuti odmah s lažnim podacima.

---

## T5. Ugradnja i dijeljenje kampanje

**Cilj.** Projekt može staviti kampanju kod sebe (web stranica, README, Discord, X) i tako dovesti svoju zajednicu.

**Opseg.**
- **Widget za ugradnju:** kompaktna kartica (napredak, broj donatora, gumb „Doniraj”) na ruti `/embed/c/:campaignId`, s gumbom „Kopiraj kod” koji daje gotov `<iframe>`. Samo ta ruta smije se prikazivati u tuđem iframeu (podesiti zaglavlja u nginxu i FastAPI-ju).
- **Link za dijeljenje** s pregledom (Open Graph slika s nazivom projekta i postotkom) da lijepo izgleda na X-u, Discordu i Slacku.
- **Badge za README:** SVG endpoint, npr. `/api/campaigns/:id/badge.svg` („audit funded 62%”, kasnije „audited by BreachZero”).

**Gotovo kada.** Widget radi ugrađen na običnu HTML stranicu na drugoj domeni, link ima pregled, badge se prikazuje u GitHub README-u.

**Ovisi o.** T4.

---

## T6. GitHub agent: povlačenje koda i pull request s popravkom

**Cilj.** Umjesto ručnog uploada, BreachZero povuče kod s GitHuba, odradi audit i vrati popravak kao pull request, tako da ga vlasnik pregleda i mergea kao bilo koji drugi PR.

**Opseg.**
- **GitHub App** (ne osobni token) koju vlasnik instalira na repo. Instalacija s pravom pisanja je ujedno i dokaz da je korisnik stvarno vlasnik: kampanju za javni repo može pokrenuti bilo tko, ali PR i detaljni izvještaj dobiva samo onaj tko je instalirao App.
- **Povlačenje:** klon repoa na točno određeni commit, prepoznavanje Foundry ili Hardhat projekta, pronalazak ugovora i postojećih testova, priprema workspacea za postojeći pipeline.
- **Vraćanje:** nakon audita nova grana `breachzero/fix-<run>`, commit s popravkom u `src/` i regresijskim testovima, PR s opisom: što je popravljeno, kako je dokazano, link na izvještaj.
- **Oprez kod živih ugovora:** PR u javnom repou otkriva bug svakome tko čita diff. Za ugovore koji su već deployani popravak ide u privatni fork preko GitHub Security Advisory, a ne u javni PR. Za kod koji još nije deployan normalan PR je u redu.
- **Kasnije (Pretplata):** webhook na push ili PR pokreće audit svakog releasea automatski.

**Gotovo kada.** Na demo repou: instaliraj App → BreachZero povuče kod → audit → otvoren PR s popravkom i testovima koji prolaze u CI-ju.

**Ovisi o.** Postojeći audit pipeline. Može se raditi paralelno sa svim ostalim.

---

## T7. Backend za kampanje i veza s ugovorom

**Cilj.** Ljepilo između ugovora, stranica i audit pipelinea: backend zna sve kampanje, prati lanac i u pravom trenutku pokreće audit i zapisuje rezultat.

**Opseg.**
- Tablice `campaigns` i `donations` (kopija eventa s lanca radi brzine; istina je uvijek na lancu).
- Slušanje eventa ugovora (web3.py): na `Funded` pokreni audit (s kodom iz T6 ili uploadom), pozovi `startAudit`; kad audit završi, pozovi `completeAudit` s hashom izvještaja.
- API za frontend: kreiranje kampanje, detalji kampanje, popis donatora, status audita, stream novih donacija.
- Kontrole za demo na Anvilu: „premotaj 7 dana” (`evm_increaseTime`) za demonstraciju roka i objave izvještaja, te unaprijed spremljeno stanje lanca (`anvil --state demo.json`) s napunjenom kampanjom.

**Gotovo kada.** Donacija koja dosegne cilj sama pokrene audit, a kraj audita sam zapiše rezultat na lanac i promijeni stranicu kampanje, bez ičijeg ručnog klikanja.

**Ovisi o.** T2, T6.

---

## Redoslijed

1. **Odmah i paralelno:** T2 (ugovor i dogovoreno sučelje), dizajn T1 i T4 s lažnim podacima, T6.
2. **Zatim:** T3 (prijava i plaćanje), pa spajanje T1 i T4 na pravi ugovor.
3. **Na kraju:** T7 spaja sve u jedan tok, T5, deploy na Base Sepolia, snimka demo videa kao rezerva.

## Ne radimo sada (roadmap za pitch)

- ZK dokaz ranjivosti (dokazati da bug postoji bez otkrivanja). Prototipovi postoje samo za trivijalne slučajeve, za hackathon je prevelik.
- Rješavanje sporova, DAO i više verifikatora umjesto jednog backend ključa.
- Gasless donacije preko paymastera, plaćanje karticom.
- Soulbound bedževi za donatore, ponavljajuće mjesečne donacije.

## Otvorena pitanja

1. **Valuta i mreža:** USDC na Base Sepolia (prijedlog) ili ETH?
2. **Kampanja ne skupi cilj do roka:** povrat svima (prijedlog) ili audit s onim što je skupljeno?
3. **Tko smije pokrenuti kampanju:** bilo tko za bilo koji javni repo (jača community priča, ali rezultati idu samo vlasniku) ili samo vlasnik?
4. **Ruta:** landing na `/` i dashboard pod `/app`, ili zasebna domena za landing?
