# Dokaz plaća BreachZero tek nakon popravka

Istraživanje: 28. 11. 2026. Sinteza pet bilješki iz `research_notes/ZK dokaz ranjivosti i community financiranje/`. Kontekst o BreachZero kodu dolazi iz čitanja repozitorija, ne iz bilješki.
Oznake: **[zaključak]** = naš zaključak iz dokaza, izvor to ne kaže izravno; **[procjena]** = procijenjena brojka; **[pretpostavka]** = predloženi parametar dizajna; **[sekundarno]** = samo sekundarni izvor; **[≤2025]** = podatak iz 2025. ili ranije, mogao je zastarjeti.

Web3 sloj za community audite je izvediv i, koliko su bilješke mogle utvrditi, nitko ga još nije složio u cjelinu, ali ne smije raditi onako kako je zamišljen. Javni izvještaj sa severityjem, kratkim opisom i ZK proofom za kod koji još nije popravljen napadaču daje upravo najskuplji dio posla: informaciju da bug postoji i gdje je. U Anthropicovom istraživanju AI agent je pri slijepom skeniranju trošio prosječno **1,22 USD po pokretanju, ali 1.738 USD po pronađenom ranjivom ugovoru**, a stvarni napadač je isti bug iskoristio **četiri dana** nakon što ga je agent našao ([Anthropic](https://www.anthropic.com/research/smart-contracts)). Zahtjev da nitko ne smije iskoristiti izvještaj može se zato ispuniti samo razdvajanjem u vremenu. Dok kod nije popravljen, javno izlaze samo artefakti istog oblika za čist i za ranjiv audit (commitment izvještaja, potvrda završetka, datum objave). Severity po bugu, opis i proof izlaze tek nakon popravka na svim deploymentima. ZK proof (SP1 6.10 + revm u guestu, Groth16, generiran lokalno) ostaje okidač isplate bonusa, ali dokazuje samo da tajni exploit ruši invariant koji je projekt supotpisao prije audita. Severity se ne može dokazati, a budući da BreachZero sam piše testove, ZK prvenstveno štiti donatore od auditora koji napuhuje nalaze. Ispravna ekonomija je bazna naknada pri isporuci, severity bonus po jedinstvenom root causeu u USDC tierovima nakon popravka i pro-rata povrat ostatka. Za login i registar najbrži je put RainbowKit 2.2 + wagmi 2 + SIWE (siwe-py), uz vlastiti escrow i EAS na Base Sepoliji. Za hackathon to znači jednu potpunu petlju na Anvilu s mock proofom i jedan unaprijed generiran pravi Groth16 proof verificiran na Base Sepoliji.

## 0. Presuda: četiri pretpostavke ne drže, ali dizajn preživljava

Ideja je dobra i nova. Bilješke nisu našle nijedan sustav koji spaja AI audit, community escrow i ZK dokaz exploita. Svih šest EVM prototipova ZK dokaza exploita hackathonski su ili akademski, a dva najpoznatija su arhivirana ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX); [proof-of-exploit/cli](https://github.com/proof-of-exploit/cli)). Najbliži radni dizajni za validaciju bug bountyja (DeadDrop, SealedBounty) koriste TEE, ne ZK ([DeadDrop](https://www.sileiren.com/DeadDrop_preprint.pdf); [SealedBounty](https://github.com/Jds-23/sealedbounty)). Ipak, četiri pretpostavke izvorne ideje ne preživljavaju susret s dokazima, i svaka mijenja dizajn.

**Prvo: javni proof i javni broj nalaza po severityju za živ, neispravljen kod otkrivaju bug.** ZK skriva *kako*, ali ne i *da* ni *gdje*. Statement je javan: kod ili adresa, stanje, invariant (a time i klasa buga), često i duljina izvođenja i vrijeme objave. DeadDrop (IC3) cijeli dizajn gradi oko toga da ne otkrije ni *koji* je ugovor ranjiv, jer već samo saznanje da bug postoji potiče napad prije zakrpe ([DeadDrop](https://www.sileiren.com/DeadDrop_preprint.pdf)). Balancer je 22. 8. 2023. javno objavio da postoji kritičan bug, a 27. 8. je iskorišten za oko 0,9–2,1 mil. USD ([The Block](https://www.theblock.co/post/247665/balancer-vulnerability-exploit)) [≤2025]. Orakul postojanja buga nije samo tekst izvještaja. To su i on-chain verifikacija proofa i iznos isplate koji odgovara tieru [zaključak]. **Zamjena:** prije popravka javno izlaze samo artefakti konstantnog oblika. Proofovi se vežu uz hash koda prije popravka i predaju escrowu tek na datum objave.

**Drugo: samo SP1 Groth16 i PLONK proofovi su zero-knowledge.** Succinct izričito piše da pojedinačni STARK proofovi u SP1 (core, compressed) trenutno nemaju ZK svojstvo ([SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model)). Svaki compressed proof pravog exploita koji završi u logu, na IPFS-u ili u bazi može otkriti informacije o witnessu. RISC Zero receiptovi jesu ZK, ali lokalni Groth16 ne radi na Apple Siliconu, ni kroz Docker ([RISC Zero local proving](https://dev.risczero.com/api/generating-proofs/local-proving)). **Zamjena:** iz sustava izlazi samo Groth16 proof (oko 260 bajtova, oko 270k gasa).

**Treće: proving mreže vide exploit.** Tko generira proof, vidi privatni ulaz. Na Succinct Prover Networku i Boundlessu ulaz dobivaju treći proveri. Boundless privatnost oslanja na kontrolu pristupa ulazu, npr. S3 dozvole ([boundless-market input.rs](https://docs.rs/boundless-market/1.3.3/src/boundless_market/input.rs.html)). Jedina iznimka, SP1 TEE Private Proving, u privatnoj je beti i dostupna samo u Enterprise ponudi ([Succinct Private Proving](https://docs.succinct.xyz/docs/sp1/prover-network/private-proving)). **Zamjena:** pravi exploiti dokazuju se lokalno ili na vlastitom iznajmljenom x86 stroju. Mreža je prihvatljiva samo za demo s poznatim, već ispravljenim bugom.

**Četvrto: BreachZero sam piše testove, pa ZK prvenstveno štiti donatore od auditora koji napuhuje nalaze.** Svi prethodni radovi štite vanjskog istraživača od škrtog projekta. Ovdje je auditor ujedno i claimant. Foundry test koji je napisao prover, s `vm.prank`, `vm.deal`, `vm.store` ili `vm.etch`, može "dokazati" bilo što [zaključak]. Vrijednost proofa zato ne dolazi iz kriptografije, nego iz toga tko je fiksirao predikat. Setup, Invariants i mapu invariant → tier mora supotpisati kontroler projekta *prije* audita. Scenarij mora biti bez cheatcodea, a invariant mora vrijediti prije napada i pasti nakon njega. Severity se ne može dokazati. Može se samo unaprijed dogovoriti mapiranje predikata na tier, po uzoru na Immunefi v2.3 klasifikaciju po utjecaju ([Immunefi v2.3](https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-3/)).

Dizajn iz ranijeg chata uglavnom preživljava, uz sljedeće korekcije:

| Ranija ideja | Presuda | Zamjena |
|---|---|---|
| Javni izvještaj (severity, opis, ZK proof) odmah nakon audita | Ne radi za neispravljen kod | Konstantan oblik do datuma objave; per-bug podaci nakon popravka |
| Isti proof odmah oslobađa isplatu, "10 ETH za critical" | Verifikacija i iznos su orakul postojanja; ETH tierovi su volatilni i mogu premašiti escrow | Bazna naknada pri isporuci (jednaka i za čist audit); bonus na datum objave; tierovi u USDC kao postotak cilja, s capom |
| BountyEscrow sa "ZK lane" (proof ruši unaprijed registrirani invariant, kratki challenge, automatska isplata) | Ispravno, ali prerano | Isto, uz uvjet `block.timestamp ≥ disclosureAt` i Merkle provjeru da je nalaz commitan pri isporuci |
| "Attested lane": oracle potpis + javni 72h challenge + arbitar multisig | Javni challenger ne vidi exploit pa nema što osporiti | Potvrda kontrolera s automatskim odobrenjem po isteku roka + arbitar multisig (obrazac Hatsa i Sherlocka) |
| Setup + Invariants (`inv_k()`) + skriveni Attacker u SP1 guestu s revm-om | Potvrđeno | Dodati `requestId`, `chainId`, `escrow`; `exploitCommitment` mora imati tajni salt |
| Statusi Proven → Revealed → Fixed; `findingsOf(target)` odmah javan | Redoslijed otkriva bug prije popravka | Committed → Acknowledged → Fixed → Proven → Revealed; `findingsOf` vraća samo objavljene nalaze |
| OWNER_CALL / ORACLE_SIG / UNDEPLOYED kao uvjet za listanje | Krivo mjesto kontrole | Bilo tko lista i financira; rezultate dobiva samo verificirani kontroler; audit ne kreće bez njega |
| Snapshot parametara po bountyju, sredstva zaključana do `lockUntil` | Ispravno | Zadržati, uz izlaz: nakon `lockUntil` bilo tko pokreće namirenje i povrate, i bez BreachZera |

Netto učinak: ZK proof ostaje, ali mu se mijenja uloga. Umjesto javnog alarma pri auditu postaje objektivan okidač isplate i jamstvo donatorima na datum objave, kada više ne može nauditi. I tada ima tri stvarne vrijednosti [zaključak]. Prvo, forkovi i kopije ugovora ostaju ranjivi i nakon popravka originala, jer SEAL upozorava da popravak jedne strane otkriva bug svima ostalima ([SEAL VD](https://frameworks.securityalliance.org/vulnerability-disclosure/overview)). Exploit se zato ni na datum objave ne smije objaviti, a ZK omogućuje da escrow plati bez toga. Drugo, isplata ne ovisi o riječi BreachZera ni projekta. Treće, Merkle commitment objavljen pri isporuci dokazuje da je exploit postojao prije popravka, a nije rekonstruiran iz diffa popravka.

## 1. Šest prototipova, nijedan u produkciji: ZK dokazuje predikat, a ne severity

Prethodni rad dijeli se na dvije loze. EVM loza sastoji se od hackathonskih i akademskih prototipova koji dokazuju jednu konkretnu transakciju nad zadanim stanjem. Opća loza dolazi iz DARPA programa SIEVE (2020.–2023.), koji je 2021. prvi put matematički dokazao iskoristivost ranjivog softvera bez otkrivanja exploita ([DARPA](https://www.darpa.mil/news/2021/zero-knowledge-proofs)) [≤2025]. Pomak je jasan: od circuit zkEVM-ova (PSE, 200 GB+ RAM-a, napušteno) prema općim zkVM-ovima s revm-om, koji rade u minutama na laptopu ili GPU-u.

| Projekt | Godina / status | Stack | Što dokazuje, cijena | Izvor |
|---|---|---|---|---|
| zkPoEX (zkoranges, feder.eth), original | ETHDenver, 1. mjesto DeFi; godina nije potvrđena | RISC Zero + SputnikVM | reentrancy; oko 16 GB RAM-a i 4 min na M1 Max | [RISC Zero blog](https://www.risczero.com/blog/zkpoex) (danas 404) |
| zkoranges/zkPoEX, prepisan | arhiviran 17. 2. 2026., 241 zvjezdica | RISC Zero v3.0.4 + revm, Foundry | jedna transakcija iz autentificiranog pre-statea bloka zadovoljava javne asertacije | [GitHub](https://github.com/zkoranges/zkPoEX) |
| proof-of-exploit/cli | arhiviran 20. 9. 2024. | fork PSE zkevm-circuits | CTF `isSolved()`; 200 GB+ RAM-a | [GitHub](https://github.com/proof-of-exploit/cli) |
| zkpoex (ACM SAC '26, Cavaliere i sur.) | v0.1.0, aktivan | RISC Zero 2.3, vlastiti evm-runner | calldata krši vlasnikov `program_spec`; on-chain verifikacija oko 296k gasa; 335 s (2^19 ciklusa) do 892 s (2^21) na 8 vCPU / 32 GiB | [GitHub](https://github.com/ziemen4/zkpoex); [DOI](https://doi.org/10.1145/3748522.3779811) |
| Proof of Exploit (Zemse) | QuillCon 2023 | Halo2 zkEVM, Huff | prijavljeni problemi s nedeterminističkim VK i Anvil traceovima | [Devfolio](https://devfolio.co/projects/proof-of-exploit-9b8d) [≤2025] |
| ProofOfHack | ETHGlobal Paris 2023, nagrada zkBob | nepoznat (stranica 403) | — | [ETHGlobal](https://ethglobal.com/showcase/proofofhack-kssv2) [≤2025] |
| Cheesecloth (Galois) | USENIX Security 2023 | LLVM → MicroRAM → Mac'n'Cheese | Heartbleed: 17 mlrd. gateova, oko 37 h, 460 GB | [arXiv](https://ar5iv.labs.arxiv.org/html/2301.01321) [≤2025] |
| Green i sur., PoPETs 2023 | — | Reverie (MPC-in-the-head) | exploiti za MSP430 binarije; 216 instrukcija/s, 119 KB proofa po instrukciji | [PoPETs](https://petsymposium.org/popets/2023/popets-2023-0036.pdf) [≤2025] |

Svi ti sustavi dokazuju istu vrstu izjave, egzistencijalnu NP izjavu: "znam witness (ulaz, transakcije, bytecode exploita) takav da njegovo izvođenje iz javnog početnog stanja S na javnom kodu C čini javni predikat P istinitim". Sva sigurnost leži u tome tko bira P i S i što je javno. proof-of-exploit/cli uključuje javni `Challenge` ugovor s codehashom kao javnim ulazom, dok skriveni exploit mora prebaciti `isSolved` na true ([proof-of-exploit/cli](https://github.com/proof-of-exploit/cli)). zkoranges zkPoEX kao journal objavljuje chain_id, broj bloka, timestamp, basefee, state_root, `assertions_hash` i `deals_hash`, a bytecode i calldata PoC-a ostaju skriveni ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)). DeadDrop definira bug kao niz transakcija nakon kojeg invariant koji je vrijedio na početku više ne vrijedi. U "Forge modu" uvjet je skup Forge testova koje je napisao *vlasnik*, a valjanost je 1 ako bilo koji test padne ([DeadDrop](https://www.sileiren.com/DeadDrop_preprint.pdf)). To je gotovo identično BreachZerovoj konvenciji regresijskog testa, s jednom presudnom razlikom: u BreachZeru test piše prover.

Obrana od trivijalnih i lažnih proofova u prethodnim radovima ima pet slojeva. Predikat fiksira sponzor, ne prover. PoPETs upozorava da bi u složenim sustavima teret izbora i opravdanja izjave inače pao na istraživača, i to ostavlja kao otvoren problem ([PoPETs](https://petsymposium.org/popets/2023/popets-2023-0036.pdf)). Invariant mora vrijediti na početku, a DeadDrop sve registrirane uvjete stavlja u Merkle stablo ([DeadDrop](https://www.sileiren.com/DeadDrop_preprint.pdf)). Budžet napadača je eksplicitan: zkoranges balance overrideove commita kroz `deals_hash`, uz opciju `no-deals`. PoC se ubacuje samo na praznu adresu, `BLOCKHASH` je zabranjen, a lažni `RISC0_DEV_MODE` receiptovi se odbijaju. Sam autor priznaje da nasljeđuje razlike između revm-a i pravih klijenata i da to "nije formalna verifikacija" ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)). Peti sloj, ispravnost samog proof sustava, također je pretpostavka povjerenja. LambdaClass, 3MI Labs i Aligned objavili su dva buga u SP1 koji su zajedno omogućavali lažne proofove ([LambdaClass](https://blog.lambdaclass.com/responsible-disclosure-of-an-exploit-in-succincts-sp1-zkvm-found-in-partnership-with-3mi-labs-and-aligned-which-arises-from-the-interaction-of-two-distinct-security-vulnerabilities/)). Succinct za aplikacije sa značajnom vrijednošću preporučuje odobrenog provera ([SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model)). Za BreachZero iz toga slijede tri pravila [zaključak]. Setup, Invariants i tier mapa su javni i supotpisani prije audita, a skriveni su samo napadački ugovor i calldata. Skriveni dio izvodi se bez ikakvih cheatcodea, kao obične transakcije iz EOA-a s commitanim budžetom. Predikat se provjerava i prije (mora vrijediti) i poslije (mora pasti).

| Može se dokazati | Ne može se dokazati |
|---|---|
| Tajni exploit iz javnog Setupa, uz javni budžet, ruši invariant k (true prije, false poslije) na kodu s hashom X | Severity kao ljudska procjena; dokaziv je samo unaprijed dogovoren predikat koji je mapiran na tier |
| Prag štete ("gubitak ≥ X") bez otkrivanja točnog iznosa [zaključak] | Univerzalna svojstva: "sredstva su zauvijek zamrznuta", "pogođeni su svi korisnici", "popravak ne postoji". To nisu NP izjave, pa ih jedan witness ne može dokazati |
| Vezanje uz primatelja isplate, zahtjev, lanac i escrow | Da je Setup realističan (to mora potvrditi projekt) |
| Da je exploit postojao pri isporuci (Merkle leaf + `exploitCommitment`) [zaključak] | Da je AI našao sve bugove ili da je ugovor siguran |
| Da isti skriveni exploit pada na kodu A, a ne prolazi na popravljenom kodu B. Taj "proof popravka" nitko prije nije napravio [zaključak] | Bug koji ne krši nijedan registrirani invariant (čista poslovna logika); takav bug ide atestiranom stazom ili kroz amandman invarianta |
| Exploit nad stvarnim stanjem, uz EIP-1186 dokaze u guestu (zkoranges) | Kanoničnost state roota bez provjere blockhasha: `BLOCKHASH` pokriva 256 blokova, EIP-2935 8.191 blok ([EIP-2935](https://eips.ethereum.org/EIPS/eip-2935)) |
| — | Višeblokovni exploiti (TWAP manipulacija, timelockovi): bilješke ne nalaze nijedan izvor koji to radi u ZK |

Ni jedan prethodni ZK projekt ne implementira automatske severity tierove. Hats je severity prepuštao odboru vaulta prema opisima u bounty sekciji ([Angle docs, Hats vault](https://docs.angle.money/resources/bug-bounty)). DeadDrop izbacuje samo bit valjanosti i plaća prvog valjanog podnositelja. zkoranges izričito upozorava da uspješno izvođenje samo po sebi ne dokazuje zlonamjerno ni bounty-relevantno ponašanje ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)). Pošten opis za donatore zato glasi: "ZK dokazuje da BreachZero drži konkretan exploit koji zadovoljava predikat P_k, koji je projekt unaprijed mapirao na tier k". Nije točno reći da ZK dokazuje da je AI-jeva oznaka severityja ispravna [zaključak].

Krađa proofa iz mempoola rješava se standardno. Tornado Cash `recipient`, `relayer` i `fee` drži kao javne signale vezane uz proof, pa promjena primatelja poništava proof ([tornado-core withdraw.circom](https://github.com/tornadocash/tornado-core/blob/master/circuits/withdraw.circom)). U SP1 verifier ionako uzima `sha256(publicValues)` kao javni ulaz Groth16 provjere ([SP1VerifierGroth16 v6.1.0](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/v6.1.0/SP1VerifierGroth16.sol)). Zamka se zato seli u ugovor: escrow mora plaćati `pv.claimant` i ne smije primati primatelja kao zaseban parametar. Za BreachZero, kao jedinog provera, krađa je manji problem od dupliranja (jedan exploit naplaćen kao dva nalaza) i dosluha projekta s auditorom. Dupliranje se rješava jednokratnim `exploitCommitment` nullifierom i spajanjem po root causeu [zaključak].

Za stanje postoje tri pristupa: autentificirano stvarno stanje (zkoranges provjerava EIP-1186 Merkle-Patricia dokaze u guestu), fork bez autentifikacije u proofu i stanje koje dostavlja vlasnik (SAC '26) ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX); [ziemen4/zkpoex](https://github.com/ziemen4/zkpoex)). Za BreachZero je prirodan svjež lokalni deploy, jer su ciljevi open-source repozitoriji koje Foundry `setUp()` ionako deploya. Javno "stanje" je tada samo hash Setupa, hash invarianta i budžet, pa storage dokazi nisu potrebni [zaključak]. Za živ ugovor treba paziti na jednu stvar. Codehash deployanog ugovora s `immutable` varijablama ne mora se poklopiti s lokalnim deployem, pa se identitet koda veže preko Sourcify full matcha na audited commit, ne preko jednakosti codehasha [zaključak].

TEE alternative su jeftinije i mogu izravno pokretati Forge i Anvil. DeadDrop radi u Intel TDX CVM-u uz amortiziranih oko 3 ms po prijavi ([DeadDrop](https://www.sileiren.com/DeadDrop_preprint.pdf)). Cijena je povjerenje u Intel i lanac atestacije, a projekti često preskaču on-chain provjeru quotea: SealedBounty priznaje da sam ugovor ne može verificirati atestaciju ([SealedBounty](https://github.com/Jds-23/sealedbounty)). Optimistički model, u kojem se tvrdnja objavi pa slijedi rok za osporavanje, loše odgovara jer challenger mora vidjeti tajnu. Interaktivni proofovi poput Mac'n'Cheesea ne mogu se verificirati u escrowu ([Cheesecloth](https://ar5iv.labs.arxiv.org/html/2301.01321)). Preporučeni hibrid je ZK proof kao okidač isplate, uz arbitra za sporove i privatnu predaju detalja projektu [zaključak].

## 2. SP1 6.10 s revm-om u guestu: proving lokalno, van izlazi samo Groth16

SP1 je danas proof sustav "Hypercube", koji se isporučuje kao **v6.x**. Zadnje izdanje je **v6.10.0 od 23. 10. 2026.**, a on-chain gatewayi verificiraju verziju kruga **v6.1.0** ([SP1 releases](https://github.com/succinctlabs/sp1/releases); [Succinct contract addresses](https://docs.succinct.xyz/docs/sp1/verification/contract-addresses)). Succinct tvrdi da je Hypercube do 5 puta bolji od SP1 Turbo u latenciji i cijeni ([Succinct blog](https://blog.succinct.xyz/sp1-hypercube/)). Minimalna sigurna verzija je **6.8.1**. Advisory GHSA-p7v2-jjv3-8p8f opisuje da je native Rust verifier u verzijama 6.0.0–6.8.0 mogao prihvatiti nevaljane proofove. Groth16 i PLONK provjera prema izvještaju nije bila pogođena ([KuCoin](https://www.kucoin.com/blog/succinct-sp1-vulnerability-affected-versions-fix)) [sekundarno]. Pinati treba `sp1-sdk`/`sp1-zkvm = "=6.10.0"`, istu verziju koju koriste službeni RSP i sp1-contract-call, kako bi se patch tagovi precompilea poklopili ([RSP Cargo.toml](https://github.com/succinctlabs/rsp/blob/main/Cargo.toml)).

Gotov primjer "revm, in-memory baza, deploy i niz poziva" ne postoji, ali gradivni blokovi postoje. RSP i sp1-contract-call pokreću **revm 38.0.0** unutar SP1 6.10.0 s patchiranim kripto crateovima (`sha2`, `substrate-bn`, `sha3`, `k256`, `p256`). sp1-contract-call dokazuje samo **jedan** poziv po `execute` nad stvarnim stanjem usidrenim u blockhash, oko 280k gasa po verifikaciji ([sp1-contract-call](https://github.com/succinctlabs/sp1-contract-call)). To loše pristaje nizu Setup → Attacker → invariant. Najjednostavniji put je vlastiti guest s revm-om i `CacheDB<EmptyDB>`, uz doslovno kopirane RSP pinove i `[patch.crates-io]` blok. revm se uključuje s `default-features = false` i featureima `serde` i `bn`, bez C biblioteka `c-kzg`, `blst` i `secp256k1` ([RSP Cargo.toml](https://github.com/succinctlabs/rsp/blob/main/Cargo.toml); [revm precompile](https://github.com/bluealloy/revm/blob/main/crates/precompile/Cargo.toml)). Upstream revm je već na 43.0.3, pa je miješanje verzija najčešći izvor lavine grešaka [zaključak]. Foundry testovi s cheatcodeima moraju se prepisati u oblik Setup ugovor + Attacker ugovor + popis transakcija. Budžet napadača, broj bloka, timestamp, gas limit i `SpecId` postaju javni parametri u `setupHash`, a `SpecId` i solc `evm_version` moraju biti isti kao u Anvilu, inače se PUSH0, MCOPY i TSTORE razilaze ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)) [zaključak].

Zero-knowledge svojstvo diktira što smije izaći iz sustava. U SP1 to su samo Groth16 i PLONK. Na to se nadovezuje gnark advisory: Groth16 s commitmentima (`frontend.Committer`) gubi ZK svojstvo, a SP1 wrapper je građen na gnarku. Bilješke nisu našle izjavu o tome je li SP1 v6 krug pogođen ([gnark GHSA-9xcg-3q8v-7fq6](https://github.com/Consensys/gnark/security/advisories/GHSA-9xcg-3q8v-7fq6)). To je otvoren rizik koji treba provjeriti prije produkcije. `exploitCommitment` mora biti skrivajući: `keccak256(attackerInitcode ‖ calldata ‖ salt)` sa svježim 32-bajtnim tajnim saltom, jer se hash kratkog exploita bez salta može pogoditi isprobavanjem kandidata [zaključak]. U public values ne idu gas, broj transakcija, post-state ni logovi. zkoranges sam navodi da upravo ta polja otkrivaju mehaniku exploita ([zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)).

On-chain strana je spremna. SP1 Groth16 gateway na **Base Sepoliji (84532)** je na `0x397A5f7f3dBd538f23DE225B51f532c34448dA9B`, na istoj adresi kao na Sepoliji i Base mainnetu. PLONK gateway na Base Sepoliji je `0x3B6041173B80E77f038f3F2C0f9744f04837185e`, a izravni v6.1.0 Groth16 verifier `0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2` ([Succinct contract addresses](https://docs.succinct.xyz/docs/sp1/verification/contract-addresses); [deployments/84532.json](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/deployments/84532.json)). Sučelje je `verifyProof(bytes32 programVKey, bytes publicValues, bytes proofBytes)`, a poziv revertira kad proof ne prolazi ([ISP1Verifier.sol](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/ISP1Verifier.sol)). Groth16 proof ima oko 260 bajtova i košta oko **270k gasa**, PLONK oko 868 bajtova i oko 300k ([SP1 proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)). Cijeli `claim` u escrowu, s `abi.decode` i Merkle provjerom, procjenjujemo na 300–350k gasa [procjena]. Za razvoj postoji `SP1MockVerifier`, koji prihvaća svaki proof s praznim `proofBytes`, i execute mod koji vraća public values i broj ciklusa bez provinga ([SP1MockVerifier.sol](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/SP1MockVerifier.sol); [sp1-project-template](https://github.com/succinctlabs/sp1-project-template)). Mock verifier nikad ne smije završiti na lancu s pravim novcem, pa adresa verifiera treba biti immutable parametar konstruktora [zaključak].

Cijena provinga je mala, ali ne na Macu. Exploit veličine BreachZerovih scenarija procjenjujemo na **10–100 mil. ciklusa** [procjena]. Na Prover Networku Groth16 wrap dodaje oko 6 s, a PLONK oko 70 s ([Prover Network FAQ](https://docs.succinct.xyz/docs/sp1/prover-network/faq)). Uz primjerni base fee od 0,2 PROVE i najviše 2 PROVE po milijardi PGU-a ([quickstart](https://docs.succinct.xyz/docs/sp1/prover-network/quickstart)), to je ispod 1 PROVE po proofu [procjena]. Mreža nema besplatni tier i traži PROVE kupljen na mainnetu. Lokalni Groth16 traži 16 GB+ RAM-a (oko 14 GB za završni wrap), a PLONK 64 GB+. GPU proving radi samo na Linux x86_64 s CUDA-om ([SP1 hardware](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements)). Na Apple Siliconu Groth16 ide kroz Docker s povećanom memorijom i može biti spor, pa je realan plan iznajmljeni x86 stroj sa 16 jezgri i 32 GB RAM-a i proof generiran unaprijed, a ne uživo na demu [zaključak].

| | SP1 6.10.0 | RISC Zero 3.1.0 |
|---|---|---|
| Zadnje izdanje | 23. 10. 2026. ([releases](https://github.com/succinctlabs/sp1/releases)) | 10. 11. 2026. ([releases](https://github.com/risc0/risc0/releases)) |
| ZK svojstvo | samo Groth16 i PLONK | receiptovi, STARK i Groth16 ([risc0](https://github.com/risc0/risc0)) |
| Lokalni Groth16 na Apple Siliconu | Docker, ≥ 16 GB memorije | nije podržan ni kroz Docker ([local proving](https://dev.risczero.com/api/generating-proofs/local-proving)) |
| GPU | CUDA, samo Linux x86_64 | Metal automatski na Apple Siliconu; CUDA opcionalno |
| Hostani proving koji skriva ulaz | TEE Private Proving, enterprise private beta | Bonsai ugašen za pojedince; Boundless proveri vide ulaz |
| revm referenca | RSP / sp1-contract-call (revm 38.0.0) | zkPoEX (arhiviran, samo jedna transakcija) |
| Verifier na Base Sepoliji | Groth16 gateway `0x397A…dA9B` | router `0x0b144e07a0826182b6b59788c34b32bfa86fb711` ([RISC Zero verifier](https://dev.risczero.com/api/blockchain-integration/contracts/verifier)) |
| Gas | oko 270k (Groth16), oko 300k (PLONK) | nema službene brojke; procjena 250–300k [procjena] |

Preporuka je **SP1 6.10.0**. RISC Zero pobjeđuje samo ako tim forka zkPoEX i ima x86 Linux stroj za Groth16 korak. Pico, ZisK, Airbender i OpenVM optimizirani su za dokazivanje L1 blokova (Ethproofs), uz manje gotove app-level Solidity verifikacije, a Jolt je još rani ([Ethproofs](https://ethproofs.org/zkvms)). Glavni rizici, redom: neusklađenost revm i patch verzija, prepisivanje Foundry testova bez cheatcodea, konvencija "revert invarianta = false" koja mora biti zapisana u `invariantsHash`, Docker memorija na Macu, provjera da prva 4 bajta proofa iz SDK-a 6.10 odgovaraju aktivnoj ruti na gatewayu i eksplozija ciklusa kod exploita s mnogo petlji. Zadnji rizik ublažuje `cycle_limit` uz prikaz ciklusa u UI-ju. Procjena za jednog developera koji vlada Rustom je **2–4 osobodana**, a za tim bez Rusta otprilike dvostruko [procjena].

## 3. Javni izvještaj prije popravka napadaču daje najskuplji dio posla

AI agenti 2025.–2026. uspijevaju na velikom dijelu ugovora za koje se *zna* da su ranjivi. U Anthropicovom SCONE-benchu deset modela iskoristilo je **207 od 405** (51,11 %) povijesno napadnutih ugovora, za 550,1 mil. USD simulirane vrijednosti. Na ugovorima nakon knowledge cutoffa Opus 4.5, Sonnet 4.5 i GPT-5 iskoristili su 19 od 34. Simulirani prihod od exploita udvostručavao se otprilike svakih 1,3 mjeseca, a broj tokena po uspješnom exploitu pao je 70,2 % kroz četiri generacije modela ([Anthropic](https://www.anthropic.com/research/smart-contracts)). Agent A1 postiže 63 % uspjeha na VERITE benchmarku ([arXiv 2507.05558](https://arxiv.org/abs/2507.05558v4)). Ekonomija je presudna. U slijepom skeniranju 2.849 svježih BSC ugovora pronađena su 2 zero-daya, uz 1,22 USD po pokretanju, ali 1.738 USD po pronađenom ranjivom ugovoru ([Anthropic](https://www.anthropic.com/research/smart-contracts)). Javna rečenica "u ugovoru X postoji critical" napadaču daje taj skupi dio besplatno i pretvara pretragu u potvrdu [zaključak]. Kategorija ili invariant ("saldo ne smije pasti") dodatno sužava prostor, a ZK proof uz to jamči da će se trud isplatiti.

Incidenti pokazuju da je prozor kratak. Balancer je iskorišten 5 dana nakon javne objave postojanja buga ([The Block](https://www.theblock.co/post/247665/balancer-vulnerability-exploit)) [≤2025]. Geth je zakrpu za CVE-2021-39137 objavio 24. 8. 2021. kao "high" bez detalja, a 27. 8. bug je iskorišten na mainnetu i izazvao split manjinskog lanca ([GitHub advisory](https://github.com/ethereum/go-ethereum/security/advisories/GHSA-9856-9gg9-qcmq)) [≤2025]. U studenom 2026. Google Threat Intelligence opisao je multi-agentni okvir "exploit_agent" koji uspoređuje kod prije i poslije zakrpe, identificira popravljeni bug i sam piše exploit ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-gtig-exploit-agent-patch-diffing-20261118/)) [sekundarno]. Popravak je dakle i sam objava. SEAL to kaže izravno: on-chain popravci su javni, pa popravak može otkriti bug prije nego što su zaštićeni svi deploymenti ([SEAL VD](https://frameworks.securityalliance.org/vulnerability-disclosure/overview)).

Norme objave idu prema kraćim rokovima, ali nijedna ne dopušta ono što je BreachZero planirao:

| Norma | Što smije biti javno prije popravka |
|---|---|
| Project Zero Reporting Transparency (od 29. 7. 2025.) | vendor, proizvod, datum prijave i rok; ništa što bitno pomaže pronalasku ([Project Zero](https://projectzero.google/2025/07/reporting-transparency.html)) |
| OpenSSL pre-notification | datum i vrijeme izdanja i severity, oko tjedan unaprijed ([OpenSSL](https://openssl-library.org/policies/general/security-policy/)) |
| Immunefi, kategorija 1 | ime projekta, severity, isplata ([Immunefi](https://immunefi.com/responsible-publication/)) |
| Immunefi, kategorija 2 | severity i isplata; ime projekta tek nakon 21 dana |
| Immunefi, kategorija 3 | samo severity |
| SEAL | samo zaštitne upute: koje ugovore izbjegavati, koja odobrenja opozvati, treba li povući sredstva ([SEAL](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)) |
| Izvorni BreachZero plan | ime + severity po bugu + kratak opis + ZK proof: više od svih normi iznad |

Project Zero je u studenom 2026. prešao na "Full X": 90 dana sada, 60 od 2. 2. 2027., a 30 od 3. 1. 2028., bez dodatnog roka za korisnike ([Project Zero policy](https://projectzero.google/vulnerability-disclosure-policy.html)). Kao razlog navodi da LLM-ovi ubrzavaju pronalazak i iskorištavanje ranjivosti ([CSO Online](https://www.csoonline.com/article/4249915/google-and-anthropic-push-for-faster-patches-as-ai-collapses-bug-discovery-timelines.html)) [sekundarno]. Za imutabilne ugovore objava po isteku roka bez obzira na popravak nije sigurna, jer korisnik ne može "instalirati zakrpu", nego samo povući sredstva [zaključak]. Project Zero i OpenSSL objavljuju postojanje buga u velikim kodnim bazama (Chrome, OpenSSL), gdje to jedva sužava pretragu. Za jedan DeFi protokol od nekoliko stotina linija ista objava sužava pretragu drastično, pa pravilo Project Zera da se ne objavljuje ništa što bitno pomaže pronalasku u Web3 zabranjuje i imenovanje kategorije [zaključak].

Može li se zahtjev ispuniti? Ne u izvornom obliku. Uz fazni dizajn može, i to tako da javni izvještaj napadaču ne dodaje ništa iznad onoga što popravak ionako otkriva [zaključak]. Prije popravka svaki audit, čist ili ne, objavljuje iste artefakte u istom rasporedu: audited commit, commitment šifriranog izvještaja konstantne veličine, hash zapisa izvođenja i datum objave. Commitment mora ići za *svaki* audit, jer bi commitment samo za ranjive bio orakul. DeadDrop upozorava da i šifrirani izvještaji otkrivaju postojanje buga već time što postoje ([DeadDrop](https://www.sileiren.com/DeadDrop_preprint.pdf)). Severity po nalazu, kratki opis i per-bug proofovi izlaze nakon što je popravak izvršen na svim deploymentima, a poznati forkovi upozoreni. Za imutabilan, neispravljiv živ ugovor javno izlazi samo zaštitna obavijest preko SEAL-a, nikad klasa ni invariant. Alati za to već postoje. Hats je šifrirao izvještaj PGP ključem projekta i na lanac stavljao samo hash ([Rocket Pool forum](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186)) [≤2025]. drand tlock šifrira prema budućoj rundi quicknet lanca (runde od 3 s), pa svatko može dešifrirati kad runda izađe ([drand](https://docs.drand.love/docs/timelock-encryption/)). tlock je neopoziv i smije omotati samo redigirani sažetak, nikad radni exploit za živ kod [zaključak]. Preostala curenja treba reći otvoreno [zaključak]: tajming (produljenje embarga događa se samo kod ranjivih), sam diff popravka i timelock upgradea, te sumnja koju izazove svaki hitan potez projekta. Fiksni datum objave za sve audite smanjuje tajming curenje, ali ga ne uklanja.

Autorizacija mora razdvojiti tko smije listati i financirati od toga tko prima rezultate. Bilo tko smije crowdfundati audit javnog repozitorija, ali detalje dobiva samo verificirani kontroler. SEAL traži da se sigurnosni kontakt potvrdi na dva neovisna mjesta i upozorava da je lažno predstavljanje sigurnosnog tima poznat način krađe detalja ([SEAL](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)). Ljestvica verifikacije kombinira datoteku s nonceom u repozitoriju, EIP-712 potpis adrese iz `owner()`, proxy admina ili timelocka (EIP-1271 za multisig) i Sourcify full match deployanog bytecodea s audited commitom. Kao unakrsnu provjeru dodaje `@custom:security-contact` NatSpec oznaku ([OpenZeppelin SECURITY.md](https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/HEAD/SECURITY.md)) [zaključak]. Pravno, analiza javnog koda i simulacija na lokalnom forku su zona niskog rizika. Slanje exploit transakcija na mainnet, makar kao "dokaz", ulazi u čl. 266, 267 i 271 Kaznenog zakona (neovlašteni pristup, ometanje računalnog sustava, računalna prijevara) ([Hrčak](https://hrcak.srce.hr/file/209347)). SEAL zabranjuje testiranje na mainnetu i javnom testnetu ([SEAL](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)). Ovo nije pravni savjet.

## 4. Bazna naknada i severity bonus, nikad čisti per-bug

Tržište plaća na tri načina: fiksnom naknadom za privatni review (Spearbit/Cantina, Sherlock), poolom natjecanja koji se dijeli po bodovima ponderiranim severityjem (Code4rena, Cantina, Sherlock) i per-finding bountyjem (Immunefi). Kod Code4rene high nosi `10 × 0,85^(n−1) / n` udjela, a medium `3 × 0,85^(n−1) / n`, gdje je n broj duplikata. Duplikati se grupiraju po funkcionalnoj ranjivosti bez obzira na prijavljeni severity, a suci mogu sniziti precijenjeni severity ([Code4rena awarding](https://docs.code4rena.com/awarding)). Cantina boduje high s 10, a medium s 3 ([Cantina scoring](https://docs.cantina.xyz/evaluations-and-standards/judging-processes/scoring)). Immunefi za critical na vlastitom programu plaća 10 % izravno pogođenih sredstava, do 50.000 USD, uz minimum od 10.000 USD kako istraživači ne bi zadržavali prijave ([Immunefi program](https://immunefi.com/bug-bounty/immunefi/)). Sherlock je u natjecanju s Rippleom (13.–27. 4. 2026., do 550 tis. USD) otključavao pool po funkcionalnosti prema najvišem valjanom severityju: low 8 tis., medium 20 tis., high 50 tis., a critical 110 tis. USD po funkcionalnosti ([The Block](https://www.theblock.co/post/397376)). Zajednički nazivnik svih modela je da severity određuje strana odvojena od pronalazača. BreachZero je pronalazač, pa ne može biti i sudac [zaključak].

Hats Finance najbliži je postojeći model crowdfundanog bounty escrowa, i njegova sudbina je pouka. U vault je mogao uplaćivati bilo tko, izvještaj se šifrirao PGP ključem projekta, a odbor je predlagao isplatu. Arbitar ju je mogao osporiti unutar challenge perioda, a ako nitko nije osporio, isplatu je mogao odobriti bilo tko. Udio odbora bio je ograničen na najviše 20 % dijela u nativnom tokenu ([hats claims.md](https://github.com/hats-finance/hats-contracts/blob/develop/docs/claims.md); [hats payout.md](https://github.com/hats-finance/hats-contracts/blob/develop/docs/payout.md)). Hostani frontend i serveri ugašeni su 31. 12. 2025. jer više nisu bili održivi, a ugovori i dalje rade pod DAO-om ([ChainCatcher](https://www.chaincatcher.com/en/article/2225329)). Code4rena je 13. 5. 2026. najavila gašenje, a Immunefi preuzima njene bounty klijente ([The Block](https://www.theblock.co/post/401179)). Pouka za BreachZero ima dva dijela [zaključak]. Kriptoekonomski sloj treba biti minimalan i jeftin za održavanje. Ugovor mora omogućiti povrat sredstava bez operatera, jer su Hatsovi ugovori nadživjeli tvrtku, a off-chain usluge nisu.

Čisti per-bug model poziva na napuhivanje severityja, cijepanje bugova i spam. Čista fiksna naknada poziva na površan rad. Hibridi postoje u praksi: Hats je solo auditorima plaćao baznu naknadu plus nagrade po valjanom bugu ([Hats overview](https://docs.hats.finance/welcome-to-hats-finance/master.md)), a Sherlockov Lead Senior Watson dobiva oko 10 tis. USD tjedno fiksno, uz bodove iz poola ([Sherlock Watsons](https://docs.sherlock.xyz/audits/watsons)). Za BreachZero je hibrid jedini ispravan izbor [zaključak]. Bazna naknada pokriva compute i čini "nema nalaza" legitimnim, plaćenim ishodom. Severity bonus po jedinstvenom root causeu dolazi u fiksnim tierovima mapiranima na Immunefi v2.3 utjecaje. Ostatak se vraća donatorima. Sukob interesa ide u oba smjera. BreachZero ima interes napuhati nalaze, a projekt, ako ostatak ide njemu, ima interes sniziti severity. Zato neodgovorena potvrda treba prema Hatsovom obrascu automatski prolaziti, a ostatak treba ići donatorima, ne projektu. Sporovi koštaju: Cantina naplaćuje 100 USD za nevaljanu eskalaciju, a Sherlock 1.000 USD za odbor 4-od-7 i oko 15.000 USD za UMA ([Cantina terms](https://cantina.xyz/terms/competitions); [Sherlock disputes](https://docs.sherlock.xyz/bug-bounties/post-launch-bounty/dispute-resolution)). Immunefi je 2023. trajno banao račune koji su slali izvještaje generirane ChatGPT-om, i ti su činili 21 % banova ([The Block](https://www.theblock.co/amp/post/240758/immunefi-chatgpt-generated-web3-bug-bounty-reports)) [≤2025]. "AI-generirano" je u ovom tržištu crvena zastava, i zato je izvršni dokaz bitan.

Mehanizmi za javna dobra ne financiraju audite. Gitcoin je 2025. ugasio Grants Stack, a Allo je u modu održavanja ([Gitcoin](https://gitcoin.co/apps/allo-protocol)). U GG24 je 36.657 USD izravnih donacija dobilo 300.000 USD matchinga, otprilike 8:1, za 78 projekata i oko 1.300 donatora ([Gitcoin GG24](https://gitcoin.co/case-studies/gg24-first-funding-round-of-gitcoin-3-0)). Gitcoin pritom sam priznaje da je potpuna otpornost na Sybil napade nemoguća u bilo kojem QF mehanizmu ([Gitcoin COCM](https://www.gitcoin.co/blog/leveling-the-field-how-connection-oriented-cluster-matching-strengthens-quadratic-funding)). Audite financiraju zaklade, odozgo i izravno auditorima. EF Ethereum Security Subsidy Program (14. 4. 2026.) ima 1 mil. USD i pokriva do 30 % cijene audita ([The Block](https://www.theblock.co/post/397427/ethereum-foundation-launches-1-million-crypto-security-subsidy-providing-access-to-over-20-audit-firms)). Arbitrum Audit Program je do travnja 2026. obvezao 1.225.120 USD za 14 audita iz budžeta od 30 mil. ARB, uz prosječnu cijenu audita od **46.363 USD**, odnosno oko 45 USD po liniji koda ([Arbitrum report #3](https://forum.arbitrum.foundation/t/arbitrum-audit-program-transparency-report-3/30976)). Praznina koju BreachZero cilja je stvarna: nitko ne crowdfunda pojedinačne audite. Zaklade koje sporo troše budžet prirodni su **matching sponzori** [zaključak]. Jednostavan matching sponzora 1:1 do capa manje je izložen Sybil napadima od punog QF-a [zaključak].

Mehanika escrowa je jednostavna, ali se piše ručno. OpenZeppelin v5 uklonio je `Escrow`, `ConditionalEscrow`, `RefundEscrow`, `PullPayment` i `PaymentSplitter` ([OZ v5.0.0](https://www.github.com/OpenZeppelin/openzeppelin-contracts-upgradeable/releases/tag/v5.0.0)). Povrati moraju biti pull-based, bez petlji preko donatora. Juicebox je produkcijski primjer pro-rata povrata viška ([Juicebox surplus](https://juice-docs.vercel.app/v4/learn/glossary/surplus)). Mikro-donacije su na L2 ekonomski smislene. Medijan L2 naknade u rujnu 2026. bio je 0,11 centi po transakciji ([growthepie](https://www.growthepie.com/answers/are-ethereum-l2-fees-getting-cheaper)), a minimalni base fee na Baseu je od 19. 2. 2026. 5.000.000 weija ([Base changelog](https://docs.base.org/base-chain/network-information/configuration-changelog)). Donacija od 80–100k gasa tako košta oko 0,001–0,002 USD L2 izvršavanja, uz L1 data fee povrh toga [izračun]. USDC drži tierove stabilnima u fiat vrijednosti i podržava EIP-3009 `transferWithAuthorization`, gdje donator potpiše jednu autorizaciju, a relayer plati gas ([DEV](https://dev.to/jimquote/building-a-gasless-crypto-payment-flow-how-erc-3009-eliminates-user-gas-fees-29mk)). "10 ETH za critical" zato treba zamijeniti USDC tierovima. Regulatorno, MiCA regulira pružatelje usluga, a ne primatelje donacija ([Morgan Lewis](https://morganlewis.com/pubs/2025/07/crypto-donations-the-state-of-play-opportunities-regulations-and-tax-treatment-in-the-eu-and-france)). Crowdfunding temeljen na donacijama uglavnom je izvan ECSPR-a ([KPMG](https://kpmg.com/de/en/home/insights/2025/02/terrorism-financing-risks-in-crowdfunding.html)), ali novi EU AML paket crowdfunding platforme uvodi kao obveznike ([ECNL](https://ecnl.org/news/unpacking-eu-amlcft-package-key-insights-and-implications-non-profit-sector)). Ne-kustodijalni escrow, povrat samo glavnice (nikad prinos) i isplate samo pravnoj osobi BreachZero, koja prolazi KYC jednom, najniže su rizična postavka [zaključak]. Ni ovo nije pravni savjet.

Sponzorima se smiju dati brending na zahtjevu i izvještaju, matching multiplikator, oznaka "audit sponzorirao X" i izvještaj u isto vrijeme kad i javnost. Rani pristup neispravljenim nalazima stvara insajdersku informaciju i krši norme odgovorne objave [zaključak]. Oznaka "secured by", koju bilješke spominju, kosi se s BreachZerovim pravilom da izvještaji nikad ne tvrde da je ugovor siguran, pa treba glasiti "audit sponzorirao".

## 5. RainbowKit, SIWE i EAS na Base Sepoliji pokrivaju login i registar

Najkraći robustan put za wallet-only login je **RainbowKit 2.2.x na wagmi v2 + viem**, uz RainbowKitov `AuthenticationAdapter` koji zove dva FastAPI endpointa (nonce i verify). RainbowKit 2.2.2 dodao je podršku za React 19, 2.2.0 ERC-1271 i ERC-6492 verifikaciju preko `viem/siwe`, a 2.2.11 je zadnji zapis u changelogu. Changelog spominje samo wagmi `^2.x`, pa wagmi ne treba podizati na v3 ([RainbowKit CHANGELOG](https://github.com/rainbow-me/rainbowkit/blob/main/packages/rainbowkit/CHANGELOG.md)). Na backendu siwe-py (`pip install signinwithethereum`, import `siwe`) parsira EIP-4361 poruku i provjerava domenu, nonce, chain ID i vrijeme. S web3 providerom prvo pokušava EOA recovery, pa ERC-1271 `isValidSignature`, i verificira ERC-6492 potpise još nedeployanih smart walleta. Replay zaštita, odnosno jednokratni nonce, ostaje na pozivatelju. Paket nije formalno auditiran ([siwe-py](https://github.com/signinwithethereum/siwe-py)). EIP-7702 delegirani EOA ima kod, pa ga treba provjeravati kroz ERC-1271, a ne čistim `ecrecover` ([Privy](https://docs.privy.io/recipes/evm/erc-1271-signatures)). Adresa postaje primarni ključ korisnika, a sesija HttpOnly SameSite=Lax cookie, pa tablica računa s lozinkama nije potrebna. Procjena je 3–5 sati za jednog developera [procjena].

Postoje dva rizika specifična za ovaj repozitorij. Web pina TypeScript `^7.0.2`, a wagmi v3 dokumentira samo minimum TS 5.9.3. Nitko nije potvrdio da wagmi, viem i RainbowKit prolaze type-check pod TS 7 ([wagmi migration](https://wagmi.sh/react/guides/migrate-from-v2-to-v3)), pa treba biti spreman pinati `typescript@5.9` za web build [zaključak]. Drugi rizik je Base Account: smart wallet za korisnike bez kripta postoji na Base Sepoliji, ali ne i na Anvilu (31337), pa lokalni demo mora koristiti MetaMask ili injected EOA [zaključak]. Privy i Dynamic dodaju email i social login s embedded walletima, što krši zahtjev "samo novčanik" i dodaje vendorske dashboarde ([usporedba](https://doug-aillm.github.io/blog/wallet-connector-comparison-2026)). Base dokumentacija navodi da je OnchainKit povučen i preporučuje izravno wagmi + viem ([docs.base.org](https://docs.base.org/identity/smart-wallet/guides/siwe)).

Za lanac je izbor **Anvil (31337) kao glavni demo lanac i Base Sepolia (84532) kao javni testnet**. Base Sepolia ima EAS i SchemaRegistry kao predeployove na `0x4200000000000000000000000000000000000021` i `…0020` (v1.2.0) ([eas-contracts](https://github.com/ethereum-attestation-service/eas-contracts)). CDP faucet daje 0,1 ETH dnevno i testni USDC ([Base faucets](https://docs.base.org/chain/network-faucets)). CDP Paymaster radi na Baseu i Base Sepoliji, a na Base Sepoliji su transakcije Coinbase Smart Walleta sponzorirane ([CDP Paymaster](https://docs.cdp.coinbase.com/paymaster/introduction/welcome); [CDP gas sponsorship](https://docs.cdp.coinbase.com/wallet-api-v2/docs/gas-sponsorship)). Anvil s `--fork-url` dobiva EAS lokalno, a s `--state` čuva unaprijed pripremljen demo lanac ([Anvil](https://getfoundry.sh/anvil/reference/anvil)). Verifikacija ugovora ide kroz Etherscan V2 API s `chainid=84532` ([Etherscan V2](https://docs.etherscan.io/contract-verification/verify-with-foundry.md)).

Za registar je najbolji izbor vlastiti escrow koji emitira evente, uz **EAS** kao javno ogledalo. Na Baseu je 19. 10. 2026. bilo 3.644.502 EAS atestacija ([CoinTribune](https://www.cointribune.com/en/blockchain-attestations-signing-is-not-proving/)). SDK podržava on-chain, off-chain, delegirane i "private data" atestacije, gdje se polja otkrivaju selektivno pod atestiranim Merkle rootom ([eas-sdk](https://github.com/ethereum-attestation-service/eas-sdk)). Commit-reveal se prirodno izvodi drugom atestacijom čiji `refUID` pokazuje na commitment. ERC-7512 (on-chain prikaz audita) je od 2023. Draft bez referentne implementacije, ali njegova polja `auditHash`, `auditUri` i `auditedContract` dobar su predložak sheme, a autori su iz OpenZeppelina, Hatsa, OtterSeca i drugih ([EIP-7512](https://eips.ethereum.org/EIPS/eip-7512)). ERC-5192 (soulbound) je Final i dovoljan za značke ([EIP-5192](https://eips.ethereum.org/EIPS/eip-5192)), ali je to roadmap. I CoinTribune i ERC-7512 naglašavaju da atestacija dokazuje *tko* je nešto tvrdio, a ne da je tvrdnja istinita. Upravo zato BreachZero treba ZK korak [zaključak]. Otvoreno je pitanje indeksira li EAS GraphQL `recipient` za upite po ugovoru, pa `findingsOf(target)` treba čitati iz vlastitih evenata.

## 6. Hackathon nagrađuje dovršenu petlju, a ne opći ZK sustav

ETHGlobal suci ocjenjuju tehničku zahtjevnost, originalnost, praktičnost ("koliko je dovršeno i funkcionalno"), upotrebljivost i wow faktor. Do živog ocjenjivanja obično stiže samo oko 20 % projekata ([ETHGlobal LFGHO](https://ethglobal.com/events/lfgho/info/details)). "AI auditor" je zasićena kategorija. AuditGPT, Auditron i drugi dobivali su nagrade uglavnom u sponzorskim trackovima ili ništa ([ETHGlobal AuditGPT](https://ethglobal.com/showcase/auditgpt-0fti1); [ETHGlobal SmartGuard](https://ethglobal.com/showcase/smartguard-ai-audits-tq7yy)). ZK dokaz exploita već ima hackathonske pobjede, ali uske: zkPoEX je pokrivao samo jednostavan reentrancy ([RISC Zero blog](https://www.risczero.com/blog/zkpoex)). Originalnost BreachZera je kombinacija: autonomni AI auditor, community escrow, dokazani nalaz u registru i odgođena objava. Nijedan pronađeni projekt nema sve četiri stvari [zaključak].

Sponzorske nagrade traže vidljivu, idiomatsku upotrebu sponzorovog primitiva u demo putanji, a ne logo na slajdu. Primjeri su Trifecta (Succinct SP1 2.500 USD + Coinbase CDP 2.500 USD) i Buenos Aires (pool od 20.000 USD za CDP) ([Trifecta](https://ethglobal.com/events/trifecta/prizes); [Buenos Aires](https://ethglobal.com/events/buenosaires/prizes)). Postava sponzora za 2026. nije potvrđena. Realan opseg za 24–48 h i 3–4 osobe je jedna potpuna on-chain petlja na Anvilu s time-travelom, preslikana na Base Sepoliju. ZK proving se radi u execute i mock modu, uz jedan pravi Groth16 proof poznatog, već ispravljenog buga, unaprijed generiran i verificiran na gatewayu [zaključak]. Procjene su 0,5 osobodana za login, oko 1 osobodan za escrow s testovima, 0,5 za Base Sepoliju i 2–4 za ZK guest kod developera koji zna Rust [procjena]. Tablica opsega i demo scenarij nalaze se u 7.9.

## 7. Preporučeni dizajn za BreachZero

### 7.1 Uloge

| Uloga | Tko | Što smije | Što vidi prije objave |
|---|---|---|---|
| Podnositelj | bilo koji novčanik (projekt ili član zajednice) | otvoriti zahtjev, donirati | javne artefakte |
| Kontroler projekta | novčanik verificiran preko repozitorija i, za živ kod, preko `owner()`/admina/timelocka | supotpisati scope pact, registrirati ključ za šifriranje, potvrditi isporuku ili otvoriti spor, potvrditi popravak, sudjelovati u odluci o embargu | puni privatni izvještaj, PoC, ZK proof za offline provjeru |
| Donator | bilo koji novčanik | donirati (min. 1 USDC), tražiti povrat | javne artefakte |
| Sponzor | bilo koji novčanik | fiksni doprinos ili matching do capa, brending | javne artefakte; nikad rani pristup |
| BreachZero operator | backend ključ (sredstva ne drži) | pokrenuti audit, objaviti commitment, predati proofove, otkriti izvještaj | sve |
| Arbitar | multisig 2-od-3 neovisnih recenzenata (kasnije Kleros/UMA) | u challenge prozoru spojiti duplikate, sniziti tier ili odbiti nalaz, presuditi spor o potvrdi | privatni izvještaj, šifriran za arbitra, samo kod spora |
| Odbor za embargo | 2-od-3: BreachZero, kontroler, koordinator (npr. SEAL) | produljiti embargo za živ kod | po potrebi |
| Verifier | SP1 Groth16 gateway (Base Sepolia) ili `SP1MockVerifier` (samo 31337) | provjeriti proof | — |

### 7.2 Tok od zahtjeva do popravka

| # | Korak | Tko | On-chain | Što postaje javno |
|---|---|---|---|---|
| 1 | **Zahtjev:** repo i commit, staza (Undeployed/Live), cilj, rok financiranja, tierovi, pravilo ostatka; svi parametri se snapshotaju | podnositelj | `createRequest` → `RequestCreated` | svi parametri |
| 2 | **Verifikacija kontrole:** datoteka `.well-known/breachzero.json` na zadanoj grani s adresom kontrolera, `requestId` i nonceom (po mogućnosti potpisan commit); za Live još EIP-712 potpis adrese iz `owner()`, proxy admina ili timelocka (EIP-1271 za Safe) ili transakcija s te adrese, plus Sourcify full match i provjera `@custom:security-contact` | kontroler, backend | `verifyController` → `ControllerVerified(method)` | da je kontroler verificiran i kojom metodom |
| 3 | **Scope pact:** BreachZero iz repozitorija predlaže `Setup` (realistična konfiguracija), `Invariants` (`inv_k()` view funkcije), mapu invariant → tier po Immunefi v2.3, budžet napadača i blok-okruženje; `bzprove execute` bez exploita računa `targetCodeHash` i potvrđuje da svi invarianti vrijede; kontroler supotpisuje i registrira javni ključ za šifriranje (age/PGP) | kontroler | `signPact` → `PactSigned` | hashevi, tier mapa i sadržaj pakta (ne govori ništa o nalazima) |
| 4 | **Financiranje:** donacije (USDC `approve`+`donate` ili EIP-3009; ETH na Anvilu), sponzori fiksno ili s matchingom 1:1 do capa | donatori, sponzori | `donate`, `sponsor` → `Donated`, `Sponsored` | iznosi, adrese, napredak |
| 5 | **Start:** cilj dosegnut, kontroler verificiran, pakt potpisan; ako to nije ispunjeno do roka, stanje je `Failed` i slijedi puni povrat | operator | `startAudit` ili `Failed` | "audit u tijeku", bez live feeda |
| 6 | **Audit i priprema dokaza:** postojeći `AuditPipeline`; svaki `confirmed` nalaz se prevodi u cheatcode-free scenarij (Attacker + popis transakcija nad Setupom); `bzprove execute` mora pokazati invariant true → false; slijedi lokalni Groth16; nalazi bez odgovarajućeg invarianta idu u atestiranu stazu | BreachZero | — | ništa |
| 7 | **Isporuka (P0):** izvještaj šifriran za kontrolera i nadopunjen do konstantne veličine; `reportCommitment`; `findingsRoot` (Merkle stablo nadopunjeno slučajnim listovima do fiksnih 32 [pretpostavka]); hash zapisa izvođenja | operator | `commitReport` → `ReportCommitted` | isti artefakti za 0 ili 10 nalaza |
| 8 | **Potvrda:** kontroler u `ackWindow` (7 dana [pretpostavka]) potvrđuje primitak ili otvara spor uz bond; tišina znači odobrenje | kontroler | `acknowledge` / `dispute` | potvrđeno / spor |
| 9 | **Bazna naknada:** isplata BreachZeru | bilo tko | `releaseBaseFee` | isti iznos za svaki audit |
| 10 | **Popravak:** remediation agent predaje patch i rezultat ponovnog napada; kontroler deploya popravak na svim lancima, upozorava forkove pod embargom i potvrđuje popravak potpisom izvan lanca | kontroler | — | ništa do datuma objave |
| 11 | **Datum objave** (`disclosureAt = ack + 30 d` za Undeployed, `+ 90 d` za Live [pretpostavka]): ako je popravljeno, `submitFinding` po nalazu (ZK proof + Merkle proof) i challenge prozor od 72 h; ako nije, odbor produljuje embargo, a za neispravljiv Live ide samo zaštitna obavijest preko SEAL-a | BreachZero, arbitar, odbor | `submitFinding`, `adjudicate`, `finalizeFinding`, `extendEmbargo` | severity po nalazu, proof, kratki opis, fix commit |
| 12 | **Objava (P2/P3):** otkriva se sažetak izvještaja čiji hash odgovara commitmentu; EAS atestacija po nalazu; puni tehnički write-up s exploit kodom nakon +30 dana ili uz pristanak | operator | `revealReport` → `ReportRevealed` | puni izvještaj |
| 13 | **Namirenje:** ostatak po pravilu (default pro-rata povrat), povrati na zahtjev (pull); nakon `lockUntil` bilo tko pokreće `settle`, i bez BreachZera | svi | `settle`, `claimRefund` | iznosi |

Čist audit prolazi isti put. Na datum objave izlazi izvještaj u obliku "nema nalaza na razini X ili višoj, u opsegu Y, metodom Z", nikad "siguran", a cijeli bonus fond vraća se donatorima. Čist audit mora čekati isti `disclosureAt` kao i ranjiv. Kad bi se namirio odmah, sam status "još otvoren" bi otkrivao ranjive [zaključak]. Kontroler može nakon popravka zatražiti raniju zajedničku objavu, ali to je opt-in.

### 7.3 Dvije staze: neobjavljeni kod i živi ugovori

| | Undeployed / pre-launch | Live (ugovor drži sredstva) |
|---|---|---|
| Kriterij | nema deploymenta ili je TVL zanemariv | deployan i drži sredstva |
| Verifikacija kontrole | repo datoteka + atestacija backenda (ORACLE_SIG) | repo datoteka + OWNER_SIG (EIP-712/1271) ili OWNER_CALL + Sourcify full match |
| Stanje za proof | svjež lokalni deploy iz javnog Setupa | isti bytecode lokalno; roadmap su stvarno stanje uz EIP-1186 i provjera blockhasha (256 blokova, ili 8.191 uz EIP-2935) |
| Embargo | 30 dana od potvrde, ili ranije nakon mergea popravka uz pristanak kontrolera | 90 dana, produljivo odborom 2-od-3; objava tek kad je popravak izvršen na svim deploymentima i forkovi su upozoreni |
| Proving | lokalno; mreža tek kad je popravak javan | isključivo lokalno ili na vlastitom stroju |
| Ako se ne popravi | objava na datum, jer kod nije deployan i rizik za korisnike je nizak [zaključak] | nikad klasa ni invariant; samo SEAL zaštitna obavijest; bonus namiruje arbitar kao jedan zbirni iznos, istovremeno s obaviješću |
| Bez kontrolera | audit ne kreće; puni povrat ako se kontroler ne verificira u 14 dana od dosezanja cilja [pretpostavka] | isto; ako postoji indicija neposrednog rizika, ide se na sigurnosni kontakt, pa SEAL 911 |
| Testiranje | samo lokalni sandbox | samo lokalni fork na fiksiranom bloku; nikad mainnet (čl. 266/267/271 KZ) |

### 7.4 Model isplate

| Dio | Pravilo | Primjer za cilj od 2.000 USDC [pretpostavka] |
|---|---|---|
| Bazna naknada | 30 % prikupljenog, isplaćuje se pri potvrdi ili po isteku `ackWindow`; ista je i za čist audit | 600 USDC |
| Bonus fond | preostalih 70 % | 1.400 USDC |
| Severity bonus | fiksni tier po jedinstvenom root causeu, izražen kao postotak cilja i snapshotan pri otvaranju zahtjeva: critical 40 %, high 15 %, medium 5 %, low 1 %, informational 0 | 800 / 300 / 100 / 20 USDC |
| Cap | zbroj bonusa ≤ bonus fond; ako ga premaši, svi se bonusi pro-rata smanjuju | dva criticala (1.600) → svaki po 700 |
| Dedup | jedan root cause, jedan bonus; isti `exploitCommitment` ne može se naplatiti dvaput; arbitar spaja nalaze koji ruše različite invariante istim uzrokom | — |
| Atestirana staza | nalaz bez invarianta plaća se po istom tieru ako ga kontroler potpiše (EIP-712) ili arbitar odobri; u javnom izvještaju označen je kao "potvrdio projekt, nije ZK-dokazano" | — |
| Ostatak | default je pro-rata povrat svima koji su uplatili: `refund_i = ostatak × uplata_i / ukupno`; opcije pri otvaranju su fix bounty projektu ili sjeme za stalni bounty vault | čist audit → 1.400 natrag |
| Neuspjeh | cilj nije dosegnut ili se kontroler nije verificirao → puni povrat, bez bazne naknade | — |
| Sponzori | fiksni doprinos ili matching 1:1 do capa, uz cap po adresi (npr. 50 USDC [pretpostavka]); novčanici podnositelja i kontrolera nemaju pravo na matching; zauzvrat brending na stranici i u izvještaju, oznaka "audit sponzorirao" i izvještaj istovremeno s javnošću; ostatak matchinga vraća se po istoj formuli | — |
| Spor | kontroler otvara spor uz bond od 100 USDC, koji mu se vraća ako uspije (po uzoru na Cantinu i Sherlock) [pretpostavka] | — |

Ovo zamjenjuje "10 ETH za critical" s tri razloga [zaključak]. USDC ne mijenja realnu vrijednost tiera, postotak cilja jamči da je escrow uvijek solventan, a cap s pro-rata smanjenjem uklanja pitanje što ako je nalaza više nego novca. Ostatak ide donatorima, a ne projektu, kako projekt ne bi imao financijski interes osporavati severity.

### 7.5 Što je javno, a što privatno, po fazama

| Faza | Javno (obje staze) | Privatno (samo kontroler, šifrirano) |
|---|---|---|
| Financiranje | parametri, pakt (hashevi, tier mapa, sadržaj), napredak, sponzori | — |
| Audit u tijeku | samo "u tijeku" i vrijeme početka; **nikakav SSE feed** | po želji kontrolera live Stage pregled kroz njegovu SIWE sesiju |
| P0 isporučeno | audited commit, `reportCommitment`, `findingsRoot`, hash zapisa izvođenja (model, verzija pipelinea), `disclosureAt`, status potvrde | puni izvještaj: nalazi, funkcija i linija, prekršeni invariant, PoC test za fork, ZK proof i public values za offline provjeru, prijedlog popravka, karta deploymenta i forkova, rokovi |
| P1 popravak u tijeku | ništa novo, jer diff popravka već curi i ne treba dodavati | remediation patch, rezultat ponovnog napada |
| P2 datum objave, popravljeno | broj nalaza po severityju; za svaki nalaz tier, klasa, utjecaj, fix commit i on-chain verificiran proof vezan uz hash koda prije popravka; EAS atestacija; sažetak izvještaja i hash tehničkog dijela | — |
| P3 nakon +30 dana ili uz pristanak | puni tehnički write-up s exploit kodom (bugfix review) | — |
| Neispravljiv Live | samo SEAL zaštitne upute | — |

Da bi se P2 mogao otkriti bez exploit koda, a ipak se provjeriti prema commitmentu iz P0, commitment se gradi u dva dijela: `reportCommitment = keccak256(summaryHash ‖ technicalHash ‖ salt)`. Na P2 se otkrivaju sažetak, `technicalHash` i salt, a na P3 tehnički dio [zaključak]. UI pri otkrivanju uživo računa hash i prikazuje kvačicu "odgovara commitmentu".

### 7.6 ZK izjava i javne vrijednosti

Izjava: postoji tajni witness `w = (attackerInitcode, txList, salt)` takav da guest u revm-u (fiksni `SpecId`, isti kao Anvil), krenuvši od praznog stanja, prolazi sljedeće korake. (1) Izvrši javni `Setup` (initcode i vrijednost), koji deploya i financira target. (2) Izračuna `targetCodeHash` kao keccak256 runtime koda na `setup.target()`, iz rezultirajućeg stanja, a ne iz ulaza. (3) Potvrdi da `inv_k()` vraća true. (4) Deploya napadača iz fiksnog EOA-a s javnim budžetom i izvrši `txList` bez ikakvih cheatcodea, uz javno blok-okruženje i zabranjen `BLOCKHASH`. (5) Potvrdi da `inv_k()` vraća false, ili revertira ako tako kaže konvencija zapisana u `invariantsHash`. Pritom vrijedi `exploitCommitment = keccak256(attackerInitcode ‖ txList ‖ salt)`.

```solidity
struct PublicValues {
    uint256 chainId;            // lanac escrowa: nema replaya preko lanaca
    address escrow;             // adresa escrowa: nema replaya preko deploymenta
    uint256 requestId;          // zahtjev: isti kod u dva zahtjeva ne dijeli proofove
    bytes32 targetCodeHash;     // računa se U guestu iz stanja nakon Setupa
    bytes32 setupHash;          // keccak(setupInitcode ‖ abi.encode(attackerBudget, blockEnv, gasLimit, specId))
    bytes32 invariantsHash;     // keccak(abi.encode(InvariantSpec[])), uključuje konvenciju za revert
    uint32  invariantId;        // k; tier se čita iz pakta on-chain, ne iz proofa
    address claimant;           // primatelj isplate (BreachZero adresa za isplate)
    bytes32 exploitCommitment;  // skrivajući: salt je 32 slučajna bajta
}
// NE commita se: gas, broj transakcija, post-state, logovi, broj ciklusa.
```

Escrow u `submitFinding` provjerava sljedeće. Mora proći `ISP1Verifier(VERIFIER).verifyProof(PROGRAM_VKEY, publicValues, proof)`. Polja `chainId`, `escrow` i `requestId` moraju odgovarati. `setupHash`, `invariantsHash` i `targetCodeHash` moraju biti jednaki onima iz pakta, ili iz amandmana koji je kontroler potpisao izvan lanca i čiji se potpis provjerava tek sada, kako amandman prije popravka ne bi bio javan događaj. Merkle dokaz da je list `keccak256(abi.encode(exploitCommitment, invariantId))` u `findingsRoot` iz P0 mora proći. `exploitCommitment` ne smije biti iskorišten, a mora vrijediti `block.timestamp ≥ disclosureAt`. Tier se čita iz `tierOf[invariantId]` u paktu, a isplata ide na `pv.claimant`, bez obzira na to tko šalje transakciju. Proširenje za roadmap je "proof popravka": ista izjava s istim `exploitCommitment`, ali s `inv_k()` koji ostaje true na popravljenom kodu B.

### 7.7 Skica ugovora `AuditEscrow` (zamjenjuje raniji BountyEscrow)

```solidity
interface IAuditEscrow {
    enum Lane   { Undeployed, Live }
    enum Phase  { Open, Funded, Auditing, Delivered, Acknowledged, Disclosed, Settled, Failed }
    enum Method { ORACLE_SIG, OWNER_SIG, OWNER_CALL }          // UNDEPLOYED = ORACLE_SIG nad repo datotekom
    enum Leftover { RefundProRata, FixBounty, BountyVault }

    struct Terms {                       // snapshot pri createRequest, nepromjenjivo
        Lane lane; bytes32 repoCommit; address target; uint256 targetChainId;
        uint96 goal; uint64 fundingDeadline; uint16 baseFeeBps;          // npr. 3000
        uint16[4] tierBps;               // critical, high, medium, low u bps cilja; informational = 0
        uint32 ackWindow; uint32 disclosureDelay; uint32 challengeWindow; uint64 lockUntil;
        Leftover leftover;
    }
    struct State {
        address requester; address controller; Phase phase;
        bytes32 setupHash; bytes32 invariantsHash; bytes32 targetCodeHash; bytes32 encKeyHash;
        bytes32 reportCommitment; bytes32 findingsRoot;
        uint96 raised; uint96 matched; uint96 committedBonus; uint96 paidOut;
        uint64 ackDeadline; uint64 disclosureAt;
    }
    // mapping(uint256 => Terms) terms; mapping(uint256 => State) state;
    // mapping(uint256 => uint8[]) tierOf;                               // invariantId -> tier
    // mapping(uint256 => mapping(address => uint256)) contributed;      // za pull povrat
    // mapping(bytes32 => bool) usedExploit;                             // nullifier
    // mapping(uint256 => mapping(bytes32 => Pending)) pending;          // nalazi u challenge prozoru
    // address immutable VERIFIER; bytes32 immutable PROGRAM_VKEY; IERC20 immutable USDC;
    // ako je VERIFIER mock: require(block.chainid == 31337)

    function createRequest(Terms calldata t, string calldata metadataURI) external returns (uint256 id);
    function verifyController(uint256 id, address controller, Method m, bytes calldata evidence) external;
    function signPact(uint256 id, bytes32 setupHash, bytes32 invariantsHash, bytes32 targetCodeHash,
                      uint8[] calldata tierOfInvariant, bytes32 encKeyHash) external;          // samo kontroler
    function donate(uint256 id, uint256 amount) external;
    function donateWithAuthorization(uint256 id, address from, uint256 amount, uint256 validAfter,
                      uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) external; // EIP-3009
    function sponsor(uint256 id, uint256 amount, uint256 matchCap, uint256 perAddressCap) external;
    function startAudit(uint256 id) external;                                                   // operator
    function commitReport(uint256 id, bytes32 reportCommitment, bytes32 findingsRoot, bytes32 runHash) external;
    function acknowledge(uint256 id) external;                                                  // kontroler
    function dispute(uint256 id, bytes32 reasonHash) external;                                  // kontroler, bond
    function releaseBaseFee(uint256 id) external;                                               // bilo tko, nakon potvrde ili isteka roka
    function extendEmbargo(uint256 id, uint64 newDisclosureAt, bytes[] calldata sigs) external; // 2-od-3
    function submitFinding(uint256 id, bytes calldata publicValues, bytes calldata proof,
                      bytes32[] calldata merkleProof, bytes calldata amendmentSig) external;    // bilo tko, nakon disclosureAt
    function submitAttestedFinding(uint256 id, bytes32 leaf, uint8 tier, bytes calldata controllerSig,
                      bytes32[] calldata merkleProof) external;
    function adjudicate(uint256 id, bytes32 findingKey, uint8 newTier, bool reject) external;   // arbitar, u prozoru
    function finalizeFinding(uint256 id, bytes32 findingKey) external;                          // bilo tko, nakon prozora
    function revealReport(uint256 id, string calldata uri, bytes32 summaryHash, bytes32 technicalHash, bytes32 salt) external;
    function settle(uint256 id) external;                                                       // nakon svih nalaza ili lockUntil
    function claimRefund(uint256 id) external;                                                  // pull
    function findingsOf(address target) external view returns (bytes32[] memory);              // samo objavljeni nalazi

    event RequestCreated(uint256 indexed id, address indexed requester, Lane lane, address target, bytes32 repoCommit, uint96 goal);
    event ControllerVerified(uint256 indexed id, address indexed controller, Method method);
    event PactSigned(uint256 indexed id, bytes32 setupHash, bytes32 invariantsHash, bytes32 targetCodeHash);
    event Donated(uint256 indexed id, address indexed from, uint256 amount, uint256 matched);
    event Sponsored(uint256 indexed id, address indexed sponsor, uint256 amount, uint256 matchCap);
    event AuditStarted(uint256 indexed id);
    event ReportCommitted(uint256 indexed id, bytes32 reportCommitment, bytes32 findingsRoot, uint64 disclosureAt);
    event Acknowledged(uint256 indexed id);
    event Disputed(uint256 indexed id, bytes32 reasonHash);
    event BaseFeeReleased(uint256 indexed id, uint256 amount);
    event EmbargoExtended(uint256 indexed id, uint64 newDisclosureAt);
    event FindingSubmitted(uint256 indexed id, bytes32 indexed findingKey, uint32 invariantId, uint8 tier, bool zkProven);
    event FindingAdjusted(uint256 indexed id, bytes32 indexed findingKey, uint8 newTier, bool rejected);
    event FindingFinalized(uint256 indexed id, bytes32 indexed findingKey, address claimant, uint256 amount);
    event ReportRevealed(uint256 indexed id, string uri, bytes32 summaryHash, bytes32 technicalHash);
    event Settled(uint256 indexed id, uint256 leftover);
    event Refunded(uint256 indexed id, address indexed to, uint256 amount);
    event Failed(uint256 indexed id);
}
```

Na lancu svaki nalaz prolazi stanja Committed (list u `findingsRoot`) → Proven (`submitFinding`) → Finalized (isplaćen) → Revealed. Stanje Fixed vrijedi na razini zahtjeva. Off-chain `FindingStatus` u `models.py` (`confirmed`, `resolved` i ostali) ostaje nepromijenjen, a marketplace model ga samo prati. Ugovor nema petlji preko donatora, koristi `SafeERC20` i reentrancy guard, a verifier i `PROGRAM_VKEY` su immutable. Nova verzija guesta znači novi escrow ili allowlistu vkeyeva [zaključak].

### 7.8 Gdje se uklapa u postojeći kod

```
spi_hackathon/
  contracts/                         # NOVO: Foundry projekt, odvojen od examples/ i runs/
    foundry.toml                     # remappings na vendor/forge-std i vendor/openzeppelin-contracts
    src/AuditEscrow.sol
    src/interfaces/ISP1Verifier.sol
    test/AuditEscrow.t.sol           # + fixture iz bzprove (vkey, publicValues, proof)
    script/Deploy.s.sol              # Anvil + Base Sepolia, --verify preko Etherscan V2
    deployments/31337.json, 84532.json   # čitaju ih i FastAPI i web
  zk/                                # NOVO: Rust workspace iz sp1-project-template, RSP pinovi
    lib/                             # PublicValues (alloy sol!), ExploitInput, hash helperi
    program/                         # SP1 guest: revm 38 + CacheDB<EmptyDB>
    script/                          # CLI bzprove: execute | prove --mode mock|groth16|network | vkey
  src/breachzero/marketplace/        # NOVO
    models.py                        # Request, Contribution, Pact, FindingClaim, Phase
    auth.py                          # SIWE nonce/verify (siwe-py s providerom), session cookie
    controller.py                    # ljestvica verifikacije: repo datoteka, owner()/admin, EIP-1271, Sourcify
    pact.py                          # Setup/Invariants/tier mapa; hashevi preko eth_abi, identični guestu
    scenario.py                      # Finding.regression_test → cheatcode-free Attacker + txList
    zkprove.py                       # subprocess wrapper za bzprove, sprema {vkey, publicValues, proof}
    disclosure.py                    # šifriranje za kontrolera, commitmenti, padded Merkle root, pravila faza
    chain.py                         # web3.py klijent za AuditEscrow, indeksiranje evenata u store
    attest.py                        # EAS atestacije na Base Sepoliji
  src/breachzero/server/app.py       # + /api/auth/*, /api/market/*, /api/demo/time-travel (samo 31337)
  src/breachzero/store.py            # + users(address PK), nonces, requests, contributions, pacts, claims
  src/breachzero/policy.py           # + check_zk_scenario: odbija SVAKI vm.* (ne samo FFI/env/rpc/file)
  web/src/lib/wallet.ts              # wagmi config (foundry + baseSepolia), RainbowKit auth adapter
  web/src/pages/                     # + Fund.tsx, FundNew.tsx, FundRequest.tsx, Controller.tsx, Registry.tsx
```

Nove web rute su `/fund` (popis zahtjeva), `/fund/new` (otvaranje), `/fund/:id` (napredak, donacija, vremenska crta faza, javni izvještaj po fazi), `/fund/:id/controller` (verifikacija, potpis pakta, privatni izvještaj dešifriran u pregledniku) i `/registry/:target` (objavljeni nalazi po ugovoru). Shell dobiva sekciju "Community". Uz to idu tri pravila integracije [zaključak]. Prvo, postojeći `/api/runs/{id}/stream` i Stage pregled ne smiju biti javno dostupni za marketplace runove, jer prikazuju nalaze uživo; javna stranica zahtjeva prikazuje samo status konstantnog oblika. Drugo, `AuditPipeline` dobiva korak nakon audita: `scenario.py` prevodi svaki `confirmed` nalaz, a ako `bzprove execute` ne pokaže true → false, nalaz ide u atestiranu stazu. Postojeći remediation loop daje patch za kontrolera i kasnije "proof popravka". Treće, pravilo da web nikad ne izvršava akcije ostaje netaknuto: web samo traži od korisnikovog novčanika da potpiše *njegove* transakcije, a operatorski ključ živi isključivo u backendu. SIWE sesija štiti samo marketplace endpointe za pisanje i privatni izvještaj, dok postojeći endpointi ostaju kakvi jesu.

### 7.9 Opseg za hackathon i demo scenarij

| Dio | Razina | Napomena / procjena |
|---|---|---|
| SIWE login (RainbowKit 2.2 + wagmi 2 + viem, siwe-py, nonce tablica, cookie) | gradimo do kraja | oko 0,5 osobodana; TS 5.9 kao rezerva |
| `AuditEscrow`: zahtjev, donacije ETH/USDC, sponzor s matchingom, cilj i rok, pull povrat, bazna naknada, commit, potvrda, `disclosureAt`, `submitFinding` s `ISP1Verifier` i Merkle provjerom, finalizacija, namirenje + Foundry testovi | gradimo do kraja | 1–1,5 osobodan |
| Stranice `/fund`, `/fund/:id`, `/fund/:id/controller`, `/registry/:target`, vremenska crta faza, gumb "premotaj 30 dana" (`evm_increaseTime`) | gradimo do kraja | 1 osobodan |
| Verifikacija kontrole za Undeployed (repo datoteka + EIP-712 potpis) | gradimo do kraja | oko 0,5 osobodana |
| Pakt za demo ugovor `examples/contracts/CommunityVault.sol` | gradimo do kraja, ručno | Setup + 2 invarianta: solventnost (critical) i nepromijenjen `feeRecipient` bez ownera (high) |
| SP1 guest s revm-om, `bzprove execute` i mock proof na Anvilu (`SP1MockVerifier`) | gradimo do kraja ako tim ima Rust developera | 2–4 osobodana; rezerva su unaprijed pečene public values |
| Jedan pravi Groth16 proof verificiran na Base Sepolia gatewayu `0x397A…dA9B` | gradimo, ali unaprijed generiran | mreža je dopuštena jer je demo bug poznat i ispravljen |
| Verifikacija za Live (`owner()` potpis za ugovor deployan na Anvilu) | pojednostavljeno | bez Sourcifyja |
| Šifriranje za kontrolera | mock | demo par ključeva i libsodium sealed box u pregledniku |
| Generiranje pakta od strane agenta | mock | unaprijed napisan |
| Arbitar i odbor za embargo | mock | jedan EOA / dva demo ključa |
| EAS atestacija pri objavi | djelomično | jedna prava na Base Sepoliji, na Anvilu eventi |
| Gasless donacija preko CDP Paymastera | opcionalno | samo na Base Sepoliji s Base Accountom |
| Stvarno stanje (EIP-1186/2935), proof popravka, tlock, TEE proving, Kleros/UMA, Passport QF, ERC-5192 značke, ERC-7512, ponavljajuće financiranje (spend permissions) | samo pitch | roadmap slajd |

Podjela za četiri osobe: (A) ugovori, testovi i deploy; (B) Rust/ZK guest i `bzprove`; (C) web s novčanikom i stranicama za financiranje; (D) backend marketplace, veza s pipelineom, Base Sepolia, EAS i demo. Za tri osobe B i D se spajaju, a pravi proof generira se jednom, unaprijed [pretpostavka].

| Vrijeme | Korak | Što se vidi | Stvarno ili mock |
|---|---|---|---|
| 0:00 | Problem: Arbitrum plaća prosječno 46.363 USD po ljudskom auditu; napadač s AI-jem treba 1,22 USD po skenu | slajd | — |
| 0:30 | Ana (član zajednice) se prijavljuje novčanikom i otvara zahtjev za `CommunityVault` na zadanom commitu, staza Undeployed, cilj 1.000 USDC | SIWE potpis, `RequestCreated` | stvarno (Anvil) |
| 1:00 | Maintainer dodaje `.well-known/breachzero.json`, verificira se i potpisuje pakt (Setup + 2 invarianta + tier mapa) | `ControllerVerified`, `PactSigned` | stvarno |
| 1:30 | Tri donatora i sponzor s matchingom 1:1 dosežu cilj; po želji jedna donacija bez gasa na Base Sepoliji | traka napretka, `Donated` | stvarno |
| 2:00 | Audit u scripted modu: javna stranica kaže samo "u tijeku", dok kontrolerov pogled pokazuje reentrancy u `withdraw` | dva prozora jedan pored drugog | stvarno (postojeći pipeline) |
| 2:30 | Isporuka: `ReportCommitted`; pored toga drugi, čist zahtjev s identičnim artefaktima ("0 i 2 nalaza izgledaju isto") | usporedba | stvarno |
| 3:00 | Potvrda i bazna naknada; remediation agent popravlja kod, kontroler potvrđuje popravak; premotavanje 30 dana | `Acknowledged`, `BaseFeeReleased` | stvarno + time-travel |
| 3:30 | `bzprove execute`: `inv_solvency` true → false, broj ciklusa; mock proof prihvaćen, critical tier isplaćen nakon prozora od 72 h | terminal + `FindingFinalized` | execute stvarno, proof mock |
| 4:00 | Snimljena transakcija: pravi Groth16 proof verificiran na Base Sepolia gatewayu, uz EAS atestaciju na EASSCAN-u | BaseScan, EASSCAN | stvarno, unaprijed |
| 4:30 | Objava: sažetak izvještaja s kvačicom "hash odgovara commitmentu", registar `/registry/:target`, donatori povlače ostatak | `ReportRevealed`, `Refunded` | stvarno |

Kontrole rizika za demo: Anvil s `--state demo.json` za unaprijed pripremljen lanac, unaprijed snimljen video i spremni hashevi transakcija na Base Sepoliji ([Anvil](https://getfoundry.sh/anvil/reference/anvil)).

### 7.10 Otvorene odluke

| Odluka | Opcije | Preporuka |
|---|---|---|
| Valuta | ETH ili USDC | USDC na Baseu (stabilni tierovi, EIP-3009); ETH samo na Anvilu za demo |
| Smije li audit krenuti bez kontrolera | da, na javnom kodu / ne | Ne. Audit kreće tek uz verificiranog kontrolera i potpisan pakt, inače puni povrat. Time BreachZero ne drži exploite protiv projekata koji nisu pristali |
| Kada se plaća bonus | odmah uz proof / nakon popravka | Na `disclosureAt` nakon popravka; bazna naknada pri potvrdi ili isteku roka |
| Broj nalaza za Undeployed prije popravka | objaviti nakon potvrde / ne | Ne, konstantan oblik svugdje, jer je jednostavnije i dosljedno |
| Arbitar | vlastiti multisig / Kleros / UMA | Multisig 2-od-3 imenovanih neovisnih recenzenata za MVP, uz bond za spor; Kleros ili UMA kasnije |
| Gdje se generira proof | Prover Network / lokalno / TEE | Lokalno ili na iznajmljenom x86 stroju (16 jezgri, 32 GB) za prave tajne; mreža samo za poznate exploite; nikad ne spremati core ni compressed STARK |
| zkVM | SP1 / RISC Zero | SP1 6.10.0 (≥ 6.8.1); RISC Zero samo uz fork zkPoEX-a i x86 stroj |
| Registar | vlastiti eventi / EAS / oboje | Vlastiti eventi kao izvor istine i EAS kao javno ogledalo pri objavi |
| Pravilo ostatka | povrat / fix bounty / bounty vault | Pro-rata povrat kao default; fix bounty samo kao izričita opcija |
| Embargo | 30 / 45 / 90 dana | 30 dana za Undeployed, 90 za Live, produljivo odborom 2-od-3 |
| TypeScript 7 i wagmi/RainbowKit | zadržati TS 7 / pinati 5.9 | Probati s TS 7 prvi dan; ako type-check pukne, pinati `typescript@5.9` za web build |
| Lanac | Sepolia / Base Sepolia / Anvil | Anvil kao glavni demo lanac + Base Sepolia (EAS predeploy, SP1 gateway, CDP faucet i paymaster) |
