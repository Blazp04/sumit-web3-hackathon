# Pitch 3: BreachZero Guard (govor, ~1:35)

Deck: `deck/pitch-3.html`. `[KLIK]` znači sljedeći korak ili slajd. Isti tekst je u bilješkama decka (tipka `N`).
Radna verzija, složena iz diktata od 29. 11. 2026.; iteriramo dalje.

---

**1 · Naslov** (kliker u ruci)
Treba mi dvanaest sekundi da shvatim kako se ovaj kliker koristi. `[KLIK]`

**2 · Sat** (vrti se 12 sekundi)
U tih dvanaest sekundi napadač je već opljačkao pametni ugovor. Posudio je dva milijuna bez pologa, kupio većinu glasova, izglasao si isplatu, izvukao novac iz riznice i vratio zajam. Sve u jednoj transakciji. Tako je X100 prije mjesec dana ostao bez 4,75 milijuna dolara. `[KLIK]`

**3 · Brojke**
I to nisu mali iznosi. U zadnja dva mjeseca `[KLIK]` kroz greške u kodu ukradeno je 13.637 ethera. `[KLIK]` To je 27,1 milijun eura. `[KLIK]`

**4 · Porast u odnosu na lani** (+181 %)
I sve ih je više: od početka godine 181 posto više napada nego lani u isto vrijeme. `[KLIK]`

**5 · Audit** (½ i traka)
I to nisu bili nezaštićeni projekti: polovica hakiranih imala je security audit. `[KLIK]`

**6 · Agenti su naučili hakirati** (samo rečenica)
Što se onda promijenilo? Agenti su naučili hakirati. `[KLIK]`

**7 · Što se događa nakon deploya?** (ekran puca)
Što se događa nakon deploya? `[KLIK]`

**8 · Web ima Cloudflare**
U normalnom svijetu to znamo. Web aplikaciji nitko ne pristupa izravno: ispred nje uvijek stoji posrednik, Cloudflare ili FortiGate. On blokira promet koji izgleda sumnjivo, poznate napade i adrese za koje se zna da pripadaju napadačima. `[KLIK]`

**9 · Ugovor stoji sam**
U kriptu toga nemamo. Ugovor stoji sam i svatko može pozvati bilo koju njegovu funkciju. A svaki dan otkrivamo nove ranjivosti, dok se deployani ugovor više ne može zakrpati. `[KLIK]` Zato smo napravili BreachZero Guard: pametni ugovor na blockchainu koji čuva vaš ugovor. `[KLIK]`

**10 · Guard radi isto, za transakcije** (dvije pločice)
Ugradite ga u svoj ugovor prije deploya, i od tada svaki poziv koji isplaćuje novac prvo prolazi kroz Guard, u istoj transakciji. Guard radi isto što i Cloudflare, samo za transakcije. Poznate napade blokiramo, a sumnjive transakcije simuliramo prije nego se izvrše. Ne prođe li provjeru: revert, i ne izađe ni cent. `[KLIK]`

**11 · Tim**
Mi smo Oliver Vujica `[KLIK]`, Antonija Kožul `[KLIK]` i Blaž Perić. `[KLIK]`

**12 · Kraj**
BreachZero. Web ima Cloudflare. Pametni ugovori sada imaju nas. Hvala.

---

## Što je promijenjeno u odnosu na diktat, i zašto

Svaka rečenica u govoru mora izdržati pitanje žirija „odakle vam to?”. Izvori su u tablici ispod i u mapi `research/`; u decku više nema slajda s izvorima.

| Diktat | U govoru | Razlog |
|---|---|---|
| „više od 10.000 ethera, preko 20 milijuna eura” | „13.637 ethera … 27,1 milijun eura” | Točan zbroj iz podataka (DefiLlama, 1. 10. – 27. 11. 2026., 37 exploita koda, svaki po cijeni ETH-a na svoj dan). Isti brojevi su na slajdu, bez „≈”. |
| „koliki je porast hakerskih napada na pametnim ugovorima od prošle godine” | „181 posto više napada nego lani u isto vrijeme” (+181 % na slajdu) | DefiLlama, 1. 1. – 27. 11.: 78 exploita koda 2025., 219 u 2026., ista DefiLlamina klasifikacija za obje godine (bez našeg ručnog čišćenja). U novcu je porast manji, +73 % (582,6 → 1.006,1 mil. $): napada je puno više, ali su u prosjeku manji. U istim tjednima 2021.–2024. bilo ih je 79 do 107 godišnje. |
| „polovica njih imala je security audit” | „polovica hakiranih imala je security audit” | Podatak je za prvu polovicu 2026. (ack3 i ČVUT: 68 od 135 incidenata), a ne za 37 exploita sa slajda 3. Zato „polovica hakiranih”, a ne „polovica njih”. |
| „agenti su naučili hakirati” | samo ta rečenica, bez brojki | Ako žiri pita koliko dobro: Anthropic (SCONE-bench, 1. 12. 2025.) kaže da današnji AI agenti sami mogu ponoviti 56 % napada iz 2025. (godinu dana ranije 2 %). To je mogućnost, ne dokaz da su napade izveli agenti: nijedan hak još nije javno potvrđen kao djelo AI agenta. Izvor: SCONE-bench, Anthropic. |
| „sposobnost agenta da hakira udvostruči se svakih 1,5 mjesec” | izostavljeno sa slajda; ako želiš u govoru: „vrijednost onoga što mogu ukrasti udvostručuje se svakih 1,3 mjeseca” | Anthropic: udvostručuje se vrijednost exploita, svakih 1,3 mjeseca, i očekuju da će se rast s vremenom usporiti. |
| „BreachZero radi na ugovorima koji su već na blockchainu” | „ugradite ga u svoj ugovor prije deploya” | Ne radimo s ugovorima koji su već vani: tim mora sam dodati izmjenu u svoj ugovor. To se kaže usmeno, slajda za to više nema. |
| „poznate napade blokiramo, a sumnjive transakcije simuliramo prije izvođenja” | dvije pločice, točno tim riječima | „Sumnjive” su u Guardu velike isplate i admin pozivi: screener ih simulira na kopiji lanca i tek onda potpiše. Limiti odljeva nisu na glavnom slajdu, ali su animirani na Q2 (tipka `2`). |
| „adrese koje pripadaju napadačima” | samo za Cloudflare | Cloudflare to radi (reputacija IP adresa). Guard nema popis adresa napadača, pa to ne tvrdimo za njega. |

## Za razgovor nakon pitcha
- Dokaz da radi je na Q1 (tipka `1`): naš drill od 29. 11. 2026., isti exploiti na dva ista ugovora (−200 / −48,9 / −20 ETH naspram 0; obične transakcije 20 od 20). Lokalni chain, demo ugovori s namjerno ostavljenim greškama.
- Guard je prototip: na javnoj mreži još nije radio, a vanjskog audita Guarda nema (reci usmeno).
- Q&A slajdovi u decku (tipke 1–4): 1 drill (radi li stvarno), 2 kako znamo da je transakcija sumnjiva, 3 konkurencija, 4 tržište. Sve ostalo se odgovara usmeno.
