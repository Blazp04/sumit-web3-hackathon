// On-screen text for the short, in English and Croatian. Figures match pitch/PITCH_HR.md and its sources.
export type Lang = "en" | "hr";

export type Copy = {
  hook1: { words: [string, string, string]; money: [string, string, string, string]; note: string };
  hook2: { one: string; bug: string; gone: string; drain: [string, string, string, string] };
  hook3: { a: string; b: string; label: string; patch: string; nope: string };
  hook4: { a: string; b: string; stat: [string, string]; label: string; source: string };
  build: [string, string, string, string];
  drop: { line: string; chunks: [string, string, string, string] };
  steps: [string, string, string, string, string, string];
  upload: { caption: string; sandbox: string; chips: [string, string, string] };
  attack: { caption: string; vectors: [string, string, string, string, string]; finding: string; held: string; summary: string };
  prove: { line: string; fail: string; broken: string; proven: string };
  fix: { a: string; b: string; locked: string };
  reattack: { line: string; checks: [string, string, string, string, string]; all: string };
  result: { chip: string; found: string; proven: string; fixed: string; criteria: string; report: string };
  brk: { a: string; b: [string, string] };
  guard: { caption: string; detectors: [string, string, string, string]; alert: string; alertSub: string };
  pause: { word: string; caption: string; status: string };
  recap: [string, string, string, string];
  tagline: [string, string, string, string];
  taglineFull: string;
};

export const COPY: Record<Lang, Copy> = {
  en: {
    hook1: { words: ["SMART", "CONTRACTS", "HOLD"], money: ["$71B", "$142B", "$213B", "$284B"], note: "in stablecoins alone · DeFiLlama, Nov 2026" },
    hook2: { one: "ONE", bug: "BUG.", gone: "ALL GONE.", drain: ["$213B", "$142B", "$71B", "$0"] },
    hook3: { a: "AND YOU CAN'T", b: "PATCH IT.", label: "DEPLOYED = PERMANENT", patch: "fix.patch", nope: "IMMUTABLE" },
    hook4: { a: "ATTACKERS", b: "NOW USE AI.", stat: ["207", "405"], label: "real hacked contracts: AI agents wrote a working exploit", source: "Anthropic SCONE-bench, Dec 2025" },
    build: ["SO", "WE", "ATTACK", "FIRST."],
    drop: { line: "We hack your smart contract", chunks: ["before", "anyone", "else", "does."] },
    steps: ["UPLOAD", "ATTACK", "PROVE", "FIX", "RE-ATTACK", "GUARD"],
    upload: { caption: "Your contract goes into an isolated sandbox.", sandbox: "ISOLATED SANDBOX", chips: ["no network", "no keys", "local chain"] },
    attack: {
      caption: "An AI agent and pro security tools hit it from every angle.",
      vectors: ["Reentrancy", "Flash loans", "Access control", "Accounting bugs", "Multi-tx attacks"],
      finding: "FINDING", held: "held", summary: "4 suspected findings",
    },
    prove: { line: "No exploit, no finding.", fail: "FAIL", broken: "contract broken → finding proven", proven: "PROVEN" },
    fix: { a: "AI patches the code.", b: "Never the tests.", locked: "test/ · read-only" },
    reattack: {
      line: "Fresh sandbox. Attack again.",
      checks: ["Builds and deploys", "Exploit tests pass", "Functional tests pass", "Fuzzing: no violations", "0 open findings"],
      all: "ALL CHECKS PASS",
    },
    result: { chip: "IN THE APP · CommunityVault.sol", found: "FOUND", proven: "PROVEN", fixed: "FIXED", criteria: "8/8 criteria met", report: "+ report: what broke, the proof, the fix" },
    brk: { a: "DEPLOYED.", b: ["NOW THE REAL", "WAR STARTS."] },
    guard: { caption: "Every transaction, watched live.", detectors: ["flash loans", "re-entry", "admin calls", "outflows"], alert: "CRITICAL", alertSub: "re-entrant call · risk 100/100" },
    pause: { word: "PAUSED.", caption: "We pull the contract's built-in brake, with your authorization.", status: "CommunityVault · paused" },
    recap: ["PROVE.", "FIX.", "RE-ATTACK.", "GUARD."],
    tagline: ["THE LAST", "ATTACK", "BEFORE", "PRODUCTION."],
    taglineFull: "The last attack before production.",
  },
  hr: {
    hook1: { words: ["PAMETNI", "UGOVORI", "DRŽE"], money: ["$71 MLRD", "$142 MLRD", "$213 MLRD", "$284 MLRD"], note: "samo u stablecoinima · DeFiLlama, stud. 2026." },
    hook2: { one: "JEDAN", bug: "BUG.", gone: "SVE NESTANE.", drain: ["$213 MLRD", "$142 MLRD", "$71 MLRD", "$0"] },
    hook3: { a: "I NE MOŽEŠ GA", b: "ZAKRPATI.", label: "DEPLOYAN = TRAJAN", patch: "fix.patch", nope: "NEPROMJENJIV" },
    hook4: { a: "NAPADAČI", b: "SAD KORISTE AI.", stat: ["207", "405"], label: "stvarno hakiranih ugovora: AI agenti napisali su exploit", source: "Anthropic SCONE-bench, pros. 2025." },
    build: ["ZATO", "MI", "NAPADAMO", "PRVI."],
    drop: { line: "Napadamo tvoj pametni ugovor", chunks: ["prije nego", "što to", "učini", "netko drugi."] },
    steps: ["UČITAJ", "NAPADNI", "DOKAŽI", "POPRAVI", "PONOVI", "ČUVAJ"],
    upload: { caption: "Ugovor ide u izolirani sandbox.", sandbox: "IZOLIRANI SANDBOX", chips: ["bez mreže", "bez ključeva", "lokalni lanac"] },
    attack: {
      caption: "AI agent i sigurnosni alati napadaju ga sa svih strana.",
      vectors: ["Reentrancy", "Flash loanovi", "Kontrola pristupa", "Greške u obračunu", "Napadi u više koraka"],
      finding: "NALAZ", held: "drži", summary: "4 sumnjiva nalaza",
    },
    prove: { line: "Nema exploita, nema nalaza.", fail: "FAIL", broken: "ugovor srušen → nalaz dokazan", proven: "DOKAZANO" },
    fix: { a: "AI popravlja kod.", b: "Nikad testove.", locked: "test/ · samo za čitanje" },
    reattack: {
      line: "Novi sandbox. Novi napad.",
      checks: ["Build i deploy", "Exploit testovi prolaze", "Funkcionalni testovi prolaze", "Fuzzing bez prekršaja", "0 otvorenih nalaza"],
      all: "SVE PROLAZI",
    },
    result: { chip: "U APLIKACIJI · CommunityVault.sol", found: "NAĐENO", proven: "DOKAZANO", fixed: "POPRAVLJENO", criteria: "8/8 kriterija ispunjeno", report: "+ izvještaj: što je bilo krivo, dokaz, popravak" },
    brk: { a: "DEPLOYANO.", b: ["SAD POČINJE", "PRAVI RAT."] },
    guard: { caption: "Svaka transakcija, praćena uživo.", detectors: ["flash loanovi", "ponovni ulazi", "admin pozivi", "odljevi"], alert: "KRITIČNO", alertSub: "ponovni ulaz · rizik 100/100" },
    pause: { word: "PAUZIRANO.", caption: "Povlačimo kočnicu ugrađenu u ugovor, uz tvoje ovlaštenje.", status: "CommunityVault · pauziran" },
    recap: ["DOKAŽI.", "POPRAVI.", "NAPADNI OPET.", "ČUVAJ."],
    tagline: ["ZADNJI", "NAPAD", "PRIJE", "PRODUKCIJE."],
    taglineFull: "Zadnji napad prije produkcije.",
  },
};
