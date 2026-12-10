/* Dev-only alternatives for slide 10 (demo-proof), loaded on localhost with ?variant=<id>. Delete this folder once one is chosen.
   Runs before the deck script, so the replaced slide gets the normal entrance animations. */
(() => {
  const id = new URLSearchParams(location.search).get("variant");
  const slide = document.querySelectorAll("#deck > .slide")[9];
  if (!slide) return;

  const F = [
    ["F-001", "high", "Bilo tko može preusmjeriti naknade protokola", "test_outsiderCannotRedirectFees()"],
    ["F-002", "high", "Vlasništvo se može preuzeti preko tx.origin", "test_outsiderCannotTakeOwnershipDirectly()"],
    ["F-003", "medium", "withdraw() se može ponovno pozvati prije ažuriranja salda", "test_withdrawCannotBeReentered()"],
    ["F-004", "high", "Primatelj naknade koji odbija ETH blokira sva povlačenja", "test_rejectingFeeRecipientCannotBlockWithdrawals()"],
  ];
  const sev = (s) => `<span class="sev ${s}">${s === "high" ? "High" : "Medium"}</span>`;
  const camel = (t) => t.replace(/([a-z])([A-Z])/g, "$1<wbr>$2"); // let long test names wrap at word joins
  const header = (cls = "") => `
      <header class="r">
        <div class="eyebrow">03 · Demo · dokaz</div>
        <h1 class="h1${cls}">Nijedan nalaz ne prihvaćamo na riječ.<span class="f">Svaki mora srušiti ugovor.</span></h1>
      </header>`;
  const CMD = `<span class="lime">$</span> forge test --match-path "test/security/*"`;

  const V = {
    ledger: () => header() + `
      <div class="tile vx-ledger r" style="--d: 150">
        <div class="lg-head"><span>Nalaz</span><span>Exploit test · originalni ugovor<small>tvrdi sigurno ponašanje: pada dok bug postoji</small></span><span>Rezultat</span></div>
        ${F.map(([fid, s, title, test], i) => `
        <div class="lg-row r" style="--d: ${400 + i * 180}">
          <div><div class="lg-id">${fid} ${sev(s)}</div><div class="lg-title">${title}</div></div>
          <div class="lg-test"><code>${camel(test)}</code></div>
          <div class="lg-res"><span class="stamp" style="--d: ${900 + i * 180}">FAIL</span><small>ugovor srušen</small></div>
        </div>`).join("")}
        <div class="lg-foot"><span>${CMD}</span><span class="sum">Suite result: <span class="sig">FAILED</span>. 0 passed; 4 failed</span></div>
      </div>`,

    verdict: () => `<div class="dots-bg"></div>` + header() + `
      <div class="vx-verdict">
        <div class="vd-l">
          <div class="fig vd-fig r" style="--d: 200">4<span>/4</span></div>
          <div class="vd-cap r" style="--d: 400">nalaza srušilo ugovor.<span>Bez dokaza nema nalaza.</span></div>
          <div class="vd-sev r" style="--d: 550"><span class="pill dk-red">3 high</span><span class="pill dk">1 medium</span></div>
          <p class="vd-note r" style="--d: 700">Svaki test tvrdi <b>sigurno</b> ponašanje: pada dok bug postoji, a prolazi tek kad je popravljen. Harness ga pokreće sam.</p>
        </div>
        <div class="tile d term r" style="--d: 300">
          <div class="cmd">${CMD}</div>
          <div class="trows">
            ${F.map(([fid, s, title, test], i) => `
            <div class="trow r" style="--d: ${600 + i * 200}"><span class="tag fail">FAIL</span><div class="tx"><span class="tn">${test}</span><span class="fd">${sev(s)}${fid} · ${title}</span></div></div>`).join("")}
          </div>
          <div class="term-sum r" style="--d: 1500">Suite result: <span class="sig">FAILED</span>. 0 passed; 4 failed</div>
        </div>
      </div>`,

    cards: () => header() + `
      <div class="vx-cards">
        ${F.map(([fid, s, title, test], i) => `
        <div class="cd r" style="--d: ${150 + i * 150}">
          <div class="cd-claim"><span class="cd-k">Tvrdnja</span><div class="cd-id">${fid} ${sev(s)}</div><div class="cd-title">${title}</div></div>
          <div class="cd-proof"><span class="cd-k">Dokaz · exploit test</span><div class="cd-test">${camel(test)}</div>
            <div class="cd-fail" style="--d: ${900 + i * 200}"><b>FAIL</b><span>ugovor srušen</span></div></div>
        </div>`).join("")}
      </div>
      <div class="vx-cards-foot r" style="--d: 1700">
        <div class="cmd">${CMD}<span class="sig">0 passed; 4 failed</span></div>
        <p>Test tvrdi <b>sigurno</b> ponašanje: pada dok bug postoji,<br>a prolazi tek kad je popravljen.</p>
      </div>`,
  };

  if (!V[id]) return;
  slide.innerHTML = V[id]();
  slide.classList.toggle("ink", id === "verdict");
})();
