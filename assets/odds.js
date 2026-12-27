/* pkrtrckr public odds page: Abaxly's poker odds calculators in a sandboxed frame from abaxly.com,
 * in this site's colours. Only the frame's height messages are accepted, and only from that frame. */
(function () {
  'use strict';
  const ORIGIN = 'https://abaxly.com';
  const GAMES = ['poker-odds', 'plo-odds', 'plo5-odds', 'plo8-odds', 'plo58-odds'];
  const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
  const qs = new URLSearchParams(location.search);
  let game = GAMES.includes(qs.get('game')) ? qs.get('game') : 'poker-odds';

  function src() {
    const cs = getComputedStyle(document.documentElement);
    const q = new URLSearchParams({ theme: cs.colorScheme.includes('light') ? 'light' : 'dark', credit: '0' }); // this page shows its own credit
    const vars = { accent: '--accent', ink: '--accent-ink', surface: '--surface', surface2: '--surface-2', line: '--line', text: '--text', text2: '--text-2', muted: '--muted' };
    for (const [k, v] of Object.entries(vars)) {
      const hex = cs.getPropertyValue(v).trim().replace('#', '');
      if (/^[0-9a-f]{6}$/i.test(hex)) q.set(k, hex);
    }
    return `${ORIGIN}/embed/${game}/?${q}`;
  }

  function render(force) {
    $$('#oddsGames button').forEach(b => b.setAttribute('aria-checked', String(b.dataset.game === game)));
    const offline = navigator.onLine === false;
    $('#oddsOffline').hidden = !offline;
    const box = $('#oddsFrame'), url = src();
    let f = box.querySelector('iframe');
    if (f && f.dataset.src === url && !force) return;
    if (offline && !f) return;
    box.textContent = '';
    f = document.createElement('iframe');
    f.title = 'Poker odds calculator';
    f.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox');
    f.referrerPolicy = 'no-referrer';
    f.dataset.src = url;
    f.src = url;
    box.appendChild(f);
  }

  window.addEventListener('message', e => {
    const f = $('#oddsFrame iframe');
    if (e.origin !== ORIGIN || !f || e.source !== f.contentWindow || !e.data || e.data.type !== 'abaxly:height') return;
    const h = Math.round(Number(e.data.height));
    if (h > 100 && h < 6000) f.style.height = h + 'px';
  });

  document.addEventListener('DOMContentLoaded', () => {
    $$('#oddsGames button').forEach(b => b.addEventListener('click', () => {
      if (b.dataset.game === game) return;
      game = b.dataset.game;
      // Keep the chosen game in the address, so the page can be bookmarked or shared per game.
      try { history.replaceState(null, '', game === 'poker-odds' ? location.pathname : '?game=' + game); } catch (err) { /* ignore */ }
      render();
    }));
    window.addEventListener('online', () => render());
    window.addEventListener('offline', () => render());
    if (window.matchMedia) matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => render(true));
    render();
  });
})();
