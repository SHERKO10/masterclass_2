(() => {
  const d = document, root = d.documentElement;
  const $ = (s, c = d) => c.querySelector(s);
  const $$ = (s, c = d) => [...c.querySelectorAll(s)];
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  root.classList.add('js');

  /* ---------- titre : lettres écrites une à une, et ajustement pour qu'aucun mot ne soit coupé ---------- */
  const chs = $$('.h1 .ch'), heroIn = $('.hero-in'), paint = $('.paint');
  const reveal = () => { heroIn?.classList.add('go'); paint?.classList.add('go'); };
  if (chs.length) {
    if (reduce) { chs.forEach(c => c.classList.add('on')); reveal(); }
    else setTimeout(() => {
      let n = 0;
      const t = setInterval(() => {
        if (n > 0) chs[n - 1].classList.remove('cur');
        if (n < chs.length) { chs[n].classList.add('on', 'cur'); n++; return; }
        clearInterval(t);
        const last = chs[chs.length - 1]; last.classList.add('cur', 'blink');
        setTimeout(reveal, 120);
        setTimeout(() => last.classList.remove('cur', 'blink'), 1900);
      }, 62);
    }, 450);
  } else reveal();
  const h1 = $('.h1');
  const fit = () => {
    if (!h1) return;
    h1.style.removeProperty('font-size');
    const avail = h1.parentElement.clientWidth, fs = parseFloat(getComputedStyle(h1).fontSize);
    const need = Math.max(...$$('.l1, .paint', h1).map(e => e.offsetWidth + (e.matches('.paint') ? fs * .2 : 0)));
    if (need > avail) h1.style.fontSize = (fs * avail / need * .98).toFixed(2) + 'px';
  };
  if (h1) { fit(); addEventListener('resize', fit); (d.fonts?.ready || Promise.resolve()).then(fit); }

  /* ---------- en-tête, progression, parallaxe ---------- */
  const top = $('#top'), prog = $('.prog'), par = $$('[data-par]'), heroMedia = $('.hero video, .hero .poster');
  let ticking = false;
  const frame = () => {
    ticking = false;
    const y = scrollY, h = root.scrollHeight - innerHeight;
    top.classList.toggle('solid', y > 24);
    prog.style.setProperty('--sp', h > 0 ? y / h : 0);
    if (!reduce) {
      if (heroMedia && y < innerHeight) heroMedia.style.setProperty('--py', y * .2 + 'px');
      par.forEach(el => {
        const r = el.parentElement.getBoundingClientRect();
        if (r.bottom > -200 && r.top < innerHeight + 200) el.style.setProperty('--py', (r.top - innerHeight / 2) * parseFloat(el.dataset.par) + 'px');
      });
    }
    progress && progress();
  };
  const onScroll = () => { if (!ticking) { ticking = true; requestAnimationFrame(frame); } };
  let progress = null;
  addEventListener('scroll', onScroll, { passive: true }); addEventListener('resize', onScroll);

  const burger = $('.burger'), nav = $('#nav');
  const closeMenu = () => { nav.classList.remove('open'); burger.setAttribute('aria-expanded', 'false'); };
  burger.addEventListener('click', () => burger.setAttribute('aria-expanded', nav.classList.toggle('open')));
  $$('#nav a').forEach(a => a.addEventListener('click', closeMenu));
  d.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); });
  d.addEventListener('click', e => { if (!e.target.closest('.pnav')) closeMenu(); });

  /* le bouton « Réserver » de l'en-tête n'apparaît sur l'accueil qu'une fois celui du hero sorti de l'écran */
  const heroBtn = $('.hero-cta .btn');
  if (heroBtn && 'IntersectionObserver' in window)
    new IntersectionObserver(([e]) => d.body.classList.toggle('cta-on', !e.isIntersecting && e.boundingClientRect.top < 0)).observe(heroBtn);

  /* ---------- compte à rebours ---------- */
  const cd = $('[data-countdown]');
  if (cd) {
    const target = new Date(cd.dataset.countdown).getTime(), last = {};
    const set = (u, v) => {
      const el = $(`[data-u=${u}]`, cd), t = String(v).padStart(2, '0');
      if (last[u] === t) return;
      last[u] = t; el.textContent = t;
      el.classList.remove('tick'); void el.offsetWidth; el.classList.add('tick');
    };
    const tick = () => {
      const s = Math.max(0, Math.floor((target - Date.now()) / 1000));
      set('d', Math.floor(s / 86400)); set('h', Math.floor(s % 86400 / 3600)); set('m', Math.floor(s % 3600 / 60)); set('s', s % 60);
    };
    tick(); setInterval(tick, 1000);
  }

  /* ---------- compteurs : rapides au début, ils se posent à la fin ; rejoués à chaque retour ---------- */
  const fmt = n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, '\u202f');
  const easeOut = t => t >= 1 ? 1 : 1 - Math.pow(2, -10 * t);
  const parts = el => /^(\D*)(\d[\d\s]*)(.*)$/.exec((el.dataset.count || '').trim());
  const countUp = el => {
    const m = parts(el); if (!m) return;
    const to = parseInt(m[2].replace(/\s/g, ''), 10), dur = Math.min(2200, 900 + to * 12), t0 = performance.now(), id = el._id = (el._id || 0) + 1;
    const step = now => {
      if (el._id !== id) return;
      const p = Math.min(1, (now - t0) / dur);
      el.textContent = m[1] + fmt(Math.round(to * easeOut(p))) + m[3];
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };
  const resetCount = el => { const m = parts(el); if (m) { el._id = (el._id || 0) + 1; el.textContent = m[1] + '0' + m[3]; } };
  if (!reduce) {
    const cio = new IntersectionObserver(es => es.forEach(e => e.isIntersecting ? countUp(e.target) : resetCount(e.target)), { threshold: .5 });
    $$('[data-count]').forEach(el => { resetCount(el); cio.observe(el); });
  }

  /* ---------- apparition et disparition, dans les deux sens du défilement ---------- */
  if ('IntersectionObserver' in window && !reduce) {
    const sel = '.head, .fact, .facts, .mod, .aud, .nm, .sp, .pcard, .slot, .fq, .show, .prose, .formcard, .paybox, .clist li, .tk-wrap, .step, .tabs, .more, .pgroup > .head';
    const io = new IntersectionObserver(es => es.forEach(e => {
      const el = e.target;
      if (e.isIntersecting) { el.classList.remove('out'); el.classList.add('in'); }
      else if (el.classList.contains('in')) {
        el.style.setProperty('--ty', (e.boundingClientRect.top < 0 ? -22 : 22) + 'px');
        el.classList.remove('in'); el.classList.add('out');
      }
    }), { threshold: .08, rootMargin: '-4% 0px -4% 0px' });
    $$(sel).forEach(el => {
      if (el.closest('.marquee, .hero, .tk-wrap .tm, dialog') && !el.matches('.tk-wrap')) return;
      if (el.closest('.sw') && !el.matches('.slot')) return;
      const sibs = [...el.parentElement.children].filter(c => c.matches(sel));
      el.style.setProperty('--d', Math.min(sibs.indexOf(el), 5) * .08 + 's');
      el.classList.add('rv'); io.observe(el);
    });
  }

  /* ---------- reflet qui suit le curseur sur les cartes ---------- */
  if (matchMedia('(hover:hover)').matches)
    $$('.card').forEach(c => c.addEventListener('pointermove', e => {
      const r = c.getBoundingClientRect();
      c.style.setProperty('--mx', e.clientX - r.left + 'px'); c.style.setProperty('--my', e.clientY - r.top + 'px');
    }));

  /* ---------- copie, impression ---------- */
  $$('[data-copy]').forEach(b => b.addEventListener('click', async () => {
    const txt = b.dataset.copy, label = b.textContent;
    try { await navigator.clipboard.writeText(txt); }
    catch { const t = d.createElement('textarea'); t.value = txt; d.body.append(t); t.select(); d.execCommand('copy'); t.remove(); }
    b.textContent = 'Copié'; setTimeout(() => { b.textContent = label; }, 1500);
  }));
  $$('[data-print]').forEach(b => b.addEventListener('click', () => print()));

  /* ---------- ticket : inclinaison 3D ---------- */
  $$('[data-tilt]').forEach(w => {
    const t = $('.tk', w);
    w.addEventListener('pointermove', e => {
      if (e.pointerType === 'touch' || reduce) return;
      const r = w.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
      t.style.setProperty('--ry', ((x - .5) * 10) + 'deg'); t.style.setProperty('--rx', ((.5 - y) * 8) + 'deg');
      t.style.setProperty('--mx', x * 100 + '%'); t.style.setProperty('--my', y * 100 + '%');
    });
    w.addEventListener('pointerleave', () => { t.style.setProperty('--ry', '0deg'); t.style.setProperty('--rx', '0deg'); });
  });

  /* ---------- inscription : le ticket reprend le contenu du pass choisi ---------- */
  const form = $('.regform');
  if (form) {
    const opts = $$('.pass-opt', form), total = $('#total'), nameEl = $('#tk-name'), tarif = $('#tk-tarif'), incl = $('#tk-incl');
    let shown = null;
    const tween = (el, to, label) => {
      if (to === null) { el.textContent = label; el._v = null; return; }
      const from = el._v ?? to; el._v = to;
      if (reduce || from === to) { el.textContent = fmt(to) + ' FCFA'; return; }
      const t0 = performance.now();
      const step = now => {
        const p = Math.min(1, (now - t0) / 650);
        el.textContent = fmt(Math.round(from + (to - from) * easeOut(p))) + ' FCFA';
        if (p < 1 && el._v === to) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    };
    const showFeatures = opt => {
      const key = opt ? $('input', opt).value : '';
      if (key === shown) return; shown = key;
      incl.innerHTML = '';
      const items = opt ? $$('.feat li', opt).map(li => li.textContent) : ['Le contenu du pass s’affiche ici.'];
      items.forEach((t, i) => {
        const li = d.createElement('li'); li.textContent = t; li.style.setProperty('--i', i);
        li.className = opt ? 'fi' : 'idle'; incl.append(li);
      });
    };
    const update = () => {
      const cat = form.querySelector('[name=categorie]:checked')?.value || 'etudiant';
      form.dataset.cat = cat;
      let sel = null;
      opts.forEach(o => {
        const raw = o.dataset[cat === 'pro' ? 'pro' : 'etu'], input = $('input', o), off = raw === '';
        input.disabled = off; o.classList.toggle('off', off);
        if (off && input.checked) input.checked = false;
        tween($('.price', o), off ? null : +raw, 'Pro uniquement');
        if (input.checked) sel = { o, name: o.dataset.name, price: +raw };
      });
      nameEl.textContent = sel ? 'Pass ' + sel.name : 'Choisissez un pass';
      tarif.textContent = cat === 'pro' ? 'Professionnel' : 'Étudiant';
      tween(total, sel ? sel.price : null, '--');
      showFeatures(sel ? sel.o : null);
    };
    form.addEventListener('change', update); update();
  }

  /* ---------- diaporamas ---------- */
  $$('[data-show]').forEach(sh => {
    const slides = $$('.slide', sh), dots = $$('.dot', sh);
    if (slides.length < 2) return;
    const iv = (+sh.dataset.interval || 6) * 1000; let i = 0, timer;
    sh.style.setProperty('--iv', iv + 'ms');
    const go = n => {
      i = (n + slides.length) % slides.length;
      slides.forEach((s, k) => { s.classList.toggle('on', k === i); s.classList.toggle('left', k < i); });
      dots.forEach((x, k) => x.classList.toggle('on', k === i));
    };
    const stop = () => clearInterval(timer);
    const play = () => { stop(); if (!reduce) timer = setInterval(() => go(i + 1), iv); };
    const restart = () => { const x = dots[i]; x.classList.remove('on'); void x.offsetWidth; x.classList.add('on'); play(); };
    $('.next', sh).addEventListener('click', () => { go(i + 1); restart(); });
    $('.prev', sh).addEventListener('click', () => { go(i - 1); restart(); });
    dots.forEach((x, k) => x.addEventListener('click', () => { go(k); restart(); }));
    if (matchMedia('(hover:hover)').matches) {
      sh.addEventListener('pointerenter', () => { sh.classList.add('paused'); stop(); });
      sh.addEventListener('pointerleave', () => { sh.classList.remove('paused'); restart(); });
    }
    let x0 = null;
    sh.addEventListener('pointerdown', e => { x0 = e.clientX; });
    sh.addEventListener('pointerup', e => { if (x0 !== null && Math.abs(e.clientX - x0) > 45) { go(i + (e.clientX < x0 ? 1 : -1)); restart(); } x0 = null; });
    d.addEventListener('visibilitychange', () => d.hidden ? stop() : play());
    play();
  });

  /* ---------- fiches partenaires ---------- */
  $$('[data-open]').forEach(b => b.addEventListener('click', () => d.getElementById(b.dataset.open)?.showModal()));
  $$('dialog.pm').forEach(dlg => {
    dlg.addEventListener('click', e => { if (e.target === dlg) dlg.close(); });
    $('[data-close]', dlg)?.addEventListener('click', () => dlg.close());
  });
  if (location.hash.startsWith('#pm-')) d.getElementById(location.hash.slice(1))?.showModal?.();

  /* ---------- FAQ : ouverture et fermeture fluides ---------- */
  $$('.fq-b').forEach(b => b.addEventListener('click', () => {
    const box = b.closest('.fq'), open = !box.classList.contains('open');
    $$('.fq.open').forEach(o => { if (o !== box) { o.classList.remove('open'); $('.fq-b', o).setAttribute('aria-expanded', 'false'); } });
    box.classList.toggle('open', open); b.setAttribute('aria-expanded', open);
  }));

  /* ---------- programme : filtre animé et fil de la journée ---------- */
  const tabs = $('.tabs'), ag = $('.agenda');
  if (tabs && ag) {
    const btns = $$('.tab', tabs), rows = $$('.sw', ag);
    const mark = b => { tabs.style.setProperty('--x', b.offsetLeft + 'px'); tabs.style.setProperty('--w', b.offsetWidth + 'px'); };
    btns.forEach(b => b.addEventListener('click', () => {
      btns.forEach(x => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', x === b); });
      mark(b);
      rows.forEach(r => r.classList.toggle('off', !(b.dataset.f === 'all' || r.dataset.type === b.dataset.f)));
      let n = 0; const t0 = performance.now();
      const follow = now => { onScroll(); if (now - t0 < 800) requestAnimationFrame(follow); }; requestAnimationFrame(follow);
    }));
    progress = () => {
      const r = ag.getBoundingClientRect(), line = innerHeight * .62;
      ag.style.setProperty('--p', Math.min(1, Math.max(0, (line - r.top) / r.height)));
      rows.forEach(s => s.classList.toggle('done', !s.classList.contains('off') && s.getBoundingClientRect().top < line));
    };
    addEventListener('resize', () => mark($('.tab.on', tabs)));
    (d.fonts?.ready || Promise.resolve()).then(() => { mark($('.tab.on', tabs)); onScroll(); });
  }
  frame();
})();
