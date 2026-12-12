/* Contrôle d'accès : lecture des QR codes des billets (jsQR, local) et affichage de l'état de la réservation. */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const csrf = document.querySelector('meta[name="csrf"]').content;
  const loginUrl = document.querySelector('meta[name="login-url"]').content;
  const vid = $('vid'), res = $('res');
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });

  let stream = null, cams = [], camIdx = -1, scanning = false, busy = false, raf = 0, lastTick = 0;
  let last = { code: '', t: 0 }, autoTimer = 0, audio = null, wanted = false;

  /* ---------- sons et vibration ---------- */
  function tone(freq, start, dur, type, vol) {
    if (!audio) return;
    const o = audio.createOscillator(), g = audio.createGain(), t0 = audio.currentTime + start;
    o.type = type || 'sine'; o.frequency.value = freq;
    g.gain.setValueAtTime(0.0001, t0);
    g.gain.exponentialRampToValueAtTime(vol || 0.25, t0 + 0.02);
    g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    o.connect(g); g.connect(audio.destination); o.start(t0); o.stop(t0 + dur + 0.05);
  }
  function feedback(state) {
    try {
      if (state === 'valid') { tone(880, 0, .14); tone(1320, .15, .22); navigator.vibrate && navigator.vibrate(80); }
      else if (state === 'pending') { tone(520, 0, .2, 'triangle'); tone(520, .3, .2, 'triangle'); navigator.vibrate && navigator.vibrate([120, 80, 120]); }
      else { tone(170, 0, .35, 'sawtooth', .2); tone(130, .4, .5, 'sawtooth', .2); navigator.vibrate && navigator.vibrate([300, 100, 300]); }
    } catch (e) { /* le retour sonore est facultatif */ }
  }

  /* ---------- caméra ---------- */
  function showError(msg) { const e = $('err'); e.textContent = msg; e.hidden = !msg; }

  function stopCam() {
    scanning = false; cancelAnimationFrame(raf);
    if (stream) { stream.getTracks().forEach((t) => t.stop()); stream = null; }
    vid.srcObject = null;
  }

  async function startCam() {
    stopCam(); showError('');
    if (!window.isSecureContext || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showError('La caméra n’est pas disponible ici (connexion https requise ou navigateur trop ancien). Utilisez la saisie manuelle ci-dessous.');
      return;
    }
    try {
      const video = camIdx >= 0 && cams[camIdx]
        ? { deviceId: { exact: cams[camIdx].deviceId }, width: { ideal: 1280 }, height: { ideal: 720 } }
        : { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } };
      stream = await navigator.mediaDevices.getUserMedia({ audio: false, video });
      vid.srcObject = stream;
      await vid.play();
      $('start').hidden = true; $('live').hidden = false;
      try { cams = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === 'videoinput'); } catch (e) { cams = []; }
      $('flip').hidden = cams.length < 2;
      wanted = true; scanning = true; raf = requestAnimationFrame(tick);
    } catch (e) {
      $('start').hidden = false; $('live').hidden = true;
      if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) {
        showError('Accès à la caméra refusé. Autorisez la caméra pour ce site dans les réglages du navigateur, puis rechargez la page. En attendant, vous pouvez saisir la référence ci-dessous.');
      } else if (e && (e.name === 'NotFoundError' || e.name === 'OverconstrainedError')) {
        showError('Aucune caméra détectée sur cet appareil. Utilisez la saisie manuelle ci-dessous.');
      } else {
        showError('Impossible de démarrer la caméra (déjà utilisée par une autre application ?). Utilisez la saisie manuelle ci-dessous.');
      }
    }
  }

  function tick(ts) {
    if (!scanning) return;
    raf = requestAnimationFrame(tick);
    if (busy || ts - lastTick < 90 || vid.readyState < 2 || !vid.videoWidth) return;
    lastTick = ts;
    const k = Math.min(1, 720 / Math.max(vid.videoWidth, vid.videoHeight));
    const w = Math.round(vid.videoWidth * k), h = Math.round(vid.videoHeight * k);
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    ctx.drawImage(vid, 0, 0, w, h);
    const img = ctx.getImageData(0, 0, w, h);
    const hit = window.jsQR(img.data, w, h, { inversionAttempts: 'dontInvert' });
    if (hit && hit.data) submit(hit.data);
  }

  /* ---------- vérification ---------- */
  async function submit(code) {
    const now = Date.now();
    if (busy || (code === last.code && now - last.t < 3000)) return;
    busy = true; last = { code, t: now };
    const ctl = new AbortController(), to = setTimeout(() => ctl.abort(), 9000);
    try {
      const r = await fetch('scan/check', {
        method: 'POST', credentials: 'same-origin', signal: ctl.signal,
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf, Accept: 'application/json' },
        body: JSON.stringify({ code: String(code).slice(0, 300) }),
      });
      const type = r.headers.get('content-type') || '';
      if (r.redirected || !type.includes('json')) { show({ state: 'session' }); return; }
      if (!r.ok) { show({ state: 'error', message: 'Erreur du serveur (' + r.status + '). Réessayez.' }); return; }
      show(await r.json());
    } catch (e) {
      show({ state: 'error', message: 'Vérification impossible : pas de connexion. Réessayez.' });
    } finally { clearTimeout(to); }
  }

  const CLASS = { valid: 'ok', pending: 'wait', cancelled: 'no', unknown: 'no', error: 'err', session: 'err' };

  function show(d) {
    clearTimeout(autoTimer);
    const state = d.state in CLASS ? d.state : 'error';
    res.className = 'res ' + CLASS[state];
    if (state === 'session') { d.title = 'SESSION EXPIRÉE'; d.message = 'Reconnectez-vous pour continuer à scanner.'; }
    if (state === 'error') d.title = 'VÉRIFICATION IMPOSSIBLE';
    $('r-title').textContent = d.title || '';
    $('r-msg').textContent = d.message || '';
    const full = !!d.ref && state !== 'unknown';
    $('r-info').hidden = !full;
    if (full) {
      $('r-name').textContent = d.name || '';
      $('r-pass').textContent = (d.pass_name || '') + (d.category ? ' · ' + d.category : '');
      $('r-qty').textContent = d.quantity > 1 ? d.quantity + ' personnes' : '1 personne';
      $('r-ref').textContent = d.ref;
    }
    $('relogin').hidden = state !== 'session';
    $('relogin').href = loginUrl;
    $('next').hidden = state === 'session';
    $('auto').hidden = state !== 'valid';
    res.hidden = false;
    feedback(state);
    if (state === 'valid') autoTimer = setTimeout(dismiss, 4000);
    ($('next').hidden ? $('relogin') : $('next')).focus({ preventScroll: true });
  }

  function dismiss() {
    clearTimeout(autoTimer);
    res.hidden = true; $('auto').hidden = true;
    last.t = Date.now();            // même QR : pas de relecture immédiate
    busy = false;
  }

  /* ---------- événements ---------- */
  $('go').addEventListener('click', () => {
    try { const AC = window.AudioContext || window.webkitAudioContext; if (AC && !audio) audio = new AC(); audio && audio.resume(); } catch (e) { /* sans son */ }
    startCam();
  });
  $('flip').addEventListener('click', () => { camIdx = (camIdx + 1) % cams.length; startCam(); });
  $('next').addEventListener('click', dismiss);
  res.addEventListener('click', (e) => { if (e.target === res && !$('next').hidden) dismiss(); });
  document.addEventListener('keydown', (e) => { if (!res.hidden && (e.key === 'Escape' || e.key === 'Enter') && !$('next').hidden) dismiss(); });
  $('manual').addEventListener('submit', (e) => {
    e.preventDefault();
    const v = $('code').value.trim();
    if (!v) return;
    busy = false; last = { code: '', t: 0 };
    $('code').value = '';
    submit(v);
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) { if (stream) stopCam(); }
    else if (wanted && !stream) startCam();
  });
})();
