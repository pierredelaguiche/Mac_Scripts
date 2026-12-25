// ==UserScript==
// @name         zig~zag → Now Playing cover
// @namespace    local.zigzag-cover
// @version      1.1
// @description  Sends zig~zag's own track info and Discogs cover to the embedded YouTube player, so macOS Now Playing (and Vorssaint) shows the album art.
// @match        https://www.zig-zag.fm/*
// @match        https://zig-zag.fm/*
// @match        https://www.youtube.com/embed/*
// @match        https://www.youtube-nocookie.com/embed/*
// @run-at       document-start
// @inject-into  auto
// @grant        none
// ==/UserScript==

// Why: in Firefox/Zen the media session of the frame that plays audio wins.
// zig~zag sets good metadata (with cover) on its top-level page, but audio
// plays inside the YouTube iframe, whose metadata often has no artwork.
// The top-level part forwards zig~zag's metadata; the iframe part applies it.
// Status is kept in sessionStorage['zigzag-cover-status'] on zig~zag for debugging.

(() => {
  'use strict';
  const MSG = 'zigzag-cover-meta';
  const ACK = 'zigzag-cover-ack';
  const ZZ_ORIGINS = ['https://www.zig-zag.fm', 'https://zig-zag.fm'];
  const YT_ORIGIN = /^https:\/\/www\.youtube(-nocookie)?\.com$/;
  // Works whether the manager injects into the page or a Firefox content script.
  const pageWin = window.wrappedJSObject || window;

  const snapshot = (m) => {
    if (!m || !m.title) return null;
    // Largest image first, with sizes filled in from Discogs URLs (…/h:600/w:600/…),
    // so the browser picks the sharp one rather than the 150px thumbnail.
    const artwork = Array.from(m.artwork || []).map(a => {
      const s = /\/h:(\d+)\/w:(\d+)\//.exec(a.src);
      return { src: String(a.src), sizes: String(a.sizes || (s ? `${s[2]}x${s[1]}` : '')), type: String(a.type || ''), px: s ? +s[1] : 0 };
    }).sort((x, y) => y.px - x.px).map(a => ({ src: a.src, sizes: a.sizes, type: a.type }));
    return { title: String(m.title), artist: String(m.artist || ''), album: String(m.album || ''), artwork };
  };

  if (ZZ_ORIGINS.includes(location.origin) && window.top === window) {
    const status = { v: '1.1', started: new Date().toISOString(), sends: 0, iframes: 0, meta: null, acks: 0, lastAck: null, err: null };
    const save = () => { try { sessionStorage.setItem('zigzag-cover-status', JSON.stringify(status)); } catch (_) {} };
    save();
    let last = '';
    const send = (force) => {
      try {
        const meta = snapshot(pageWin.navigator.mediaSession && pageWin.navigator.mediaSession.metadata);
        status.meta = meta && { title: meta.title, artist: meta.artist, art: meta.artwork.length };
        if (!meta) return save();
        const json = JSON.stringify(meta);
        if (!force && json === last) return;
        last = json;
        const frames = [...document.querySelectorAll('iframe')].filter(f => /^https:\/\/www\.youtube(-nocookie)?\.com\/embed\//.test(f.src));
        status.iframes = frames.length;
        for (const f of frames) { f.contentWindow.postMessage({ type: MSG, meta: JSON.parse(json) }, '*'); status.sends++; }
      } catch (e) { status.err = String(e); }
      save();
    };
    window.addEventListener('message', (e) => {
      if (!YT_ORIGIN.test(e.origin) || !e.data || e.data.type !== ACK) return;
      status.acks++; status.lastAck = e.data.info; save();
    });
    setInterval(() => send(false), 1000);
    setInterval(() => send(true), 5000); // resend in case the iframe reloaded
    return;
  }

  if (YT_ORIGIN.test(location.origin) && window.top !== window) {
    let wanted = null, parentWin = null, parentOrigin = null;
    const ack = (info) => { try { parentWin && parentWin.postMessage({ type: ACK, info }, parentOrigin); } catch (_) {} };
    const apply = () => {
      if (!wanted || !navigator.mediaSession) return;
      let info;
      try {
        const cur = navigator.mediaSession.metadata;
        if (cur && cur.title === wanted.title && cur.artist === wanted.artist && cur.artwork.length === wanted.artwork.length) return;
        navigator.mediaSession.metadata = new MediaMetadata(wanted);
        const now = navigator.mediaSession.metadata;
        info = { set: true, was: cur ? cur.title : null, now: now && now.title, art: now && now.artwork.length };
      } catch (e) { info = { set: false, err: String(e) }; }
      ack(info);
    };
    window.addEventListener('message', (e) => {
      if (!ZZ_ORIGINS.includes(e.origin)) return; // only trust zig~zag
      const d = e.data;
      if (!d || d.type !== MSG || !d.meta || !d.meta.title) return;
      parentWin = e.source; parentOrigin = e.origin;
      wanted = { title: String(d.meta.title), artist: String(d.meta.artist), album: String(d.meta.album),
                 artwork: Array.from(d.meta.artwork || []).map(a => ({ src: String(a.src), sizes: String(a.sizes), type: String(a.type) })) };
      ack({ got: wanted.title });
      apply();
    });
    setInterval(apply, 1000); // YouTube re-sets its own metadata on track changes
  }
})();
