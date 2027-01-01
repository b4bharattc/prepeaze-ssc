// Asks for the password once; sw.js then decrypts the app's files as the browser asks for them.
"use strict";
// One person's login, shared by the welcome page, the password page and sw.js (door.mjs puts it into each of them).
// lock.json has one slot for each person. A password opens its own slot, and the slot gives the entry key, which opens data/list.bin.
// This device keeps {slot, wrap}, so it still gets in when the entry key changes because somebody else was removed.
const LOGIN = {
  OLD: 'cf417dc41fd3f321',       // where devices of the time of one password for all keep their key; it opens the slot "old"
  store: (mode, run) => new Promise((resolve, reject) => {
    const open = indexedDB.open('prepeaze-lock', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('k');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const request = run(open.result.transaction('k', mode).objectStore('k'));
      request.onsuccess = () => { open.result.close(); resolve(request.result); };
      request.onerror = () => { open.result.close(); reject(request.error); };
    };
  }),
  get: name => LOGIN.store('readonly', s => s.get(name)),
  put: (name, value) => LOGIN.store('readwrite', s => s.put(value, name)),
  drop: name => LOGIN.store('readwrite', s => s.delete(name)),
  bytes: text => Uint8Array.from(atob(text), c => c.charCodeAt(0)),
  async me() {
    const me = await LOGIN.get('me'), old = me ? null : await LOGIN.get(LOGIN.OLD);
    return me || (old ? { slot: 'old', wrap: old } : null);
  },
  async leave() { await LOGIN.drop('me'); await LOGIN.drop(LOGIN.OLD); },
  /** {key, name} of this login, or null when its slot was taken away. */
  async open(me, lock) {
    const slot = lock.people.find(p => p.id === me.slot);
    if (!slot) return null;
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: LOGIN.bytes(slot.iv) }, me.wrap, LOGIN.bytes(slot.data));
    const { entry, name } = JSON.parse(new TextDecoder().decode(plain));
    return { name, key: await crypto.subtle.importKey('raw', LOGIN.bytes(entry), 'AES-GCM', false, ['decrypt']) };
  },
  /** Typed password -> this device is logged in. Returns null when the password is wrong. */
  async enter(typed, lock) {
    const code = (typed.toLowerCase().match(/[a-z0-9]/g) || []).join('').replace(/(.{4})(?=.)/g, '$1-');
    const slot = lock.people.find(p => p.salt && p.id === code.slice(0, 4));
    if (!slot) return null;
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveKey']);
    const wrap = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: LOGIN.bytes(slot.salt), iterations: lock.iterations }, base,
      { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const me = { slot: slot.id, wrap };
    try {
      const opened = await LOGIN.open(me, lock);
      await LOGIN.put('me', me); await LOGIN.drop(LOGIN.OLD);
      return opened;
    } catch (err) {
      if (err && err.name === 'OperationError') return null;
      throw err;
    }
  },
};

(async () => {
  const $ = id => document.getElementById(id);
  const show = (text, form) => { $("say").textContent = text; $("unlock").hidden = !form; };
  async function enter() {
    // sw.js answers the reload with the app itself; one retry only, so a broken worker cannot loop
    await navigator.serviceWorker.ready;
    const tries = Number(sessionStorage.getItem("lock-tries " + location.pathname) || 0);
    if (tries > 2) { sessionStorage.removeItem("lock-tries " + location.pathname); show("The app did not open. Close this tab and open the page again.", false); return; }
    sessionStorage.setItem("lock-tries " + location.pathname, tries + 1);
    location.reload();
  }
  try {
    if (!("serviceWorker" in navigator) || !window.crypto || !crypto.subtle) throw new Error("no worker");
    await navigator.serviceWorker.register("./sw.js");
    const lock = await (await fetch("lock.json", { cache: "no-store" })).json(), me = await LOGIN.me();
    const off = me && !lock.people.some(p => p.id === me.slot);
    if (me && !off) return void await enter();
    if (off) await LOGIN.leave();
    show(off ? "This login has been turned off. Type a new password." : "This page is private. Type the password you were given.", true);
    $("pw").focus();
    $("unlock").onsubmit = async e => {
      e.preventDefault();
      const button = document.querySelector("button");
      button.disabled = true; $("bad").textContent = "";
      try {
        if (await LOGIN.enter($("pw").value, lock)) { sessionStorage.removeItem("lock-tries " + location.pathname); return void await enter(); }
        $("bad").textContent = "That password is not right.";
      } catch (err) { $("bad").textContent = "Something went wrong. Try again."; }
      button.disabled = false;
    };
  } catch (err) {
    show("This browser cannot open the page. Use Chrome, Edge, Firefox or Safari, and not a private window.", false);
  }
})();
