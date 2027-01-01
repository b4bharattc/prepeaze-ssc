// Password -> data key, kept on this device for sw.js, which decrypts the app's files as the browser asks for them.
"use strict";
(async () => {
  const $ = id => document.getElementById(id);
  const unb64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
  const show = (text, form) => { $("say").textContent = text; $("unlock").hidden = !form; };
  const store = (mode, run) => new Promise((resolve, reject) => {
    const open = indexedDB.open("prepeaze-lock", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("k");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const request = run(open.result.transaction("k", mode).objectStore("k"));
      request.onsuccess = () => { open.result.close(); resolve(request.result); };
      request.onerror = () => { open.result.close(); reject(request.error); };
    };
  });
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
    const lock = await (await fetch("lock.json", { cache: "no-store" })).json();
    const name = lock.id;
    if (await store("readonly", s => s.get(name))) return void enter();
    show("This page is private. Type the password you were given.", true);
    $("pw").focus();
    $("unlock").onsubmit = async e => {
      e.preventDefault();
      const button = document.querySelector("button");
      button.disabled = true; $("bad").textContent = "";
      try {
        const base = await crypto.subtle.importKey("raw", new TextEncoder().encode($("pw").value.trim().toLowerCase()), "PBKDF2", false, ["deriveKey"]);
        const wrap = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: unb64(lock.salt), iterations: lock.iterations }, base,
          { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
        const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(lock.iv) }, wrap, unb64(lock.key));
        const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
        await store("readwrite", s => s.put(key, name));
        sessionStorage.removeItem("lock-tries " + location.pathname);
        await enter();
      } catch (err) {
        button.disabled = false;
        $("bad").textContent = err && err.name === "OperationError" ? "That password is not right." : "Something went wrong. Try again.";
      }
    };
  } catch (err) {
    show("This browser cannot open the page. Use Chrome, Edge, Firefox or Safari, and not a private window.", false);
  }
})();
