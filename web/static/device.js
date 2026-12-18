// The tablet's key. A tablet's enrollment is stored in a cookie, and a browser
// can lose that cookie by itself. So the browser also holds a key pair whose
// private key no script can export, including this one, and the kiosk's row
// stores the public key. A valid signature gets the tablet a new cookie.
//
// This module is the script of the page that a device gets before it is
// enrolled. A browser that holds a key pair uses it to request the cookie.
// A browser that holds none generates a pair, and the enrollment form sends
// the public key along with the enrollment code.

const PATIENCE = 10_000; // request timeout
const AGAIN = 60_000; // interval between attempts to recover the cookie

const form = document.querySelector('form');

// Runs one request against the IndexedDB store that holds the key pair.
// IndexedDB stores a key object as it is. Storage that holds only text could
// store only a key that can be exported.
function kept(mode, ask) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('device', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const asked = ask(open.result.transaction('keys', mode).objectStore('keys'));
      asked.onerror = () => reject(asked.error);
      asked.onsuccess = () => resolve(asked.result);
    };
  });
}

const publicKey = async (pair) =>
  new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));

// Reloads the page every minute once the server responds, unless a code is being typed.
function again(seen = '') {
  setInterval(() => {
    const code = form.elements.code.value;
    const patient = { signal: AbortSignal.timeout(PATIENCE) };
    if (code === seen) fetch('/', patient).then((r) => r.ok && location.reload(), () => {});
    seen = code;
  }, AGAIN);
  return true;
}

// Signs the page's challenge and requests the cookie, which brings up the
// kiosk page. Returns whether the key pair still belongs to a kiosk. A pair
// that does not (the tablet was revoked, or the record was reset) is replaced
// by a new one. Any other failure is retried, at most once per page load and
// once per minute. The minute is counted in both directions, so a clock that
// was set back since the last attempt does not hold the next one off.
async function recover(pair) {
  if (Math.abs(Date.now() - sessionStorage.getItem('asked')) < AGAIN) return again();
  sessionStorage.setItem('asked', Date.now());
  const text = new TextEncoder().encode(document.body.dataset.challenge);
  const signature = await crypto.subtle.sign('Ed25519', pair.privateKey, text);
  const response = await fetch('/enroll/key', {
    method: 'POST',
    body: new Blob([await publicKey(pair), signature, text]),
    signal: AbortSignal.timeout(PATIENCE),
  }).catch(() => null);
  if (response?.ok) location.replace('/');
  else if (response?.status !== 404) again();
  return response?.status !== 404;
}

try {
  let pair = await kept('readonly', (keys) => keys.get('pair'));
  if (pair && !(await recover(pair))) pair = null;
  if (!pair) {
    pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
    await kept('readwrite', (keys) => keys.put(pair, 'pair'));
  }
  form.elements.key.value = btoa(String.fromCharCode(...(await publicKey(pair))));
} catch {
  // A browser that lacks support for the key pair is not an error: it relies
  // on the cookie alone.
}
