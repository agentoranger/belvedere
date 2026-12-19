// The enrollment page's script. A browser can lose its enrollment cookie, so
// it also holds a key pair whose private key no script can export; the kiosk's
// row stores the public key, and a valid signature gets a new cookie. A browser
// without a pair makes one, and the form sends the public key with the code.

const PATIENCE = 10_000; // request timeout
const AGAIN = 60_000; // interval between attempts to recover the cookie

const form = document.querySelector('form');

// Runs one request on the IndexedDB store of the key pair. Only IndexedDB
// keeps a non-exportable key object; text storage would need an exportable one.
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

// Signs the challenge and requests the cookie. Returns whether the pair still
// belongs to a kiosk (404 after a revoke or reset: the caller replaces it).
// Other failures retry at most once per load and per minute, counted both
// ways so a clock set back does not hold the next attempt off.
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
  // A browser that cannot keep a key pair relies on the cookie alone.
}
