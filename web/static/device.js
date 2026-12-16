// The tablet's key. A tablet's enrollment rides in a cookie, and a browser
// can lose a cookie alone. So the browser also holds a key pair whose private
// half no script can read out, this one included, and the kiosk's row holds
// the public half: a signature gets the tablet a new cookie. This module is
// the script of the page a device that is not enrolled gets. A browser that
// holds a pair asks for the cookie with it. One that holds none makes one,
// which the enrolling form sends along with the code.

const PATIENCE = 10_000; // before a request is given up
const AGAIN = 60_000; // between two tries to get the cookie back

const form = document.querySelector('form');

// One request of the one place the pair is kept. IndexedDB takes a key as it
// is; storage that holds text could only keep one that can be read out.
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

// A new page each minute, once the server answers, unless a code is being typed.
function again(seen = '') {
  setInterval(() => {
    const code = form.elements.code.value;
    const patient = { signal: AbortSignal.timeout(PATIENCE) };
    if (code === seen) fetch('/', patient).then((r) => r.ok && location.reload(), () => {});
    seen = code;
  }, AGAIN);
  return true;
}

// Signs the page's challenge and asks for the cookie, with which the kiosk's
// page comes up. It answers whether the pair is still a kiosk's: one that is
// not (the tablet was revoked, the record reset) makes way for a new one.
// Any other failure is tried again: one try to a page and a minute.
async function recover(pair) {
  if (Date.now() - sessionStorage.getItem('asked') < AGAIN) return again();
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
  // A browser without the means is no error: it has the cookie alone.
}
