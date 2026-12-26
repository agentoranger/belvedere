// The kiosk page. Every screen is in one document, switching screens makes
// no request to the server, and a check-in is a single request at the end.
// Nothing a guest types is stored anywhere except in the form.

const page = document.body.dataset; // the version and the NDA's digest of what the page shows
const screens = new Map([...document.querySelectorAll('main > section')].map((s) => [s.id, s]));
const $ = (selector) => document.querySelector(selector);
const form = $('#about form');
const question = form.querySelector('fieldset'); // the US person question
const agree = $('#agree');
const undo = $('#undo');
const notice = $('#notice');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

// Idle time before a screen starts over, so the next guest never sees the last
// one's details. The agreement waits longer: a careful reader touches nothing.
const IDLE = {
  about: 60_000, expected: 60_000, agreement: 300_000, checkout: 60_000, done: 10_000,
};
const POLL = 30_000; // interval between polls of /healthz
const TRY_AGAIN = 'The request could not be completed. Please try again.';
const UNCONFIRMED = 'Please open Check out. If your name is listed, you are still checked in.';
const UNDO = 5_000; // how long the Done screen offers Undo
const PATIENCE = 10_000; // request timeout
const STALE = 3_600_000; // page age after which the page reloads itself

// The server's field names, with the words that begin a rejection message.
const FIELDS = {
  name: 'Your name',
  company: 'The company',
  email: 'The email address',
  host: 'The name of the person you are visiting',
  purpose: 'The purpose',
  us_person: 'An answer to the US person question',
};

const loaded = Date.now();
let current = 'welcome';
let idleTimer = 0;
let undoTimer = 0;
let visit = null; // the check-in being made: its id and its fields
let expected = ''; // the id of the expected guest the form was filled in from
let checkedOut = null; // the id of the visit the Done screen can undo

const firstName = (name) => name.trim().split(/\s+/)[0];
// Names are searched without their accents: "Zoe" finds "Zoë". The letters
// listed are mapped, because Unicode does not take them apart.
const LETTERS = { ł: 'l', ø: 'o', đ: 'd', ð: 'd', ı: 'i',
  æ: 'ae', œ: 'oe', ß: 'ss', þ: 'th' };
const plain = (text) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
  .replace(/[^ -~]/g, (letter) => LETTERS[letter] ?? letter);

function say(text) {
  notice.textContent = text;
  notice.hidden = !text;
}

// Sets the expected guest the form came from; answered hides the US person
// question, which the host answered.
function from(id = '', answered = false) {
  expected = id;
  question.disabled = question.hidden = answered;
}

function arm() {
  clearTimeout(idleTimer);
  if (IDLE[current]) idleTimer = setTimeout(startOver, IDLE[current]);
}

// Activity restarts the idle timer, except on Done, which keeps its schedule.
function touched() {
  if (current !== 'done') arm();
}

const entering = {
  // A form that was filled in for the guest is read first: no keyboard yet.
  about: () => expected || form.elements.name.focus(),
  // A guest who opens the list has not yet chosen an entry.
  expected: () => {
    from();
    listNames('expected', '/api/expected', 'guests', fillIn);
  },
  agreement: watchEndOfText,
  checkout: () => listNames('checkout', '/api/visits/open', 'visits', checkOut),
};

// text is the notice the screen shows when it comes up, if any.
function show(name, text = '') {
  const swap = () => {
    for (const [id, section] of screens) {
      section.hidden = id !== name;
      section.inert = id !== name;
    }
    current = name;
    say(text);
    scrollTo(0, 0);
    screens.get(name).querySelector('h1').focus();
    entering[name]?.();
    arm();
  };
  if (document.startViewTransition && !reducedMotion.matches) document.startViewTransition(swap);
  else swap();
}

function startOver() {
  form.reset();
  visit = null;
  checkedOut = null;
  from();
  for (const list of document.querySelectorAll('.names')) list.replaceChildren();
  for (const search of document.querySelectorAll('input[type=search]')) search.value = '';
  $('#who').textContent = $('#done-title').textContent = $('#done-text').textContent = '';
  show('welcome');
}

// Always resolves to { ok, status, data }; no response is status 0. An answer
// that cannot be read (another server's page) is not ok: it has no data to
// go on with.
async function call(method, path, body) {
  try {
    const response = await fetch(path, {
      method,
      cache: 'no-store',
      signal: AbortSignal.timeout(PATIENCE),
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = response.status === 204 ? null : await response.json().catch(() => undefined);
    return { ok: response.ok && data !== undefined, status: response.status, data };
  } catch {
    return { ok: false, status: 0, data: null };
  }
}

// Puts the newest NDA text in place, so a guest partway through keeps what
// they typed. It comes from the page itself (no route serves the text alone).
// Returns whether the page now matches the server.
async function renewAgreement() {
  let fresh;
  try {
    const response = await fetch('/', { cache: 'no-store', signal: AbortSignal.timeout(PATIENCE) });
    if (!response.ok) return false;
    fresh = new DOMParser().parseFromString(await response.text(), 'text/html');
  } catch {
    return false;
  }
  const text = fresh.querySelector('#nda');
  if (!text || fresh.body.dataset.version !== page.version) {
    location.reload(); // the attention page, or a page from another build
    return true;
  }
  if (fresh.body.dataset.nda === page.nda) return true;
  $('#nda').replaceChildren(...text.childNodes);
  page.nda = fresh.body.dataset.nda;
  if (visit) visit.fields.nda = page.nda;
  if (current === 'agreement') {
    watchEndOfText();
    say('The agreement has been updated. Please read it again.');
  }
  return true;
}

// text says what to do when the answer names no reason.
function problem(result, text = TRY_AGAIN) {
  const reason = result.data?.error;
  if (reason === 'unenrolled') {
    location.reload();
  } else if (reason === 'stale_nda') {
    renewAgreement().then((renewed) => renewed || say(TRY_AGAIN));
  } else if (reason === 'invalid' && FIELDS[result.data.field]) {
    // The host's advance answer went away with its entry: ask the guest after all.
    if (result.data.field === 'us_person') from(expected);
    show('about', `${FIELDS[result.data.field]} ${result.data.message}.`);
  } else if (reason === 'rate_limited') {
    say('Please wait a moment, then try again.');
  } else {
    // After a rollback, the earlier release cannot read what its successor's page sends.
    if (reason === 'invalid') renewAgreement();
    say(text);
  }
}

// About you, then the agreement. The visit gets its id here, so a retry is
// stored once, and an unchanged form (Back, then Continue) keeps it. A guest
// not asked the US person question sends no answer: the host's is used.
function proceed() {
  const data = new FormData(form);
  const text = (key) => data.get(key).trim();
  const fields = {
    nda: page.nda,
    name: text('name'),
    company: text('company'),
    email: text('email'),
    host: text('host'),
    purpose: text('purpose'),
    us_person: question.disabled ? undefined : data.get('us_person') === 'yes',
    expected: expected || undefined,
  };
  const same = JSON.stringify(visit?.fields) === JSON.stringify(fields);
  if (!same) visit = { id: crypto.randomUUID(), fields };
  const { name, company } = fields;
  $('#who').textContent = company ? `${name}, ${company}` : name;
  show('agreement');
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  proceed();
});

// Next on the tablet's keyboard arrives as Enter, which would submit the form.
form.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' || event.target.enterKeyHint !== 'next') return;
  event.preventDefault();
  event.target.closest('label').nextElementSibling.control.focus();
});

// I agree is enabled once the end of the text has been on screen.
let endOfText = null;
function watchEndOfText() {
  agree.disabled = true;
  $('#nda').scrollTop = 0;
  endOfText?.disconnect();
  endOfText = new IntersectionObserver(
    (entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        agree.disabled = false;
        endOfText.disconnect();
      }
    },
    { root: $('#nda') },
  );
  endOfText.observe($('#nda-end'));
}

// Only watchEndOfText sets I agree, so a text that arrives during the request
// keeps it disabled.
agree.addEventListener('click', async () => {
  agree.parentElement.inert = true; // no second tap and no way back while it is pending
  say('');
  const sent = visit;
  const result = await call('PUT', `/api/visits/${sent.id}`, sent.fields);
  agree.parentElement.inert = false;
  if (visit !== sent) return; // the kiosk started over meanwhile
  if (result.ok) {
    const thanks = `Thank you, ${firstName(sent.fields.name)}.`;
    finish(thanks, `You are checked in to see ${result.data.host}.`);
    return;
  }
  problem(result);
});

// A list of names to tap, in the server's order, with a search box past
// twelve. Open visits that share a label also show their check-in time.
let listing = 0; // counts the lists asked for
async function listNames(screen, path, key, tap) {
  const parts = ['input', '.names', '.lead', '.actions'];
  const [search, names, nobody, actions] = parts.map((s) => screens.get(screen).querySelector(s));
  search.value = '';
  search.hidden = true;
  nobody.hidden = true;
  const mine = ++listing;
  const result = await call('GET', path);
  // Only the newest answer counts: an older one that arrives late would
  // replace its names, or empty the list with its failure.
  if (mine !== listing) return;
  names.replaceChildren();
  if (current !== screen) return;
  if (!result.ok) {
    problem(result, 'The names could not be loaded. Please go back and try again.');
    return;
  }
  const people = result.data[key];
  const label = (p) => (p.initial ? `${p.first} ${p.initial}.` : p.first);
  const shared = Map.groupBy(people, label);
  for (const p of people) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label(p);
    button.dataset.find = plain(label(p));
    if (p.at && shared.get(label(p)).length > 1) {
      const since = document.createElement('small');
      since.textContent = `since ${p.at}`;
      button.append(since);
    }
    button.addEventListener('click', async () => {
      names.inert = actions.inert = true; // no second tap and no way back while it is pending
      await tap(p);
      names.inert = actions.inert = false;
    });
    names.append(button);
  }
  nobody.hidden = people.length > 0;
  search.hidden = people.length <= 12;
}

// A name is listed as "Jane D.", so only the first word typed is looked for:
// a guest who types their full name still finds their entry.
for (const search of document.querySelectorAll('input[type=search]')) {
  search.addEventListener('input', () => {
    const wanted = plain(firstName(search.value));
    for (const button of search.nextElementSibling.children) {
      button.hidden = !button.dataset.find.includes(wanted);
    }
  });
}

// A tap checks out at once. A visit closed elsewhere a moment ago gets the
// same goodbye, without Undo, since this tap closed nothing.
async function checkOut(v) {
  const result = await call('POST', `/api/visits/${v.id}/checkout`);
  if (current !== 'checkout') return;
  if (result.ok || result.data?.error === 'not_open') {
    finish(`Goodbye, ${v.first}.`, 'Thank you for visiting.', result.ok ? v.id : null);
  } else {
    problem(result);
  }
}

// I am expected: a tap fills in the form with what the host entered. A guest
// whose host also answered the US person question goes straight on to the
// agreement.
async function fillIn(guest) {
  const result = await call('GET', `/api/expected/${guest.id}`);
  if (current !== 'expected') return;
  if (result.ok) {
    for (const field of ['name', 'company', 'host', 'purpose']) {
      form.elements[field].value = result.data[field];
    }
    from(guest.id, result.data.answered);
    if (result.data.answered) proceed();
    else show('about');
  } else if (result.data?.error === 'not_expected') {
    show('about', 'This name is no longer on the list. Please complete the form.');
  } else {
    problem(result);
  }
}

// The Done screen; after a check-out it offers Undo for a few seconds. A name
// that ends a sentence can bring its own period or comma ("Dr.", "Doe,").
function finish(title, text, undoable = null) {
  $('#done-title').textContent = title.replace(/[.,]+$/, '.');
  $('#done-text').textContent = text.replace(/[.,]+$/, '.');
  checkedOut = undoable;
  undo.hidden = !undoable;
  clearTimeout(undoTimer);
  if (undoable) {
    undoTimer = setTimeout(() => {
      undo.hidden = true;
    }, UNDO);
  }
  show('done');
}

// The screen waits for the answer, then shows it for its full time. A guest who
// left it meanwhile would not learn that the undo failed.
undo.addEventListener('click', async () => {
  if (!checkedOut) return; // the screen has ended and is about to go
  undo.parentElement.inert = true; // no second tap and no way out while it is pending
  clearTimeout(idleTimer);
  const result = await call('POST', `/api/visits/${checkedOut}/checkout/undo`);
  undo.parentElement.inert = false;
  // Without the service's answer the outcome is unknown: it may have undone it.
  const [title, text] = result.ok ? ['Check-out undone.', 'You are still checked in.']
    : result.data?.error ? ['Unable to undo the check-out.', 'You remain checked out.']
      : ['The undo could not be confirmed.', UNCONFIRMED];
  finish(title, text);
});

for (const button of document.querySelectorAll('[data-go]')) {
  button.addEventListener('click', () => show(button.dataset.go));
}
for (const button of document.querySelectorAll('[data-reset]')) {
  button.addEventListener('click', startOver);
}
for (const type of ['pointerdown', 'keydown', 'input']) {
  addEventListener(type, touched, { passive: true });
}
addEventListener('scroll', touched, { passive: true, capture: true }); // a scroll does not bubble

// The kiosk polls for the server's build, look and NDA text. Idle, it reloads
// when one differs or the page is an hour old (its suggested names came with
// it), counted both ways so a clock set back cannot delay it. With a guest
// partway through, only a new NDA text is loaded, in place.
setInterval(async () => {
  // An error response leaves the page as it is.
  const { ok, data } = await call('GET', '/healthz');
  if (!ok || !data?.version) return;
  // Another build, or another look: its colors, or the name on Welcome.
  const build = data.version !== page.version || data.look !== page.look;
  const text = data.nda !== page.nda;
  if (current === 'welcome') {
    if (build || text || Math.abs(Date.now() - loaded) > STALE) location.reload();
  } else if (text && data.version === page.version) {
    renewAgreement();
  }
}, POLL);
