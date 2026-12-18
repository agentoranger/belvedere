// The kiosk page. Every screen is in one document, switching screens makes
// no request to the server, and a check-in is a single request at the end.
// Nothing a guest types is stored anywhere except in the form.

const page = document.body.dataset; // the version and NDA id of what the page shows
const screens = new Map([...document.querySelectorAll('main > section')].map((s) => [s.id, s]));
const $ = (selector) => document.querySelector(selector);
const form = $('#about form');
const question = form.querySelector('fieldset'); // the US person question
const agree = $('#agree');
const undo = $('#undo');
const notice = $('#notice');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

// How long a screen waits without a touch before the kiosk starts over, so
// that the next guest never sees the previous guest's details. The agreement
// waits longer: a guest who reads carefully touches nothing while reading.
const IDLE = {
  about: 60_000, expected: 60_000, agreement: 300_000, checkout: 60_000, done: 10_000,
};
const POLL = 30_000; // interval between polls of /healthz
const TRY_AGAIN = 'The request could not be completed. Please try again.';
const UNDO = 5_000; // how long the Done screen offers Undo
const PATIENCE = 10_000; // request timeout
const STALE = 3_600_000; // page age after which the page reloads itself

// The form's fields by the names the server uses, with the words that begin
// the message shown when the server rejects one.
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

function say(text) {
  notice.textContent = text;
  notice.hidden = !text;
}

// Sets the expected guest the form is filled in from, and whether that
// guest's host already answered the US person question, in which case the
// guest is not asked.
function from(id = '', answered = false) {
  expected = id;
  question.disabled = question.hidden = answered;
}

function arm() {
  clearTimeout(idleTimer);
  if (IDLE[current]) idleTimer = setTimeout(startOver, IDLE[current]);
}

// A touch, a key press or a scroll restarts the idle timer. The Done screen
// leaves on its own schedule, whatever is touched.
function touched() {
  if (current !== 'done') arm();
}

// What each screen does when it is shown.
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
  clearTimeout(undoTimer);
  show('welcome');
}

// Makes one request. The result is always an object: ok, the status, and the
// body if there is one. A request that got no response has status 0.
async function call(method, path, body) {
  try {
    const response = await fetch(path, {
      method,
      cache: 'no-store',
      signal: AbortSignal.timeout(PATIENCE),
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = response.status === 204 ? null : await response.json().catch(() => null);
    return { ok: response.ok, status: response.status, data };
  } catch {
    return { ok: false, status: 0, data: null };
  }
}

// Puts the newest NDA text into the page without reloading it, so that a
// guest who is partway through keeps what they typed. The text comes from a
// new request for the page itself: the server has no route for the text
// alone. Returns whether the page now matches what the server has.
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
  if (visit) visit.fields.nda = Number(page.nda);
  if (current === 'agreement') {
    watchEndOfText();
    say('The agreement has been updated. Please read it again.');
  }
  return true;
}

// Handles a rejected request. A kiosk that is no longer enrolled needs the
// page the server would send now, and an NDA text that was replaced needs
// the new text.
function problem(result) {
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
    say(TRY_AGAIN);
  }
}

// About you, then the agreement. The visit gets its id here, so that a
// retried request sends the same visit and the server stores it only once.
// The same form submitted again is the same visit: going Back and then
// Continue does not create a second one. A guest who is not asked the US
// person question sends no answer: the server uses the one their host gave.
function proceed() {
  const data = new FormData(form);
  const text = (key) => data.get(key).trim();
  const fields = {
    nda: Number(page.nda),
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

// I agree is enabled once the end of the text has been on screen, which is
// immediately when the text fits without scrolling.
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

// Only watchEndOfText disables or enables I agree: a new text that arrives
// while the check-in is pending keeps the button disabled when the request
// comes back.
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

// Shows a list of people to tap, as on the check-out and I am expected
// screens: first name and last initial, in the server's order, with a search
// box when there are more than twelve. When two open visits have the same
// label, each also shows its check-in time.
async function listNames(screen, path, key, tap) {
  const parts = ['input', '.names', '.lead'];
  const [search, names, nobody] = parts.map((s) => screens.get(screen).querySelector(s));
  search.value = '';
  search.hidden = true;
  nobody.hidden = true;
  const result = await call('GET', path);
  // Cleared only after the response, so that two overlapping calls do not
  // both add their names to the list.
  names.replaceChildren();
  if (current !== screen) return;
  if (!result.ok) {
    problem(result);
    return;
  }
  const people = result.data[key];
  const label = (p) => (p.initial ? `${p.first} ${p.initial}.` : p.first);
  const shared = Map.groupBy(people, label);
  for (const p of people) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label(p);
    button.dataset.find = label(p).toLowerCase();
    if (p.at && shared.get(label(p)).length > 1) {
      const since = document.createElement('small');
      since.textContent = `since ${p.at}`;
      button.append(since);
    }
    button.addEventListener('click', async () => {
      names.inert = true;
      await tap(p);
      names.inert = false;
    });
    names.append(button);
  }
  nobody.hidden = people.length > 0;
  search.hidden = people.length <= 12;
}

for (const search of document.querySelectorAll('input[type=search]')) {
  search.addEventListener('input', () => {
    const wanted = search.value.trim().toLowerCase();
    for (const button of search.nextElementSibling.children) {
      button.hidden = !button.dataset.find.includes(wanted);
    }
  });
}

// A tap on a name checks the guest out immediately. A visit that someone else
// closed a moment ago is closed all the same, so the guest gets the same
// goodbye, without Undo: this tap closed nothing.
async function checkOut(v) {
  const result = await call('POST', `/api/visits/${v.id}/checkout`);
  if (current !== 'checkout') return;
  if (result.ok || result.data?.error === 'not_open') {
    finish(`Goodbye, ${v.first}.`, 'Thank you for visiting.', result.ok ? v.id : null);
  } else {
    problem(result);
  }
}

// I am expected: a tap on a name fills in the form with what the guest's
// host entered before the visit. The guest reviews it, answers the rest and
// continues, and the check-in records which entry it used. A guest whose
// host also answered the US person question has nothing left to answer and
// goes straight to the agreement.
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

// The Done screen. After a check-out it offers Undo for a few seconds, for
// the guest who tapped the wrong name.
function finish(title, text, undoable = null) {
  $('#done-title').textContent = title;
  $('#done-text').textContent = text;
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

undo.addEventListener('click', async () => {
  undo.hidden = true;
  const result = await call('POST', `/api/visits/${checkedOut}/checkout/undo`);
  if (current !== 'done') return;
  $('#done-title').textContent = result.ok ? 'Check-out undone.' : 'Unable to undo the check-out.';
  $('#done-text').textContent = result.ok
    ? 'No guest was checked out.' : 'The guest remains checked out.';
  arm();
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

// The kiosk polls for the build, look and NDA text the server has. While
// nobody is using it, it reloads when one of them differs from what it shows,
// or when the page is an hour old, because the names it suggests came with
// the page. The hour is counted in both directions, so a clock that was set
// back delays that reload by an hour at most. While a guest is partway
// through, only a new NDA text is loaded, in place.
setInterval(async () => {
  // An error response says nothing about what this page should show: the
  // page stays, and polls again.
  const { ok, data } = await call('GET', '/healthz');
  if (!ok || !data?.version) return;
  // Another build, or another look: its colors, or the name on Welcome.
  const build = data.version !== page.version || data.look !== page.look;
  const text = String(data.nda) !== page.nda;
  if (current === 'welcome') {
    if (build || text || Math.abs(Date.now() - loaded) > STALE) location.reload();
  } else if (text && data.version === page.version) {
    renewAgreement();
  }
}, POLL);
