// The kiosk page: every screen is in the one document, moving between them
// asks the server for nothing, and a check-in is one request at the end.
// Nothing a guest types is kept anywhere but in the form.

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
// that the next guest never sees the last one's details. The agreement gets
// longer: a guest who reads carefully touches nothing while doing so.
const IDLE = {
  about: 60_000, expected: 60_000, agreement: 300_000, checkout: 60_000, done: 10_000,
};
const POLL = 30_000; // between looks at /healthz
const TRY_AGAIN = 'That did not go through. Please try again.';
const UNDO = 5_000; // how long the Done screen offers Undo
const PATIENCE = 10_000; // before a request is given up
const STALE = 3_600_000; // how old a page gets before it loads itself anew

// The form's fields as the server names them, in the words that start its
// reason for refusing one.
const FIELDS = {
  name: 'Your name',
  company: 'The company',
  email: 'The email address',
  host: 'The name of who you are visiting',
  purpose: 'The purpose',
  us_person: 'The US person question:',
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

// The expected guest the form is filled in from, and whether that guest's
// host answered the US person question ahead: the guest is then not asked.
function from(id = '', answered = false) {
  expected = id;
  question.disabled = question.hidden = answered;
}

function arm() {
  clearTimeout(idleTimer);
  if (IDLE[current]) idleTimer = setTimeout(startOver, IDLE[current]);
}

// A touch, a key or a scroll keeps the screen. The Done screen leaves on
// its own time whatever is touched.
function touched() {
  if (current !== 'done') arm();
}

// What a screen does when it comes up.
const entering = {
  // A form that was filled in for the guest is read first: no keyboard yet.
  about: () => expected || form.elements.name.focus(),
  // Whoever opens the list has not said yet which entry is theirs.
  expected: () => {
    from();
    listNames('expected', '/api/expected', 'guests', fillIn);
  },
  agreement: watchEndOfText,
  checkout: () => listNames('checkout', '/api/visits/open', 'visits', checkOut),
};

// text is what the screen has to say as it comes up, when it has something.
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

// One request. The answer is always an object: ok, the status, and the body
// when there is one. A request that got no answer has status 0.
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

// The newest NDA text, put into the page without loading it anew, so that a
// guest who is partway through keeps what they typed. It comes from the
// page itself, asked for again: the server has no route for the text alone.
// It answers whether the page now holds what the server has.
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
    location.reload(); // the attention page, or another build's page
    return true;
  }
  if (fresh.body.dataset.nda === page.nda) return true;
  $('#nda').replaceChildren(...text.childNodes);
  page.nda = fresh.body.dataset.nda;
  if (visit) visit.fields.nda = Number(page.nda);
  if (current === 'agreement') {
    watchEndOfText();
    say('This agreement was just updated. Please read it again.');
  }
  return true;
}

// What to do about a refusal. A kiosk that is no longer enrolled needs the
// page the server would send now, and an NDA text that was replaced needs
// the new text.
function problem(result) {
  const reason = result.data?.error;
  if (reason === 'unenrolled') {
    location.reload();
  } else if (reason === 'stale_nda') {
    renewAgreement().then((renewed) => renewed || say(TRY_AGAIN));
  } else if (reason === 'invalid' && FIELDS[result.data.field]) {
    // An answer given ahead went with its entry: the guest is asked after all.
    if (result.data.field === 'us_person') from(expected);
    show('about', `${FIELDS[result.data.field]} ${result.data.message}.`);
  } else if (reason === 'rate_limited') {
    say('Please wait a moment, then try again.');
  } else {
    say(TRY_AGAIN);
  }
}

// About you, then the agreement. The visit gets its id here, so that a
// retry of the request sends the same visit and the server stores it once.
// The same form again is the same visit: Back and Continue is no second one.
// A guest who is not asked the US person question sends no answer: the
// server has the one their host gave.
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

// I agree works once the end of the text has been on screen, which is at
// once when the text fits without scrolling.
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

agree.addEventListener('click', async () => {
  agree.disabled = true;
  agree.parentElement.inert = true; // no way back while the check-in is out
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
  agree.disabled = false;
  problem(result);
});

// A list of people to tap, as the check-out and the I am expected screens
// show one: first name and last initial, in the server's order, with a
// search box past twelve. Two open visits with the same label also show
// when they checked in.
async function listNames(screen, path, key, tap) {
  const parts = ['input', '.names', '.lead'];
  const [search, names, nobody] = parts.map((s) => screens.get(screen).querySelector(s));
  search.value = '';
  search.hidden = true;
  nobody.hidden = true;
  const result = await call('GET', path);
  // Emptied only now: two calls that overlap each fill the list once.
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

// A tap on a name checks out at once. A visit that someone else closed a
// moment ago is closed all the same, so the guest gets the same goodbye.
async function checkOut(v) {
  const result = await call('POST', `/api/visits/${v.id}/checkout`);
  if (current !== 'checkout') return;
  if (result.ok) {
    finish(`Goodbye, ${v.first}.`, 'Thank you for visiting.', v.id);
  } else if (result.data?.error === 'not_open') {
    finish(`Goodbye, ${v.first}.`, 'Thank you for visiting.');
  } else {
    problem(result);
  }
}

// I am expected: a tap on a name fills the form in with what the guest's
// host entered ahead of the visit. The guest reads it over, answers the
// rest and goes on, and the check-in says which entry it used. A guest
// whose host answered the US person question too has nothing left to
// answer, and goes straight to the agreement.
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
    show('about', 'That name is no longer on the list. Please fill in the form.');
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
  $('#done-title').textContent = result.ok ? 'Undone.' : 'It was too late to undo.';
  $('#done-text').textContent = result.ok ? 'Nobody was checked out.' : 'The check-out stands.';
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

// The kiosk asks which build, look and NDA text the server has. While nobody is
// using it, it loads itself anew when one of them is not what it shows, or when
// the page is an hour old: the names it suggests came with the page. While
// a guest is partway through, only a new NDA text is brought in, in place.
setInterval(async () => {
  // A server that answers with a problem of its own says nothing about what
  // this page should show: the page stays, and asks again.
  const { ok, data } = await call('GET', '/healthz');
  if (!ok || !data?.version) return;
  // Another build, or another look: its colors, or the name on Welcome.
  const build = data.version !== page.version || (data.look ?? page.look) !== page.look;
  const text = String(data.nda) !== page.nda;
  if (current === 'welcome') {
    if (build || text || Date.now() - loaded > STALE) location.reload();
  } else if (text && data.version === page.version) {
    renewAgreement();
  }
}, POLL);
