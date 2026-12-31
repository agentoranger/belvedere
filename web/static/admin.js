// The staff pages' script. Every page works without it; the server answers a
// POST with a full page, which the script applies in place so nothing that did
// not change moves. Other behavior is per element, by attribute:
//
//   data-live="5"    the element is polled every five seconds
//   data-tail        its text only grows: new text is appended at the end
//   data-confirm     a button's confirmation question, asked before its form is submitted
//   data-copy="id"   a button that copies the text of the element with that id
//   data-guard       a form with unsaved changes is not left without confirmation;
//                    it can name how the actions of forms that may go ahead begin
//   data-now         a form, or one field, whose form is submitted as soon as a field of it
//                    changes, by the form's preview button if it has one
//   data-off="sel"   a choice disabled while a field of its form matching sel is checked
//   data-plain       a form the browser submits itself, at once, and shows the answer
//   data-tabs        a group of tabs: the address's fragment names the selected one
//   data-part        a tab's part of a data-guard form, marked while it holds unsaved input
//   data-left="s"    its text counts down that many seconds

// The stylesheet uses this class for what only works with the script.
document.documentElement.classList.add('scripted');
// The server writes every time in the reader's zone, which only the browser knows.
document.cookie = `zone=${Intl.DateTimeFormat().resolvedOptions().timeZone};path=/admin;secure`;

const live = () => document.querySelectorAll('[data-live][id]');
// A page is given up after ten seconds. A POST can take minutes.
const load = (address, how = { signal: AbortSignal.timeout(10_000) }) => fetch(address, how)
  .then(async (reply) => [reply, new DOMParser().parseFromString(await reply.text(), 'text/html')]);
// A page of this release names this script. Any other answer (the web server's
// error, a page of the next release) is for the browser to load.
const ours = (page) => page.querySelector(`script[src="${new URL(import.meta.url).pathname}"]`);

// The forms with unsaved input. A data-guard form is not left without
// confirmation, by a link, closing the window, or submitting another form (the
// script leaves that submission to the browser, which asks). A form whose action
// begins as it names goes ahead: the answer to it, unless it is the sign-in page
// or an error, leaves the input as it is. Nor is a page with two POSTs unanswered:
// the second waits for its turn and is not sent yet.
const touched = new WeakSet();
let unanswered = 0;
const guards = (form) => touched.has(form) && 'guard' in form.dataset;
const unsent = (but) => [...document.forms].some((form) => form !== but && guards(form)
  && !but?.getAttribute('action')?.startsWith(form.dataset.guard || ' '));
addEventListener('beforeunload', (event) => (unsent() || unanswered > 1) && event.preventDefault());
// The data-part that holds the input is marked data-changed, by which the style
// sheet marks its tab: one Save sends every part, also those out of view.
document.addEventListener('input', ({ target }) => target.form && touched.add(target.form)
  && guards(target.form) && target.closest('[data-part]')?.toggleAttribute('data-changed', true));
// A data-now form's answer is a new page, whose refusals follow() applies. A
// field that belongs to its form from outside it is that form's all the same.
document.addEventListener('change', ({ target: { form, dataset } }) => ('now' in dataset
  || form?.hasAttribute('data-now') ? form.requestSubmit(form.elements.preview) : refuse()));

// A choice marked data-off="selector" is disabled, and so not sent, while a
// field of its form matching the selector is checked: the server would refuse
// it. It keeps its tick, so a switch back finds it as it was; a group whose
// selected radio button is refused sends nothing, which the server reads as
// its first choice.
const refuse = () => document.querySelectorAll('[data-off]').forEach((input) =>
  (input.disabled = Boolean(input.form.querySelector(`${input.dataset.off}:checked`))));

// A tab is a radio button in a data-tabs group. The address's fragment names
// the selected one as name=value, so a reload opens on it and a link leads to it.
document.addEventListener('change', ({ target }) => target.closest('[data-tabs]')
  && history.replaceState(null, '', `#${target.name}=${target.value}`));
addEventListener('hashchange', follow);

// A data-left element counts its seconds down from when the script first saw
// them, by this browser's clock alone, which need not agree with the server's.
// A renewed element has lost data-end and counts from the server's new number.
const count = () => document.querySelectorAll('[data-left]').forEach((timer) => {
  const [now, said] = [Date.now() / 1000, timer.dataset];
  const rest = Math.max(0, Math.round((said.end ??= now + Number(said.left)) - now));
  timer.textContent = `within ${Math.floor(rest / 60)}:${String(rest % 60).padStart(2, '0')}`;
});
setInterval(count, 1_000);

// renew updates an element to the server's version, leaving what matches, so
// scroll, focus and typed input survive. Matching children at both ends stay;
// between them, equal counts are renewed one for one, else replaced. A typed-in
// form that differs is replaced whole, but one that guards its changes stays, as
// does one still busy, which has its own answer. What the reader opened stays
// open, and a part stays marked as changed until its form is saved.
function renew(old, now) {
  if (old.isEqualNode(now) || old.ariaBusy || guards(old)) return;
  if (!old.tagName || old.tagName !== now.tagName || touched.has(old)) return old.replaceWith(now);
  const kept = (key) => ['open', 'data-changed'].includes(key) || now.hasAttribute(key);
  for (const key of old.getAttributeNames()) if (!kept(key)) old.removeAttribute(key);
  // An attribute set again, even to its value, can reload what it names.
  const changed = [...now.attributes].filter(({ name, value }) => old.getAttribute(name) !== value);
  for (const { name, value } of changed) old.setAttribute(name, value);
  if ('tail' in old.dataset) return grow(old, now.textContent);
  const [gone, come] = [[...old.childNodes], [...now.childNodes]];
  while (gone[0]?.isEqualNode(come[0])) [gone, come].forEach((all) => all.shift());
  const first = gone[0] ?? null;
  while (gone.at(-1)?.isEqualNode(come.at(-1))) [gone, come].forEach((all) => all.pop());
  if (gone.length === come.length) return gone.forEach((node, i) => renew(node, come[i]));
  for (const node of come) old.insertBefore(node, first);
  for (const node of gone) node.remove();
}

// Growing text sits in a box laid out from its end, keeping the newest line in
// view; a reader who scrolled back keeps their place.
function grow(old, has) {
  const box = old.parentElement;
  const place = box.scrollTop && box.scrollHeight + box.scrollTop;
  if (has.startsWith(old.textContent)) old.append(has.slice(old.textContent.length));
  else old.textContent = has;
  if (place) box.scrollTop = place - box.scrollHeight;
}

// show replaces the page. The old stylesheet goes once the new one loads, so
// the page is never unstyled. The action notice stays the same element, which
// a screen reader watches, and its animation restarts for its full duration.
function show(fresh) {
  const had = [...document.querySelectorAll('link[rel=stylesheet]')].at(-1);
  const has = fresh.querySelector('link[rel=stylesheet]');
  if (has && has.href !== had.href) had.after(Object.assign(has, { onload: () => had.remove() }));
  document.title = fresh.title || document.title;
  renew(document.body, fresh.body);
  for (const run of document.getAnimations()) if (run.animationName === 'said') run.currentTime = 0;
  follow();
}

// Live elements are polled by fetching the whole page (no route returns part
// of one) from its own path: the address of a form that the browser submitted
// may answer no GET. Each is renewed from a copy since renew moves nodes. One
// missing from the response gives way to an empty text. As soon as one is live
// no longer, what it waited for is there, and the whole page is renewed.
let due;

// follow runs whenever the page is in place: loaded, shown or polled.
function follow() {
  refuse();
  count();
  const [, name, value] = /^#(\w+)=(\w+)$/.exec(location.hash) ?? [];
  const tab = document.querySelector(`[data-tabs] [name="${name}"][value="${value}"]`);
  if (tab) tab.checked = true;
  clearTimeout(due);
  const waits = [...live()].map((element) => Number(element.dataset.live) || 30);
  due = waits.length && setTimeout(look, Math.min(...waits) * 1000);
}

async function look(mine = due) {
  // Nobody reads a hidden page. Shown again, it can be hours old, so it is polled at once.
  if (document.hidden) await new Promise((shown) => (document.onvisibilitychange = shown));
  const [response, fresh] = await load(document.body.dataset.path).catch(() => []);
  // A POST completed meanwhile, and its page wins, or a question is open, and
  // nothing changes under it: poll again.
  if (mine !== due || document.querySelector('dialog[open]')) return follow();
  // No response or a 5xx (a restart): poll again. Another error: stop.
  if (!fresh || !response.ok) return (!fresh || response.status >= 500) && follow();
  // Signed out, or not a page of this release: the browser loads it.
  if (response.redirected || !ours(fresh)) return location.replace(response.url);
  const polled = live();
  for (const old of polled) renew(old, fresh.getElementById(old.id)?.cloneNode(true) ?? new Text());
  return live().length < polled.length ? show(fresh) : follow();
}

follow();

// A POST form is submitted as the browser would, and the response shown in
// place. A field's name can shadow a form property, so attributes are read.
// Each POST waits for the answer to the one before: of two on their way at
// once, the page rendered first could arrive last and hide what the other
// saved. Sign out is data-plain: it must not wait, and no answer that arrives
// later may show a staff page again.
let turn = Promise.resolve();

document.addEventListener('submit', async (event) => {
  const form = event.target;
  if (form.getAttribute('method') !== 'post' || 'plain' in form.dataset || unsent(form)) return;
  event.preventDefault();
  if (form.hasAttribute('aria-busy')) return; // one request at a time
  const sent = new FormData(form, event.submitter);
  const body = form.getAttribute('enctype') ? sent : new URLSearchParams(sent);
  const send = () => load(form.getAttribute('action'), { method: 'post', body }).catch(() => []);
  form.setAttribute('aria-busy', 'true');
  unanswered++;
  // The layout's two notices are emptied, so a screen reader announces the
  // answer even when it repeats the last one.
  for (const said of document.querySelectorAll('p:has(+ .ok), p + .ok')) said.textContent = '';
  const [response, fresh] = await (turn = turn.then(send));
  unanswered--;
  // Nothing to show in place: reload to show the current state. Not at once,
  // since Firefox ends a POST when the reader leaves the page, and a reload
  // would then take the place of the page they asked for.
  if (!fresh || !ours(fresh)) return setTimeout(() => location.reload(), 2_000);
  form.removeAttribute('aria-busy');
  // An open question is about the page as it is, so the answer waits for it.
  const asks = document.querySelector('dialog[open]');
  if (asks) await new Promise((done) => asks.addEventListener('close', done, { once: true }));
  if (response.redirected) history.replaceState(null, '', response.url);
  // The form shows the server's values, not what was typed into it. After a
  // refusal and a preview they are not stored, so the form is still unsaved.
  // Another error is not a refusal: it can follow a change that was stored.
  HTMLFormElement.prototype.reset.call(form);
  const typed = touched.delete(form);
  show(fresh);
  const unsaved = typed && (response.status === 400 || event.submitter?.name === 'preview');
  if (unsaved) return touched.add(form);
  // Saved: no part of the form, which is one itself or holds them, stays marked.
  const marked = form.parentElement?.querySelectorAll('[data-changed]') ?? [];
  for (const part of marked) part.removeAttribute('data-changed');
});

// A data-confirm button asks first, in the layout's dialog, whose first button
// is Cancel because Enter and Escape select it.
document.addEventListener('click', async (event) => {
  const button = event.target.closest?.('[data-confirm], [data-copy]');
  if (button?.dataset.confirm && button.form.checkValidity()) {
    event.preventDefault();
    const asks = document.querySelector('dialog');
    asks.querySelector('p').textContent = button.dataset.confirm;
    asks.querySelector('.danger').textContent = button.textContent.trim();
    asks.returnValue = '';
    asks.onclose = () => asks.returnValue === 'yes' && button.form.requestSubmit(button);
    return asks.showModal();
  }
  const from = document.getElementById(button?.dataset.copy);
  if (!from) return;
  // Where the browser does not allow copying, the text is still there to select.
  const copied = navigator.clipboard.writeText(from.value ?? from.textContent);
  const label = button.querySelector('span');
  const was = (label.dataset.was ??= label.textContent);
  label.textContent = await copied.then(() => 'Copied', () => 'Not copied');
  setTimeout(() => (label.textContent = was), 2_000);
});
