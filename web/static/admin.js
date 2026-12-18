// The single script of the staff pages. Every page works fully without it,
// and the server renders only full pages: it responds to a POST with a full
// page. The script updates the current page in place to match the response,
// so that nothing moves that did not change. Other behavior is enabled per
// element by attribute:
//
//   data-live="5"    the element is polled every five seconds
//   data-tail        its text only grows: new text is appended at the end
//   data-confirm     a button's confirmation question, asked before its form is submitted
//   data-copy="id"   a button that copies the text of the element with that id
//   data-guard       a form with unsubmitted changes is not left without confirmation
//   data-now         a form that is submitted as soon as one of its fields changes

// The stylesheet uses this class for what only works with the script.
document.documentElement.classList.add('scripted');

const live = () => document.querySelectorAll('[data-live][id]');
const dialog = () => document.querySelector('dialog');
const read = async (answer) => new DOMParser().parseFromString(await answer.text(), 'text/html');
// A page of this release names this script. Any other answer is for the browser
// to load: the web server's own error, or a page of the release that follows.
const ours = (page) => page.querySelector(`script[src="${new URL(import.meta.url).pathname}"]`);

// The forms with typed input that was not submitted. A form marked data-guard
// is not left without confirmation: not by a link, not by closing the window,
// and not by submitting another form. In the last case the script leaves the
// submission to the browser, which asks for the confirmation.
const touched = new WeakSet();
const unsent = (but) =>
  [...document.forms].some((form) => form !== but && touched.has(form) && 'guard' in form.dataset);
addEventListener('beforeunload', (event) => unsent() && event.preventDefault());
document.addEventListener('input', (event) => event.target.form && touched.add(event.target.form));
document.addEventListener('change', ({ target }) =>
  target.form?.hasAttribute('data-now') && target.form.requestSubmit());

// renew updates an element to match the server's version and leaves alone
// everything that already matches: a box keeps its scroll position, a button
// keeps the focus, and a form keeps what was typed into it. Matching children
// at the start and the end stay. Between them, if both sides have the same
// number of children, each is renewed one for one; otherwise they are
// replaced. A form that was typed into and differs is replaced whole.
function renew(old, now) {
  if (!now) return old.remove();
  if (old.isEqualNode(now)) return;
  const another = old.nodeType !== 1 || old.nodeName !== now.nodeName || touched.has(old);
  if (another) return old.replaceWith(now);
  for (const key of old.getAttributeNames()) if (!now.hasAttribute(key)) old.removeAttribute(key);
  for (const { name, value } of now.attributes) {
    if (old.getAttribute(name) !== value) old.setAttribute(name, value);
  }
  if ('tail' in old.dataset) return grow(old, now.textContent);
  const was = [...old.childNodes];
  const is = [...now.childNodes];
  const most = Math.min(was.length, is.length);
  let [first, tail] = [0, 0];
  while (first < most && was[first].isEqualNode(is[first])) first++;
  while (first + tail < most && was.at(-1 - tail).isEqualNode(is.at(-1 - tail))) tail++;
  const gone = was.slice(first, was.length - tail);
  const come = is.slice(first, is.length - tail);
  if (gone.length === come.length) return gone.forEach((node, i) => renew(node, come[i]));
  for (const node of come) old.insertBefore(node, was[was.length - tail] ?? null);
  for (const node of gone) node.remove();
}

// Text that only grows sits in a box laid out from its end, which keeps the
// newest line in view by itself. A reader who scrolled back keeps their place.
function grow(old, has) {
  const box = old.parentElement;
  const place = box.scrollTop && box.scrollHeight + box.scrollTop;
  if (has.startsWith(old.textContent)) old.append(has.slice(old.textContent.length));
  else old.textContent = has;
  if (place) box.scrollTop = place - box.scrollHeight;
}

// show replaces the page with another. A new stylesheet is inserted after the
// one it replaces, and the old one is removed once the new one has loaded, so
// the page is never unstyled. The notice about the last action stays the
// element it is, which a screen reader watches, and its time on the page
// starts again, so that it is shown for its full duration.
function show(fresh) {
  const had = [...document.querySelectorAll('link[rel=stylesheet]')].at(-1);
  const has = fresh.querySelector('link[rel=stylesheet]');
  if (has && has.href !== had.href) had.after(Object.assign(has, { onload: () => had.remove() }));
  document.title = fresh.title || document.title;
  renew(document.body, fresh.body);
  for (const run of document.getAnimations()) if (run.animationName === 'said') run.currentTime = 0;
  follow();
}

// The live elements are polled by requesting the whole page at its URL: the
// server has no other way to return part of a page. Each element is renewed
// from a copy, because renew moves the nodes it uses. An element that is no
// longer in the response is removed from this page. Once no live element is
// left, the whole page is renewed from the response.
let due;

function follow() {
  clearTimeout(due);
  const waits = [...live()].map((element) => Number(element.dataset.live) || 30);
  due = waits.length && setTimeout(look, Math.min(...waits) * 1000);
}

async function look(mine = due) {
  // Nobody reads a hidden page, and nothing changes while a dialog is open.
  if (document.hidden || dialog()?.open) return follow();
  const fresh10s = { cache: 'no-store', signal: AbortSignal.timeout(10_000) };
  const response = await fetch(location.href, fresh10s).catch(() => null);
  const fresh = response && (await read(response).catch(() => null));
  if (mine !== due) return; // a POST completed meanwhile, and its page wins
  // No response, or a 5xx from a restarting server: poll again. Any other
  // error status: stop polling.
  if (!fresh || !response.ok) return (!fresh || response.status >= 500) && follow();
  // Signed out, or not a page of this release: the browser loads it.
  if (response.redirected || !ours(fresh)) return location.replace(response.url);
  for (const old of live()) renew(old, fresh.getElementById(old.id)?.cloneNode(true));
  return live().length ? follow() : show(fresh);
}

follow();

// A POST form is submitted from here as the browser would submit it, and the
// response is shown in place. A field's name can shadow a property of the
// form, so the form's attributes are read instead.
document.addEventListener('submit', async (event) => {
  const form = event.target;
  if (form.getAttribute('method') !== 'post' || unsent(form)) return;
  event.preventDefault();
  if (form.hasAttribute('aria-busy')) return; // one request at a time
  const sent = new FormData(form, event.submitter);
  form.setAttribute('aria-busy', 'true');
  try {
    const body = form.getAttribute('enctype') ? sent : new URLSearchParams(sent);
    const response = await fetch(form.getAttribute('action'), { method: 'post', body });
    const fresh = await read(response);
    if (!ours(fresh)) throw new Error('not a page of this release');
    if (response.redirected) history.replaceState(null, '', response.url);
    // The form shows the server's values, not what was typed into it.
    HTMLFormElement.prototype.reset.call(form);
    touched.delete(form);
    show(fresh);
  } catch {
    // No response, or none to show in place: reload the page to show the current state.
    form.removeAttribute('aria-busy');
    location.reload();
  }
});

// A button whose action cannot be undone asks for confirmation first, in the
// layout's single dialog. Cancel is the first button there, because Enter and
// Escape select it.
document.addEventListener('click', async (event) => {
  const button = event.target.closest?.('[data-confirm], [data-copy]');
  if (button?.dataset.confirm && button.form.checkValidity()) {
    event.preventDefault();
    const asks = dialog();
    asks.querySelector('p').textContent = button.dataset.confirm;
    asks.querySelector('.danger').textContent = button.textContent.trim();
    asks.returnValue = '';
    asks.onclose = () => asks.returnValue === 'yes' && button.form.requestSubmit(button);
    return asks.showModal();
  }
  const from = document.getElementById(button?.dataset.copy);
  // Where the browser does not allow copying, the text is still there to select.
  const text = from?.value ?? from?.textContent;
  if (!from || (await navigator.clipboard.writeText(text).catch(() => true))) return;
  const label = button.querySelector('span');
  const was = (label.dataset.was ??= label.textContent);
  label.textContent = 'Copied';
  setTimeout(() => (label.textContent = was), 2_000);
});
