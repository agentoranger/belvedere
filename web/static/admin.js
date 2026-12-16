// The staff pages' one script. Every page is whole without it, and the
// server knows no other kind: a post is answered by a whole page. The script
// makes the page that asked into the one that answers, where it stands, so
// that nothing moves that did not change. The rest is asked for by attribute.
//
//   data-live="5"    the element is asked for again every five seconds
//   data-tail        and its text only grows: what is new is added at its end
//   data-confirm     a button's question, asked before its form is sent
//   data-copy="id"   a button that copies the text of that element
//   data-guard       a form whose changes are not left behind unasked
//   data-now         a form that is sent as soon as a field of it changes

// A page says by this class what only the script can do.
document.documentElement.classList.add('scripted');

const live = () => document.querySelectorAll('[data-live][id]');
const dialog = () => document.querySelector('dialog');
const read = async (answer) => new DOMParser().parseFromString(await answer.text(), 'text/html');

// The forms something was typed into that was not sent. One that asks to be
// guarded is not left behind unasked: by a link, by the window's close, or
// by another form's post, which is then the browser's to send and to ask of.
const touched = new WeakSet();
const unsent = (but) =>
  [...document.forms].some((form) => form !== but && touched.has(form) && 'guard' in form.dataset);
addEventListener('beforeunload', (event) => unsent() && event.preventDefault());
document.addEventListener('input', (event) => event.target.form && touched.add(event.target.form));
document.addEventListener('change', ({ target }) =>
  target.form?.hasAttribute('data-now') && target.form.requestSubmit());

// renew makes an element what the server's is and touches nothing that is
// so already: a box keeps its place, a button the cursor, a form what was
// typed into it. Children that are the same at either end stay. Between
// them, as many are renewed one for one, and any other number is replaced.
// A form that was typed into and differs is another form, replaced whole.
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
  let [first, last, end] = [0, was.length, is.length];
  while (first < Math.min(last, end) && was[first].isEqualNode(is[first])) first++;
  while (first < Math.min(last, end) && was[last - 1].isEqualNode(is[end - 1])) {
    [last, end] = [last - 1, end - 1];
  }
  const gone = was.slice(first, last);
  const come = is.slice(first, end);
  if (gone.length === come.length) return gone.forEach((node, i) => renew(node, come[i]));
  for (const node of come) old.insertBefore(node, was[last] ?? null);
  for (const node of gone) node.remove();
}

// Text that only grows lies in a box laid out from its end, which keeps to
// the newest line by itself. A reader who scrolled back keeps their place.
function grow(old, has) {
  const box = old.parentElement;
  const place = box.scrollTop && box.scrollHeight + box.scrollTop;
  if (has.startsWith(old.textContent)) old.append(has.slice(old.textContent.length));
  else old.textContent = has;
  if (place) box.scrollTop = place - box.scrollHeight;
}

// show makes the page into another. A new look is added behind the one it
// replaces, which goes when the new one is there: no moment is without one.
// What the page says of the last thing done is said anew, for its while.
function show(fresh) {
  const had = [...document.querySelectorAll('link[rel=stylesheet]')].at(-1);
  const has = fresh.querySelector('link[rel=stylesheet]');
  if (has && has.href !== had.href) had.after(Object.assign(has, { onload: () => had.remove() }));
  document.title = fresh.title || document.title;
  renew(document.body, fresh.body);
  const notices = document.querySelectorAll('body > :is(.ok, .problem)');
  for (const said of notices) said.replaceWith(said.cloneNode(true));
  follow();
}

// The live elements are the page itself, asked for again at its address:
// the server has no second way of saying what a page holds. Each is renewed
// from a copy, since renewing takes what it needs, and one that left the page
// leaves this one. Once none is left, the whole page is renewed from it.
let due;

function follow() {
  clearTimeout(due);
  const waits = [...live()].map((element) => Number(element.dataset.live) || 30);
  due = waits.length && setTimeout(look, Math.min(...waits) * 1000);
}

async function look(mine = due) {
  // Nobody reads a hidden page, and nothing changes under a question.
  if (document.hidden || dialog()?.open) return follow();
  const fresh10s = { cache: 'no-store', signal: AbortSignal.timeout(10_000) };
  const response = await fetch(location.href, fresh10s).catch(() => null);
  const fresh = response && (await read(response).catch(() => null));
  if (mine !== due) return; // a post was answered meanwhile, and its page stands
  // No answer, or a server starting again: the next look. A refusal: none.
  if (!fresh || !response.ok) return (!fresh || response.status >= 500) && follow();
  // Signed out, or another release's page and script: the browser's to show.
  const script = fresh.querySelector('script')?.getAttribute('src');
  const elsewhere = response.redirected || new URL(script, location).href !== import.meta.url;
  if (elsewhere) return location.replace(response.url);
  for (const old of live()) renew(old, fresh.getElementById(old.id)?.cloneNode(true));
  return live().length ? follow() : show(fresh);
}

follow();

// A post is sent from here as the form would send it, and its answer shown
// in place. A field may bear a form's own names: its attributes are read.
document.addEventListener('submit', async (event) => {
  const form = event.target;
  if (form.getAttribute('method') !== 'post' || unsent(form)) return;
  event.preventDefault();
  if (form.hasAttribute('aria-busy')) return; // one answer at a time
  const sent = new FormData(form, event.submitter);
  form.setAttribute('aria-busy', 'true');
  try {
    const body = form.getAttribute('enctype') ? sent : new URLSearchParams(sent);
    const response = await fetch(form.getAttribute('action'), { method: 'post', body });
    const fresh = await read(response);
    if (response.redirected) history.replaceState(null, '', response.url);
    // The form shows what the server answers, not what was typed into it.
    HTMLFormElement.prototype.reset.call(form);
    touched.delete(form);
    show(fresh);
  } catch {
    // No answer: the page, asked for again, says what holds.
    form.removeAttribute('aria-busy');
    location.reload();
  }
});

// A button that cannot be taken back asks first, in the layout's one
// dialog, where Cancel comes first: it is what Enter and Escape choose.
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
  // Where the browser does not allow it, the text is still there to select.
  const text = from?.value ?? from?.textContent;
  if (!from || (await navigator.clipboard.writeText(text).catch(() => true))) return;
  const label = button.querySelector('span');
  const was = (label.dataset.was ??= label.textContent);
  label.textContent = 'Copied';
  setTimeout(() => (label.textContent = was), 2_000);
});
