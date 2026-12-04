"""One self-contained HTML page from review.build(): no network, no external files, same input gives same bytes.

Tabs: Start here (verdict, first actions, hygiene, what was not read), To do (one task per rule: check, then change),
Workloads (ranked, each with why its resources belong together, a flow drawing and the first thing to check), Cost
(spend, savings, log storage), Security (Prowler's failed checks, when given), All findings (filters and decisions),
Can't see (denied calls), Decisions. Long lists are paged in the browser. Without JavaScript every tab and every item
shows, one after another.
"""

import re
from datetime import date
from html import escape, unescape

TIERS = {
    1: ("Failing, nobody alerted", "Failed in the last 7 days, and nobody is alerted."),
    2: ("Nobody would be alerted", "Running with traffic, but a failure would go unnoticed; some failed earlier in the window."),
    3: ("Failing, alarmed", "Someone should already know; check that they do."),
    4: ("Configuration", "Costs money or hides problems; not urgent."),
    5: ("Idle", "No traffic, no trigger, no stack. Confirm with the owner before deleting."),
    0: ("Can't check", "This caller cannot read what decides these. They are not passes."),
}
ORDER = (1, 2, 3, 4, 5, 0)
FAILURES = {"LAMBDA_ERRORS", "LAMBDA_THROTTLES", "SQS_MESSAGE_AGE", "DLQ_HAS_MESSAGES", "ECS_UNSTABLE", "ELB_NO_HEALTHY_TARGET"}

ACTIONS = {
    "LAMBDA_ERRORS": "Find out why these functions fail",
    "DLQ_HAS_MESSAGES": "Deal with messages waiting in dead-letter queues",
    "SQS_MESSAGE_AGE": "Find out why these queues fall behind",
    "ECS_UNSTABLE": "Fix services running below their desired count",
    "LAMBDA_THROTTLES": "Give throttled functions room",
    "LAMBDA_NOT_OBSERVED": "Add an alarm someone receives to running functions",
    "DLQ_NOT_OBSERVED": "Add an alarm someone receives to dead-letter queues",
    "ECS_NOT_OBSERVED": "Add an alarm someone receives to running services",
    "LAMBDA_TIMEOUT_PRESSURE": "Check functions that run close to their timeout",
    "LAMBDA_ASYNC_FAILURE": "Catch events that still fail after retries",
    "LAMBDA_RUNTIME": "Move functions off deprecated runtimes",
    "LOG_RETENTION": "Set how long logs are kept",
    "S3_LIFECYCLE": "Add lifecycle rules to buckets",
    "SQS_DLQ": "Give queues a dead-letter queue",
    "ECS_INSIGHTS": "Turn on Container Insights",
    "ECS_NO_LOGS": "Give every container a log driver",
    "LAMBDA_PC_UNUSED": "Cut provisioned concurrency nobody uses",
    "ELB_NO_HEALTHY_TARGET": "Fix load balancers whose targets are all unhealthy",
    "ELB_NO_TARGETS": "Delete load balancers with nothing behind them",
    "LAMBDA_TRACING": "Turn on tracing",
    "IDLE": "Confirm and delete idle resources",
    "ALARM_TOPIC_UNVERIFIED": "Ask who receives these alarm topics",
}
TYPE_NAMES = {"function": "function", "queue": "queue", "topic": "topic", "log_group": "log group", "bucket": "bucket",
              "cluster": "ECS cluster", "service": "ECS service", "outside": "trigger", "load_balancer": "load balancer",
              "instance": "EC2 instance", "volume": "EBS volume", "address": "Elastic IP"}
PAGE = {"resources": 8, "workloads": 10, "findings": 25, "table": 15}  # items per page in the browser
ALONE = "Not connected to anything"  # review.STANDALONE
# edge kind -> (label on the arrow, verb in the sentence below the drawing)
LINKS = {"triggers": ("triggers", "triggers"), "dead-letter": ("failures", "sends failed messages to"),
         "destination OnFailure": ("failures", "sends failed events to"), "destination OnSuccess": ("results", "sends results to"),
         "runs in": ("runs in", "runs in"), "notifies": ("notifies", "notifies"), "subscription": ("delivers", "delivers to"),
         "pipe": ("pipe", "pipes to"), "routes to": ("routes", "routes requests to"),
         "attached to": ("attached", "is attached to")}
SEVERITY_CLASS = {"Critical": "t1", "High": "t2", "Medium": "t3", "Low": "t4"}

CSS = """
:root{--paper:#eef2f1;--sheet:#fff;--ink:#14212b;--muted:#596872;--line:#d3dbde;--act:#0e5e6f;--wash:#f6f8f8;
--t1:#c21f32;--t2:#d9622b;--t3:#b7871a;--t4:#44718f;--t5:#6e8b57;--t0:#7357a6;--none:#a9b4b9;
--head:"Bahnschrift","DIN Alternate","DIN 2014","Barlow Semi Condensed","Arial Narrow",sans-serif;
--body:"Segoe UI",system-ui,-apple-system,Roboto,sans-serif;--mono:"Cascadia Mono",Consolas,ui-monospace,monospace}
*{box-sizing:border-box}html{background:var(--paper)}
body{margin:0;font:15px/1.5 var(--body);color:var(--ink)}
.wrap{max-width:1180px;margin:0 auto;padding:0 28px}
header{background:var(--sheet);border-bottom:1px solid var(--line);padding:22px 0 0}
.where{color:var(--muted);font-size:13px;margin:0}
h1{font:600 clamp(26px,3.4vw,38px)/1.12 var(--head);letter-spacing:-.01em;margin:8px 0 6px;max-width:30em}
h1 a{color:inherit;text-decoration-thickness:2px;text-underline-offset:5px}
.sub{color:var(--muted);margin:0 0 16px;max-width:62em}
.triage{display:block;width:100%;height:22px;border-radius:3px;overflow:hidden}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;margin:10px 0 0;padding:0;list-style:none}
.legend button{border:0;background:none;padding:2px 0;font:14px var(--body);color:var(--ink);cursor:pointer;display:flex;gap:7px;align-items:center}
.legend button:hover span.n{text-decoration:underline}.legend .n{font:600 16px var(--head)}
.sw{width:11px;height:11px;border-radius:2px;display:inline-block;flex:none}
nav.tabs{display:flex;gap:4px;margin-top:18px;overflow-x:auto}
nav.tabs button{font:500 15px var(--head);letter-spacing:.01em;border:0;background:none;color:var(--muted);padding:10px 14px 11px;
border-bottom:3px solid transparent;cursor:pointer;white-space:nowrap}
nav.tabs button[aria-selected=true]{color:var(--ink);border-bottom-color:var(--act)}
nav.tabs .c{font-weight:400;color:var(--muted);margin-left:5px}
main{padding:26px 0 60px}.js .panel{display:none}.js .panel.on{display:block}
.panel>h2:first-child{margin-top:0}
h2{font:600 24px/1.2 var(--head);margin:38px 0 6px}h3{font:600 18px/1.3 var(--head);margin:0}
h4{font:600 15px/1.3 var(--head);margin:0 0 6px}
.lead{color:var(--muted);margin:0 0 14px;max-width:62em}
.cols{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:36px}
ol.first{margin:0;padding:0;list-style:none;counter-reset:a}
ol.first li{counter-increment:a;display:grid;grid-template-columns:34px 1fr;gap:4px 10px;padding:12px 0;border-top:1px solid var(--line)}
ol.first li::before{content:counter(a);font:600 22px/1 var(--head);color:var(--muted);padding-top:2px}
ol.first a{font-weight:600;color:var(--ink)}.small{font-size:13px;color:var(--muted)}
dl.read{display:grid;grid-template-columns:auto 1fr;gap:8px 16px;margin:0 0 6px}
dl.read dt{font:600 15px/1.4 var(--head)}dl.read dd{margin:0}
.hyg{display:grid;grid-template-columns:minmax(150px,1fr) 2fr auto;gap:10px 14px;align-items:center}
.meter{height:10px;background:#dfe6e8;border-radius:2px;display:flex;overflow:hidden}.meter i{display:block;height:100%}
.ratio{font:500 14px var(--head);white-space:nowrap;text-align:right}
.keys{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12px;color:var(--muted);margin:6px 0 0}
table{width:100%;border-collapse:collapse;background:var(--sheet);border:1px solid var(--line)}
th,td{text-align:left;vertical-align:top;padding:9px 10px;border-top:1px solid var(--line)}
th{font:500 13px var(--head);color:var(--muted);background:var(--wash)}
td.name{word-break:break-all;min-width:160px}
code{font:12.5px/1.45 var(--mono);word-break:break-all}
.pill{display:inline-block;font-size:12px;line-height:18px;border-radius:9px;padding:0 8px;margin:2px 4px 2px 0;
background:#f1f4f5;border:1px solid var(--line);white-space:nowrap}
.pill.t1{border-color:var(--t1);color:var(--t1)}.pill.t2{border-color:var(--t2);color:#a6461a}.pill.t3{border-color:var(--t3);color:#806008}
.pill.t4{border-color:var(--t4);color:var(--t4)}.pill.t5{border-color:var(--t5);color:#55703f}.pill.t0{border-color:var(--t0);color:var(--t0)}
.pill.recent{background:#fff3df;border-color:#e6b467}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--none);flex:none;margin-top:6px}
.dot.t1{background:var(--t1)}.dot.t2{background:var(--t2)}.dot.t3{background:var(--t3)}
.dot.t4{background:var(--t4)}.dot.t5{background:var(--t5)}.dot.t0{background:var(--t0)}
button{font:inherit;cursor:pointer}
.btn{font-size:13px;padding:4px 11px;border:1px solid #9fb0b6;border-radius:4px;background:var(--sheet);color:var(--ink)}
.btn.primary{background:var(--act);border-color:var(--act);color:#fff;font-weight:600}
.btn:hover{border-color:var(--act)}.btn:disabled{opacity:.45;cursor:default}
details{margin:10px 0}summary{cursor:pointer;color:var(--act)}
.fold{margin:0}.fold>summary{list-style:none;color:var(--ink)}.fold>summary::-webkit-details-marker{display:none}
.fold>summary::before{content:"";width:0;height:0;margin-top:7px;border:5px solid transparent;border-right:0;
border-left:7px solid var(--muted);transition:transform .15s;transform-origin:2px 5px}
.fold[open]>summary::before{transform:rotate(90deg)}
.fold>summary:hover h3,.fold>summary:hover b{text-decoration:underline}
details.task,details.wl{background:var(--sheet);border:1px solid var(--line);margin:0 0 8px}
details.task>summary,details.wl>summary{display:grid;grid-template-columns:8px 10px minmax(0,1.2fr) minmax(0,1fr);
gap:4px 12px;align-items:start;padding:14px 18px}
details.task>summary{grid-template-columns:8px 10px minmax(0,1fr) auto}
details.task[open]>summary,details.wl[open]>summary{border-bottom:1px solid var(--line)}
.aside{display:grid;gap:2px;justify-items:start}
.body{padding:6px 18px 18px}.body>p{max-width:62em}
.steps{display:grid;grid-template-columns:1fr 1fr;gap:12px 20px;margin:14px 0}
.step{background:var(--wash);border:1px solid var(--line);padding:12px 14px}.step p{margin:0 0 8px}
.cmdline{margin:3px 0}.cmdline .small{display:inline-block;min-width:4.2em;margin-right:4px}
.warn{font-size:13px;color:#7a4a00;background:#fff6e6;border:1px solid #f0d19a;padding:6px 10px;margin:10px 0}
.body table,.wl table{border:0;border-bottom:1px solid var(--line)}
.flow{overflow-x:auto;margin:12px 0}.flow svg{display:block}
.reason{font-size:13px;color:var(--muted);margin:2px 0 0}
.first-step{background:var(--wash);border:1px solid var(--line);padding:10px 14px;margin:12px 0}
.first-step p{margin:0 0 6px}
.analysis{border:1px solid #c9b8e6;background:#faf7ff;padding:12px 16px;margin:12px 0}.analysis p{margin:4px 0 8px;max-width:62em}
.analysis .by{font-size:12px;color:var(--muted)}.note{background:#fff6e6;border:1px solid #f0d19a;padding:10px 14px;margin:12px 0}
ul.links{margin:4px 0 0;padding-left:20px;font-size:14px}
table.rank td{vertical-align:top}.rank td:first-child{display:flex;gap:10px}.num{text-align:right;white-space:nowrap}
.tally{display:flex;flex-wrap:wrap;gap:4px;align-items:center}.tally i{width:9px;height:9px;border-radius:50%;display:inline-block}
.tools{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:center;margin:0 0 14px}
.tools input,.tools select,.decide input,.decide select{font:inherit;font-size:14px;padding:4px 7px;border:1px solid var(--line);border-radius:4px;background:var(--sheet)}
.tools input[type=search]{min-width:240px}
.rows{background:var(--sheet);border:1px solid var(--line)}
.rowhead,details.row>summary{display:grid;grid-template-columns:8px 10px minmax(0,2fr) minmax(0,1.6fr) 92px minmax(0,1fr) 150px;
gap:4px 12px;align-items:start;padding:9px 12px}
.rowhead{font:500 13px var(--head);color:var(--muted);background:var(--wash)}
details.row{border-top:1px solid var(--line)}details.row[open]>summary{background:var(--wash)}
details.row .name{word-break:break-all}
.row-body{display:grid;grid-template-columns:minmax(0,1fr) 230px;gap:12px 28px;padding:8px 12px 16px 42px}
.row-body p{margin:0 0 8px}
.state{font-size:12px;color:var(--muted)}.state.draft,.state.expired{color:#7a4a00}.state.copied{color:var(--act);font-weight:600}
.why{color:var(--muted);font-size:13px}.decide{display:grid;gap:5px;align-content:start}
.pager{display:flex;gap:10px;align-items:center;justify-content:flex-end;margin:10px 0 0}
.spark{display:block}
textarea{width:100%;height:170px;display:none;margin-top:8px;font:12px var(--mono)}
.none{color:var(--muted);font-style:italic}
a{color:var(--act)}:focus-visible{outline:3px solid #f2b53a;outline-offset:2px}
@media(max-width:900px){.cols,.steps{grid-template-columns:1fr}}
@media(max-width:700px){.wrap{padding:0 14px}table{display:block;overflow-x:auto}.body{padding:6px 12px 14px}
details.task>summary,details.wl>summary{padding:12px;grid-template-columns:8px 10px minmax(0,1fr)}
details.task>summary>*:nth-child(n+2),details.wl>summary>*:nth-child(n+2){grid-column:3}
.rowhead{display:none}details.row>summary{grid-template-columns:8px 10px minmax(0,1fr)}
details.row>summary>*:nth-child(n+2){grid-column:3}.row-body{grid-template-columns:1fr;padding-left:12px}
.tools input[type=search]{min-width:0;width:100%}}
@media print{nav.tabs,.tools,.decide,.pager,button{display:none}.js .panel{display:block}
[data-page]>tr[hidden]{display:table-row}[data-page]>details[hidden]{display:block}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto;transition:none!important}}
"""

JS = """
document.documentElement.classList.add('js');
const root = document.body.dataset.root;
const tabs = [...document.querySelectorAll('nav.tabs button')];
function activate(id){
  tabs.forEach(t => { const on = t.dataset.panel === id; t.setAttribute('aria-selected', on); t.tabIndex = on ? 0 : -1; });
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('on', p.id === id));
}

// Every list marked data-page shows that many items at a time; filters mark the items they leave out with data-out.
function paginate(list){
  const size = +list.dataset.page, host = list.closest('table') || list;
  const bar = document.createElement('div'); bar.className = 'pager';
  bar.innerHTML = '<span class="small" aria-live="polite"></span><button type="button" class="btn">Previous</button>'
    + '<button type="button" class="btn">Next</button>';
  const [label, prev, next] = bar.children; host.after(bar);
  let page = 0;
  const items = () => [...list.children].filter(el => !el.dataset.out);
  function draw(){
    const shown = items(), pages = Math.max(1, Math.ceil(shown.length / size));
    page = Math.min(Math.max(page, 0), pages - 1);
    [...list.children].forEach(el => { el.hidden = true; });
    shown.forEach((el, i) => { el.hidden = Math.floor(i / size) !== page; });
    bar.hidden = shown.length <= size;
    label.textContent = (page * size + 1) + '–' + Math.min(shown.length, (page + 1) * size) + ' of ' + shown.length;
    prev.disabled = page === 0; next.disabled = page === pages - 1;
  }
  const turn = step => { page += step; draw(); if (host.getBoundingClientRect().top < 0) host.scrollIntoView({block: 'start'}); };
  prev.addEventListener('click', () => turn(-1)); next.addEventListener('click', () => turn(1));
  list.pager = {draw, reset(){ page = 0; draw(); }, show(el){ const i = items().indexOf(el); if (i >= 0) { page = Math.floor(i / size); draw(); } }};
  draw();
}
document.querySelectorAll('[data-page]').forEach(paginate);

function reveal(id){
  const el = document.getElementById(id); if (!el) return;
  const panel = el.closest('.panel'); if (panel) activate(panel.id);
  if (el.dataset.out) clearFilters();
  for (let node = el; node && node !== panel; node = node.parentElement) {
    if (node.parentElement && node.parentElement.pager) node.parentElement.pager.show(node);
    if (node.tagName === 'DETAILS') node.open = true;
  }
  if (!el.classList.contains('panel')) el.scrollIntoView({block: 'start'});
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => { activate(t.dataset.panel); history.replaceState(null, '', '#' + t.dataset.panel); });
  t.addEventListener('keydown', e => {
    const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0; if (!step) return;
    const next = tabs[(i + step + tabs.length) % tabs.length]; next.focus(); next.click();
  });
});
document.addEventListener('click', e => {
  const link = e.target.closest('a[href^="#"]'); if (!link) return;
  e.preventDefault(); reveal(link.getAttribute('href').slice(1));
});

function copyText(text, button){
  const done = () => { const old = button.textContent; button.textContent = 'Copied'; setTimeout(() => button.textContent = old, 1500); };
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, () => fallback(text)); else fallback(text);
}
function fallback(text){ const area = document.getElementById('out'); area.style.display = 'block'; area.value = text; area.select(); }
document.querySelectorAll('button[data-copy]').forEach(b => b.addEventListener('click', () => {
  const source = document.getElementById(b.dataset.copy); copyText(source.value !== undefined ? source.value : source.textContent, b);
}));
document.querySelectorAll('button.cmd').forEach(b => b.addEventListener('click', () => copyText(b.previousElementSibling.textContent, b)));

const rows = document.getElementById('rows'), search = document.getElementById('q');
const tierFilter = document.getElementById('tier'), typeFilter = document.getElementById('type');
function filter(){
  const q = search.value.trim().toLowerCase(); let shown = 0;
  [...rows.children].forEach(row => {
    const ok = (!tierFilter.value || row.dataset.tier === tierFilter.value) && (!typeFilter.value || row.dataset.type === typeFilter.value)
      && (!q || row.textContent.toLowerCase().includes(q));
    if (ok) { delete row.dataset.out; shown++; } else row.dataset.out = '1';
  });
  document.getElementById('shown').textContent = shown + ' of ' + rows.children.length + ' shown';
  rows.pager.reset();
}
[search, tierFilter, typeFilter].forEach(el => el.addEventListener('input', filter));
document.querySelectorAll('button[data-tier]').forEach(b => b.addEventListener('click', () => {
  tierFilter.value = b.dataset.tier; search.value = ''; typeFilter.value = ''; filter(); reveal('findings');
}));
const wlSearch = document.getElementById('wq'), wlList = document.getElementById('wl-list');
function findWorkload(){
  const q = wlSearch.value.trim().toLowerCase();
  document.querySelectorAll('details.wl').forEach(s => {
    const hit = !q || s.textContent.toLowerCase().includes(q);
    if (hit) delete s.dataset.out; else s.dataset.out = '1';
    if (!s.parentElement.pager) s.hidden = !hit;
    if (q && hit) s.open = true;
  });
  wlList.pager.reset();
}
wlSearch.addEventListener('input', findWorkload);
function clearFilters(){ search.value = tierFilter.value = typeFilter.value = wlSearch.value = ''; filter(); findWorkload(); }
filter();
activate(tabs[0].dataset.panel);
if (location.hash) reveal(location.hash.slice(1));
window.addEventListener('hashchange', () => reveal(location.hash.slice(1)));

function mark(row, text, kind){ const state = row.querySelector('.state'); state.textContent = text; state.className = 'state ' + kind; }
document.querySelectorAll('#rows .decide').forEach(box => ['input', 'change'].forEach(type => box.addEventListener(type, () => {
  const row = box.closest('details.row');
  if (row.querySelector('select').value) mark(row, 'Draft, not saved', 'draft'); else mark(row, '', '');
})));
document.querySelectorAll('.copy-baseline').forEach(button => button.addEventListener('click', () => {
  const entries = [], missing = [];
  [...rows.children].forEach(row => {
    const select = row.querySelector('select');
    if (!select || !select.value) return;  // rows you can't check have no decision
    const owner = row.querySelector('input.owner').value.trim();
    const until = row.querySelector('input.until').value;
    const note = row.querySelector('input.note').value.trim();
    if (!owner || !until) { missing.push(row.dataset.resource); mark(row, 'Needs an owner and a date', 'draft'); return; }
    entries.push({id: row.dataset.id, root: root, resource: row.dataset.resource, owner: owner,
                  reason: select.value + (note ? ': ' + note : ''), expires: until});
    mark(row, 'Copied: save as baseline.json', 'copied');
  });
  entries.sort((a, b) => (a.id + a.resource).localeCompare(b.id + b.resource));
  document.querySelectorAll('.status').forEach(s => s.textContent = entries.length + ' decision(s) copied; save them as baseline.json' +
    (missing.length ? '. ' + missing.length + ' skipped because owner or date is empty' : ''));
  copyText(JSON.stringify({findings: entries}, null, 2) + '\\n', button);
}));
"""


def esc(value):
    return escape(str(value if value is not None else ""), quote=True)


def tier_class(tier):
    return f"t{tier}" if tier is not None else ""


def plural(n, word, many=None):
    return f"{n} {word if n == 1 else many or word + 's'}"


def anchor(text):
    return "".join(c if c.isalnum() else "-" for c in str(text)).strip("-").lower()


def dot(tier):
    label = TIERS[tier][0] if tier in TIERS else "Nothing to fix"
    return f'<span class="dot {tier_class(tier)}" role="img" aria-label="{esc(label)}" title="{esc(label)}"></span>'


def lead(finding):
    """A finding in one line, failures first: what failed, when it was last seen, and whether anyone is told."""
    text = finding["title"]
    if finding["rule"] in FAILURES and finding.get("last_seen"):
        text += f", last seen {finding['last_seen']}"
        text += {1: "; nobody is alerted", 2: "; nobody is alerted", 3: "; alarmed"}.get(finding["tier"], "")
    return text


def paged(size, count):
    return f' data-page="{size}"' if count > size else ""


# ---------- pictures ----------

def triage_bar(counts):
    total = sum(counts.values())
    if not total:
        return '<svg class="triage" viewBox="0 0 1000 22" preserveAspectRatio="none" role="img" aria-label="No open findings">' \
               '<rect width="1000" height="22" fill="#dfe6e8"/></svg>'
    widths = {t: max(6, 1000 * counts.get(t, 0) / total) if counts.get(t) else 0 for t in ORDER}
    scale = 1000 / sum(widths.values())
    x, parts = 0.0, []
    for t in ORDER:
        if widths[t]:
            w = widths[t] * scale
            parts.append(f'<rect x="{x:.1f}" width="{w + 0.6:.1f}" height="22" fill="var(--t{t})"><title>{esc(TIERS[t][0])}: '
                         f'{counts[t]}</title></rect>')
            x += w
    label = ", ".join(f"{counts[t]} {TIERS[t][0].lower()}" for t in ORDER if counts.get(t))
    return f'<svg class="triage" viewBox="0 0 1000 22" preserveAspectRatio="none" role="img" aria-label="Open findings: {esc(label)}">' \
           f'{"".join(parts)}</svg>'


def number(value):
    return f"{value:,.0f}" if value >= 10 or value == int(value) else f"{value:.1f}"


def sparkline(series):
    """Daily values over the window: the first series as a grey area, the second as a red line, each on its own scale."""
    if not series:
        return ""
    w, h = 200, 34
    shapes, notes = [], []
    for index, (label, values) in enumerate(series.items()):
        if "AgeOfOldestMessage" in label:
            label, values = label.replace("(maximum)", "(hours)"), [v / 3600 for v in values]
        top = max(values, default=0) or 1
        step = w / max(len(values) - 1, 1)
        points = " ".join(f"{i * step:.1f},{h - 2 - (v / top) * (h - 4):.1f}" for i, v in enumerate(values))
        if index == 0:
            shapes.append(f'<polygon points="0,{h} {points} {w},{h}" fill="#cfd9dd"/>')
        else:
            shapes.append(f'<polyline points="{points}" fill="none" stroke="var(--t1)" stroke-width="1.5"/>')
        peak = max(values, default=0)
        notes.append(f"{label}: peak {number(peak)}" + (f", total {number(sum(values))}" if "(sum)" in label else ""))
    text = f"Last {len(next(iter(series.values())))} days. " + "; ".join(notes)
    return f'<svg class="spark" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{esc(text)}">' \
           f'<title>{esc(text)}</title>{"".join(shapes)}</svg><div class="why">{esc("; ".join(notes))}</div>'


def flow(group):
    """Left-to-right drawing of a workload: triggers, functions, queues and their dead-letter queues."""
    resources = {r["arn"]: r for r in group["resources"]}
    folded = {r["arn"] for r in group["resources"] if r["type"] == "log_group"}
    nodes = {arn: r for arn, r in resources.items() if arn not in folded}
    for ref, label in group["outside"].items():
        nodes[ref] = {"arn": ref, "name": label, "type": "outside", "tier": None, "rules": []}
    edges = [(s, d, k) for s, d, k in group["edges"] if s in nodes and d in nodes and s != d]
    if not edges or len(nodes) > 24:
        return ""
    depth = {n: 0 for n in nodes}
    for _ in range(len(nodes)):
        changed = False
        for s, d, _ in edges:
            if depth[d] < depth[s] + 1 <= len(nodes):
                depth[d], changed = depth[s] + 1, True
        if not changed:
            break
    columns = {}
    for n in sorted(nodes, key=lambda n: (nodes[n]["type"] != "outside", nodes[n]["type"], nodes[n]["name"], n)):
        columns.setdefault(depth[n], []).append(n)
    bw, bh, gx, gy = 184, 40, 76, 14
    pos = {}
    for col, (_, members) in enumerate(sorted(columns.items())):
        for row, n in enumerate(members):
            pos[n] = (8 + col * (bw + gx), 8 + row * (bh + gy))
    width = 16 + len(columns) * (bw + gx) - gx
    height = 16 + max(len(m) for m in columns.values()) * (bh + gy) - gy
    parts = ['<defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">'
             '<path d="M0,0 L8,4 L0,8 z" fill="#7d8c93"/></marker></defs>']
    for s, d, kind in edges:
        (x1, y1), (x2, y2) = pos[s], pos[d]
        x1, y1, x2, y2 = x1 + bw, y1 + bh / 2, x2, y2 + bh / 2
        bend = max(abs(x2 - x1) / 2, 30)
        dash = ' stroke-dasharray="4 3"' if "dead-letter" in kind or "OnFailure" in kind else ""
        parts.append(f'<path d="M{x1:.0f},{y1:.0f} C{x1 + bend:.0f},{y1:.0f} {x2 - bend:.0f},{y2:.0f} {x2 - 2:.0f},{y2:.0f}" '
                     f'fill="none" stroke="#7d8c93" stroke-width="1.3"{dash} marker-end="url(#arrow)"><title>{esc(kind)}</title></path>')
        label = link_label(kind)[0]
        parts.append(f'<text x="{(x1 + x2) / 2:.0f}" y="{(y1 + y2) / 2 - 4:.0f}" text-anchor="middle" font-size="10.5" '
                     f'font-family="Segoe UI,system-ui,sans-serif" fill="#41525c" stroke="#fff" stroke-width="3" '
                     f'paint-order="stroke">{esc(label)}</text>')
    for n, (x, y) in sorted(pos.items()):
        node = nodes[n]
        colour = f"var(--t{node['tier']})" if node["tier"] is not None else "#9fb0b6"
        outside = node["type"] == "outside"
        name = node["name"] if len(node["name"]) <= 24 else node["name"][:23] + "…"
        tip = f"{node['name']} ({TYPE_NAMES.get(node['type'], node['type'])})" + (
            ": " + ", ".join(node["rules"]) if node["rules"] else "")
        border = ' stroke-width="1" stroke-dasharray="3 3"' if outside else ' stroke-width="1.6"'
        stripe = "none" if outside else colour
        subtitle = TYPE_NAMES.get(node["type"], node["type"]) + (f", {len(node['rules'])} to fix" if node["rules"] else "")
        parts.append(f'<g><title>{esc(tip)}</title><rect x="{x}" y="{y}" width="{bw}" height="{bh}" rx="4" fill="#fff" '
                     f'stroke="{colour}"{border}/>'
                     f'<rect x="{x}" y="{y}" width="5" height="{bh}" rx="2" fill="{stripe}"/>'
                     f'<text x="{x + 12}" y="{y + 16}" font-size="12.5" font-family="Segoe UI,system-ui,sans-serif" fill="#14212b">'
                     f'{esc(name)}</text><text x="{x + 12}" y="{y + 31}" font-size="11" '
                     f'font-family="Segoe UI,system-ui,sans-serif" fill="#596872">{esc(subtitle)}</text></g>')
    return f'<div class="flow"><svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" ' \
           f'aria-label="How the resources of {esc(group["name"])} connect">{"".join(parts)}</svg></div>'


def link_label(kind):
    if kind.startswith("invokes"):  # from the function's resource policy: permission, not observed traffic
        return "may invoke", "is allowed to invoke"
    return LINKS.get(kind, (kind, kind))


def connections(group):
    """The drawing in words: every link, for readers who cannot see it and for groups too big to draw."""
    names = {r["arn"]: r["name"] for r in group["resources"]}
    names.update(group["outside"])
    lines = sorted({f"{names.get(s, s)} {link_label(k)[1]} {names.get(d, d)}" for s, d, k in group["edges"]
                    if k not in ("logs to", "alarm action")})
    return lines


def reason(group):
    parts = []
    if group["stacks"]:
        parts.append(("Same CloudFormation stack: " if len(group["stacks"]) == 1 else "CloudFormation stacks: ")
                     + ", ".join(group["stacks"]))
    kinds = sorted({link_label(k)[0] for _, _, k in group["edges"] if k not in ("logs to", "alarm action")})
    if kinds:
        parts.append("Linked by " + ", ".join(kinds))
    if parts:
        return "; ".join(parts)
    return "A function and its log group" if {r["type"] for r in group["resources"]} == {"function", "log_group"}         else "Not connected to anything else"


def analysis(group, rules):
    """Notes the agent wrote from the evidence file: an interpretation to test, so labelled and linked to its evidence."""
    out = []
    for note in group.get("analysis", []):
        cites = ", ".join(f'<a href="#f-{esc(anchor(c.replace(" ", "", 1)))}">{esc(rules[c.split(" ", 1)[0]]["title"].lower())}'
                          f' ({esc(c.split(" ", 1)[1].rsplit(":", 1)[-1].rsplit("/", 1)[-1])})</a>' for c in note["cites"])
        decide = f'<a href="#f-{esc(anchor(note["cites"][0].replace(" ", "", 1)))}">Decide what to do</a>'
        out.append(f'<div class="analysis"><div class="by">Written by {esc(note["author"])} from the evidence in this report; '
                   f'an interpretation to check, not a measurement.</div>'
                   f'<p><b>What happened.</b> {esc(note["happened"])}</p><p><b>Not known.</b> {esc(note["uncertain"])}</p>'
                   f'<p><b>To settle it</b> (read-only): <code>{esc(note["check"])}</code> '
                   f'<button class="btn cmd" type="button">Copy</button></p><div class="by">Evidence: {cites}. {decide}.</div></div>')
    return "".join(out)


def first_step(group):
    first = group["first"]
    if not first:
        return '<p class="small">Nothing to fix here.</p>'
    title = ACTIONS.get(first["rule"], first["title"])
    return (f'<div class="first-step"><p><b>Start with:</b> {esc(title)} on <a href="#f-{esc(anchor(first["rule"] + first["arn"]))}">'
            f'{esc(first["name"])}</a>: {esc(first["detail"])}.</p>'
            f'<code>{esc(first["repro"])}</code> <button class="btn cmd" type="button">Copy</button>'
            f'<div class="why">Shows the problem; read-only.</div></div>')


def ranked(workloads, limit=None):
    """One row per workload that has something open, worst first."""
    shown = [g for g in workloads if g["name"] != ALONE and g["first"]][:limit]
    if not shown:
        return '<p class="none">No connected workload has anything open.</p>'
    rows = "".join(
        f'<tr><td>{dot(g["worst"])}<div><a href="#w-{esc(anchor(g["name"]))}"><b>{esc(g["name"])}</b></a>'
        f'<div class="why">{esc(reason(g))}</div></div></td>'
        f'<td>{esc(lead(g["first"]))}<div class="why">{esc(g["first"]["name"])}</div></td>'
        f'<td>{esc(", ".join(g["owners"]) or "unknown")}</td><td class="num">{tally(g["by_tier"])}</td></tr>' for g in shown)
    return (f'<table class="rank"><thead><tr><th>Workload</th><th>Most important</th><th>Owner</th><th>Open</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>')


def tally(by_tier):
    dots = "".join(f'<i style="background:var(--t{t})" title="{esc(TIERS[t][0])}"></i>' * min(n, 12)
                   + (f'<span class="small">+{n - 12}</span>' if n > 12 else "")
                   for t in ORDER for n in [by_tier.get(t, by_tier.get(str(t), 0))] if n)
    return f'<span class="tally">{dots}</span>' if dots else '<span class="small">nothing to fix</span>'


# ---------- panels ----------

def idle_counts(open_):
    """Tier 5 in resources, the one count every panel uses, and how it splits into its two rules."""
    resources = len({f["arn"] for f in open_ if f["tier"] == 5})
    rules = {rule: sum(1 for f in open_ if f["rule"] == rule) for rule in ("IDLE", "ELB_NO_TARGETS")}
    return resources, rules


VERBS = {"SQS_MESSAGE_AGE": "fell behind", "DLQ_HAS_MESSAGES": "held failed messages",
         "LAMBDA_THROTTLES": "was throttled", "ELB_NO_HEALTHY_TARGET": "had no healthy target",
         "ECS_UNSTABLE": "ran below its desired count"}
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def ago(day, today):
    """A day counted back from the snapshot, so the reader need not do the arithmetic."""
    gap = (date.fromisoformat(today) - date.fromisoformat(day[:10])).days
    return {0: "on the day of this review", 1: "the day before this review"}.get(gap, f"{gap} days before this review")


def short(day, today):
    d = date.fromisoformat(day[:10])
    return f"{d.day} {MONTHS[d.month - 1]}" + ("" if d.year == int(today[:4]) else f" {d.year}")


def named_link(f):
    text = f["name"] if not f["workload"] or f["workload"] == f["name"] else f"{f['name']} ({f['workload']})"
    target = f"w-{anchor(f['workload'])}" if f["workload"] else f"f-{anchor(f['rule'] + f['arn'])}"
    return f'<a href="#{esc(target)}">{esc(text)}</a>'


def verdict(open_, report):
    """The headline (HTML: it links the resource it names) and the line under it."""
    def resources(tier):
        return len({f["arn"] for f in open_ if f["tier"] == tier})

    one, two, three = resources(1), resources(2), resources(3)
    latest = sorted((f for f in open_ if f["tier"] == 1 and f.get("last_seen")),
                    key=lambda f: (f["last_seen"], f["name"]), reverse=True)
    if one and latest:
        f, today = latest[0], report["collected_at"][:10]
        when = f"{ago(f['last_seen'], today)} ({f['last_seen']})"
        if one > 1:
            head = (f"{plural(one, 'resource')} failed in the last 7 days, most recently {named_link(f)}, {esc(when)}. "
                    "Nobody is alerted when they fail.")
        elif len(f["days"]) > 1:
            head = (f"{named_link(f)} {VERBS.get(f['rule'], 'has failed')} on {len(f['days'])} days since "
                    f"{short(f['days'][0], today)}, most recently {ago(f['last_seen'], today)}. Nobody is alerted when it fails.")
        else:
            head = f"{named_link(f)} {VERBS.get(f['rule'], 'failed')} {esc(when)}. Nobody is alerted when it fails."
    elif one:
        head = f"{plural(one, 'resource')} failed in the last 7 days. Nobody is alerted when they fail."
    elif two:
        head = f"Nothing fails unseen today, but {plural(two, 'running resource')} would fail without anyone being alerted."
    elif three:
        head = f"{plural(three, 'resource is', 'resources are')} failing; their alarms should already have told someone."
    else:
        head = "No running resource is failing or missing an alarm."
    total = sum(report["resources"].values())
    unknown = report["owners"].get("unknown", 0)
    idle = idle_counts(open_)[0]
    owners = (f"{unknown} of them have no owner anyone recorded" if unknown else "Every one has a recorded owner")
    failures = [f for f in open_ if f["rule"] in FAILURES and f.get("last_seen")]
    seen = max((f["last_seen"] for f in failures), default="")
    older = {f["arn"]: f["last_seen"] for f in failures if f["tier"] == 2}
    window = (f" Last failure seen {seen}, in daily data from the {report['window_days']} days before "
              f"{report['collected_at'][:10]}." if seen else "")
    if older:
        window += (f" {plural(len(older), 'more resource', 'more resources')} failed earlier in that window (most recently "
                   f"{max(older.values())}) and still have no alarm.")
    sub = (f"{plural(total, 'resource')} reviewed, {plural(len(open_), 'finding')}. {owners}"
           + (f"; {idle} look idle or empty" if idle else "") + "." + window)
    return head, sub


def actions(open_):
    by_rule = {}
    for f in open_:
        by_rule.setdefault(f["rule"], []).append(f)
    rank = {t: i for i, t in enumerate(ORDER)}
    return sorted(by_rule.items(), key=lambda kv: (min(rank[f["tier"]] for f in kv[1]), list(ACTIONS).index(kv[0])
                                                  if kv[0] in ACTIONS else 99))


def not_read(report):
    """What this report leaves out, as (label, plain text, tab, link text), so silence is not read as a pass."""
    security, spend = report["security"], report["cost"]["spend"]
    security_text = (f"Prowler {security['version']}, scanned {security['scanned']}: "
                     f"{plural(len(security['findings']), 'failed check')}." if security["status"] == "ok" else
                     "No scan imported, so nothing here says the account is secure.")
    spend_text = ("Read from Cost Explorer." if spend["status"] == "ok" else
                  "Not read. Spend by service needs --cost." if spend["status"] == "not collected" else
                  f"Cost Explorer {spend['status']}.")
    denied = len(report["coverage"])
    blind_text = (f"{plural(denied, 'kind of call', 'kinds of call')} denied; each hides something." if denied else
                  "Every call this review makes was allowed.")
    return [("Security", security_text, "security", "See them" if security["status"] == "ok" else "How to add it"),
            ("Spend", spend_text, "cost", "Cost"), ("Access", blind_text, "blind", "What is hidden" if denied else "")]


def not_read_html(report):
    return '<dl class="read">' + "".join(
        f'<dt>{label}</dt><dd>{esc(text)}' + (f' <a href="#{tab}">{link}</a>' if link else "") + '</dd>'
        for label, text, tab, link in not_read(report)) + '</dl>'


def overview(open_, report, todo, workloads):
    first = "".join(
        f'<li><div><a href="#a-{esc(anchor(rule))}">{esc(ACTIONS.get(rule, rule))}</a>'
        f'<div class="small">{plural(len(items), "resource")}, '
        f'{esc(", ".join(sorted({f["owner"] for f in items})[:3]))}{" and others" if len({f["owner"] for f in items}) > 3 else ""}</div>'
        f'</div></li>' for rule, items in todo[:5]) or '<li><div class="none">Nothing to do.</div></li>'
    counts = report["resources"]
    by_rule = {rule: len(items) for rule, items in todo}
    owners = report["owners"]
    owner_total = sum(owners.values()) or 1
    owner_colours = {"tag": "#2f6b4f", "stack": "#4f8a6c", "CloudTrail": "#93b59f", "AWS-created": "#c6d3cb", "unknown": "var(--t2)"}
    owner_bar = "".join(f'<i style="width:{100 * n / owner_total:.2f}%;background:{owner_colours.get(k, "#999")}" title="{esc(k)}: {n}"></i>'
                        for k, n in owners.items())
    owner_keys = "".join(f'<span><span class="sw" style="background:{owner_colours.get(k, "#999")}"></span> {esc(k)} {n}</span>'
                         for k, n in owners.items())
    rows = [("Running without an alarm anyone receives",
             by_rule.get("LAMBDA_NOT_OBSERVED", 0) + by_rule.get("ECS_NOT_OBSERVED", 0) + by_rule.get("DLQ_NOT_OBSERVED", 0),
             counts.get("function", 0) + counts.get("service", 0) + counts.get("queue", 0), "var(--t2)"),
            ("Log groups that never expire", by_rule.get("LOG_RETENTION", 0), counts.get("log_group", 0), "var(--t4)"),
            ("Buckets without lifecycle rules", by_rule.get("S3_LIFECYCLE", 0), counts.get("bucket", 0), "var(--t4)"),
            ("Functions on old runtimes", by_rule.get("LAMBDA_RUNTIME", 0), counts.get("function", 0), "var(--t4)"),
            ("Queues without a dead-letter queue", by_rule.get("SQS_DLQ", 0), counts.get("queue", 0), "var(--t4)"),
            ("Idle or empty", idle_counts(open_)[0], sum(counts.values()), "var(--t5)")]
    meters = "".join(f'<div>{esc(label)}</div><div class="meter"><i style="width:{100 * n / (m or 1):.2f}%;background:{c}"></i></div>'
                     f'<div class="ratio">{n} of {m}</div>' for label, n, m, c in rows if m)
    return f"""<section class="panel" id="start" role="tabpanel" aria-labelledby="tab-start">
<div class="cols"><div><h2>Do these first</h2><p class="lead">Ordered by harm: failures nobody hears about come before tidying.</p>
<ol class="first">{first}</ol></div>
<div><h2>What this review read</h2><p class="lead">What it did not read is not a pass.</p>{not_read_html(report)}
<h2>Account hygiene</h2><p class="lead">How much of the account follows the basics.</p>
<div class="hyg">{meters}</div>
<h3 style="margin-top:22px">Who owns what</h3><p class="small">Where each resource's owner came from. Unknown means
nobody tagged it, it is in no stack, and CloudTrail's 90 days do not show who made it.</p>
<div class="meter" style="height:14px">{owner_bar}</div><div class="keys">{owner_keys}</div></div></div>
<h2>Workloads at risk</h2><p class="lead">Resources that call each other, share a dead-letter queue or a stack, worst
first. <a href="#workloads">All workloads</a>.</p>{ranked(workloads, 5)}
</section>"""


# Fix commands that cannot be undone: never offered as one bulk copy, always labelled and explained.
IRREVERSIBLE = {"LOG_RETENTION": "Setting retention deletes every log event older than the period, within about three days "
                                 "of running it. Export what must be kept to S3 first (aws logs create-export-task), or "
                                 "choose a longer period."}


def change_label(rule):
    return "Change (irreversible)" if rule in IRREVERSIBLE else "Change"


def command(label, text):
    return (f'<div class="cmdline">{f"<span class=small>{label}</span> " if label else ""}<code>{esc(text)}</code> '
            f'<button class="btn cmd" type="button">Copy</button></div>')


def action_section(rule, items, open_=False):
    rank = {t: i for i, t in enumerate(ORDER)}
    worst = min((f["tier"] for f in items), key=rank.get)
    first = items[0]
    in_stack = [f for f in items if f["stack"]]
    commands = [f["fix_command"] for f in items if f["fix_command"] and not f["stack"]]
    script_id = f"s-{anchor(rule)}"
    script = (f'<textarea id="{script_id}" hidden>{esc(chr(10).join(commands) + chr(10))}</textarea>'
              f'<button class="btn" type="button" data-copy="{script_id}">Copy {plural(len(commands), "command")}</button>'
              if len(commands) > 1 and rule not in IRREVERSIBLE else "")
    caution = ""
    if commands:
        caution = ('<div class="warn">' + (f'<b>Cannot be undone.</b> {esc(IRREVERSIBLE[rule])} ' if rule in IRREVERSIBLE else "")
                   + 'These commands change the account. Run them only after the owner agrees'
                   + (", and replace <code>&lt;arn-of-a-topic-someone-receives&gt;</code> first"
                      if any("<arn-of-a-topic" in c for c in commands) else "")
                   + (f". {plural(len(in_stack), 'resource is', 'resources are')} in a CloudFormation stack: change the "
                      "template instead, or the next deploy undoes the fix" if in_stack else "") + ".</div>")
    elif in_stack:
        caution = f'<div class="warn">{plural(len(in_stack), "resource is", "resources are")} in a CloudFormation stack: fix it in the template.</div>'

    def row(f):
        change = (f'<div class="cmdline small">Change: in stack {esc(f["stack"])}, edit the template.</div>' if f["stack"] else
                  command(change_label(f["rule"]), f["fix_command"]) if f["fix_command"] else "")
        return (f'<tr><td class="name"><a href="#f-{esc(anchor(f["rule"] + f["arn"]))}">{esc(f["name"])}</a>'
                f'<div class="why">{esc(f["detail"])}</div>{sparkline(f.get("series"))}</td>'
                f'<td>{esc(f["workload"]) or "<span class=small>none</span>"}</td><td>{esc(f["owner"])}</td>'
                f'<td>{command("Check", f["repro"])}{change}</td></tr>')

    refs = ", ".join(x for x in (first["control"] and f"Security Hub {first['control']}", first["harness"]) if x)
    return f"""<details class="task fold" id="a-{esc(anchor(rule))}"{' open' if open_ else ''}><summary>{dot(worst)}
<div><h3>{esc(ACTIONS.get(rule, first['title']))}</h3><span class="small">{esc(TIERS[worst][0])}</span></div>
<span class="small">{plural(len(items), 'resource')}</span></summary>
<div class="body"><p>{esc(first['title'])}. {esc(first['why'])}{' (' + esc(refs) + ')' if refs else ''}</p>
<div class="steps"><div class="step"><h4>Check (read-only)</h4><p>Confirm it on {esc(first['name'])} before changing anything.</p>
{command("", first["repro"])}</div>
<div class="step"><h4>Change (the owner runs it)</h4><p>{esc(first['fix'])}</p>{caution}{script}</div></div>
<table><thead><tr><th>Resource</th><th>Workload</th><th>Owner</th><th>Commands</th></tr></thead>
<tbody{paged(PAGE['resources'], len(items))}>{"".join(row(f) for f in items)}</tbody></table></div></details>"""


def todo_panel(todo, report):
    body = "".join(action_section(rule, items, open_=i == 0) for i, (rule, items) in enumerate(todo)) or \
        '<p class="none">Nothing to do: every finding is fixed or decided.</p>'
    return f"""<section class="panel" id="todo" role="tabpanel" aria-labelledby="tab-todo">
<h2>To do</h2><p class="lead">One task per kind of problem, worst first. Each starts with a read-only check, then the
change the owner makes, then the resources it covers. Decide each one in <a href="#findings">All findings</a>, so the
next review shows only what is new.</p>{body}</section>"""


def workload_section(group, rules, open_=False):
    def pills(r):
        return "".join(f'<a class="pill {tier_class(r["tier"])}" href="#f-{esc(anchor(rule + r["arn"]))}">'
                       f'{esc(rules[rule]["title"])}</a>'
                       for rule in r["rules"]) or '<span class="small">fine</span>'

    rows = "".join(
        f'<tr><td class="name">{esc(r["name"])}</td><td>{esc(TYPE_NAMES.get(r["type"], r["type"]))}</td><td>{esc(r["owner"])}</td>'
        f'<td>{pills(r)}</td></tr>' for r in group["resources"])
    owners = ", ".join(group["owners"]) or "unknown"
    drawing = flow(group)
    lines = connections(group)
    if lines and not drawing:
        missing = "Too many resources to draw; how they connect:" if len(group["resources"]) > 20 else "How they connect:"
        links = f'<p class="small" style="margin:12px 0 0">{missing}</p><ul class="links">{"".join(f"<li>{esc(x)}</li>" for x in lines)}</ul>'
    elif lines:
        links = (f'<details><summary>The drawing in words ({len(lines)})</summary><ul class="links">'
                 f'{"".join(f"<li>{esc(x)}</li>" for x in lines)}</ul></details>')
    else:
        links = ""
    notes = "".join(f'<div class="note"><p style="margin:0 0 6px">{esc(n["text"])}</p><span class="small">Evidence: '
                    + ", ".join(f'<a href="#f-{esc(anchor(rule + arn))}">{esc(rules[rule]["title"].lower())}</a>' for rule, arn in n["evidence"])
                    + (f'. <a href="#f-{esc(anchor(n["evidence"][0][0] + n["evidence"][0][1]))}">Decide what to do</a>'
                       if n["evidence"] else "") + '.</span></div>' for n in group["notes"])
    first = group["first"]
    aside = (f'<span class="aside"><span>{esc(lead(first))}</span><span class="small">on {esc(first["name"])}; owner {esc(owners)}</span>'
             f'{tally(group["by_tier"])}</span>' if first else f'<span class="aside small">Nothing to fix; owner {esc(owners)}</span>')
    return f"""<details class="wl fold" id="w-{esc(anchor(group['name']))}"{' open' if open_ else ''}><summary>{dot(group['worst'])}
<div><h3>{esc(group['name'])}</h3><div class="reason">{plural(len(group['resources']), 'resource')}; {esc(reason(group))}</div></div>
{aside}</summary><div class="body">
{analysis(group, rules)}{first_step(group)}{notes}{drawing}{links}
<table><thead><tr><th>Resource</th><th>Type</th><th>Owner</th><th>To fix</th></tr></thead>
<tbody{paged(PAGE['table'], len(group['resources']))}>{rows}</tbody></table></div></details>"""


def workloads_panel(workloads, rules):
    grouped = [g for g in workloads if g["name"] != ALONE]
    alone = next((g for g in workloads if g["name"] == ALONE), None)
    alone_html = ""
    if alone:
        flagged = {**alone, "resources": [r for r in alone["resources"] if r["rules"]]}
        fine = [r for r in alone["resources"] if not r["rules"]]
        alone_html = (f'<h2>Not connected to anything</h2><p class="lead">No trigger, dead-letter link or stack ties these to other '
                      f'resources. {len(fine)} more have nothing to fix and are not listed.</p>'
                      + (workload_section({**flagged, "name": "Standalone resources with something to fix"}, rules) if flagged["resources"] else ""))
    body = "".join(workload_section(g, rules, open_=i == 0 and bool(g["first"])) for i, g in enumerate(grouped))
    open_count = sum(1 for g in grouped if g["first"])
    return f"""<section class="panel" id="workloads" role="tabpanel" aria-labelledby="tab-workloads">
<h2>Workloads</h2><p class="lead">Resources grouped by what connects them: triggers, queues and their dead-letter queues,
load balancers and CloudFormation stacks, named after the stack, the project tag, or the first function or queue. Worst
first; {plural(open_count, 'workload has', 'workloads have')} something open. Open one for what to check first and a
drawing that reads left to right; a dashed arrow is where failures go, and "may invoke" comes from a function's
permissions, not from traffic seen.</p>
<div class="tools"><input id="wq" type="search" placeholder="Find a workload or resource" aria-label="Find a workload or resource"></div>
<div id="wl-list"{paged(PAGE['workloads'], len(grouped))}>{body}</div>
{'' if grouped else '<p class="none">No resources are connected to each other.</p>'}{alone_html}</section>"""


def money(value, unit="USD"):
    return f"${value:,.2f}" if unit == "USD" else f"{value:,.2f} {unit}"


UNUSED = {("IDLE", "volume"): "Unattached EBS volumes", ("IDLE", "address"): "Unused Elastic IPs",
          ("IDLE", "instance"): "Instances stopped 30 days or more", ("IDLE", "load_balancer"): "Idle load balancers",
          ("IDLE", "function"): "Idle functions with provisioned concurrency",
          ("ELB_NO_TARGETS", "load_balancer"): "Load balancers with nothing behind them",
          ("LAMBDA_PC_UNUSED", "function"): "Provisioned concurrency mostly unused"}


def unused_by_kind(priced):
    """(label, findings, monthly total) per kind of waste, costliest first."""
    groups = {}
    for f in priced:
        groups.setdefault((f["rule"], f["type"]), []).append(f)
    return [(UNUSED.get(key, f"{TYPE_NAMES.get(key[1], key[1])}: {items[0]['title'].lower()}"), items,
             round(sum(f["monthly"] for f in items), 2))
            for key, items in sorted(groups.items(), key=lambda kv: (-sum(f["monthly"] for f in kv[1]), kv[0]))]


def unused_groups(priced):
    """One collapsed group per kind of waste, so a few hundred volumes do not bury two load balancers."""
    out = []
    for label, items, total in unused_by_kind(priced):
        rule, kind = items[0]["rule"], items[0]["type"]
        owners = {}
        for f in items:
            owners[f["owner"]] = owners.get(f["owner"], 0) + 1
        top = ", ".join(f"{name} {n}" for name, n in sorted(owners.items(), key=lambda kv: (-kv[1], kv[0]))[:3])
        rows = "".join(f'<tr><td class="name"><a href="#f-{esc(anchor(f["rule"] + f["arn"]))}">{esc(f["name"])}</a></td>'
                       f'<td>{esc(f["detail"])}</td><td>{esc(f["owner"])}</td><td class="num">{money(f["monthly"])}</td></tr>'
                       for f in items)
        out.append(f'<details class="task fold" id="u-{esc(anchor(rule + kind))}"><summary>{dot(items[0]["tier"])}'
                   f'<div><h3>{esc(label)}</h3><span class="small">{plural(len(items), "resource")}; owners {esc(top)}'
                   f'{" and others" if len(owners) > 3 else ""}</span></div>'
                   f'<span class="aside"><b>{money(total)}</b><span class="small">a month</span></span>'
                   f'</summary><div class="body"><table><thead><tr><th>Resource</th><th>Why</th><th>Owner</th>'
                   f'<th class="num">A month</th></tr></thead><tbody{paged(PAGE["table"], len(items))}>{rows}</tbody></table>'
                   f'</div></details>')
    return "".join(out)


def cost_panel(cost, report):
    spend, hub, logs = cost["spend"], cost["hub"], cost["logs"]
    if spend["status"] == "ok" and spend["rows"]:
        months = "".join(f"<th class=num>{esc(m)}</th>" for m in spend["months"])
        rows = "".join(f"<tr><td>{esc(name)}</td>" + "".join(f'<td class="num">{money(v, spend["unit"])}</td>' for v in values) + "</tr>"
                       for name, values in spend["rows"])
        totals = [round(sum(values[i] for _, values in spend["rows"]), 2) for i in range(len(spend["months"]))]
        spend_html = (f'<table><thead><tr><th>Service</th>{months}</tr></thead><tbody>{rows}</tbody><tfoot><tr><th>Total</th>'
                      + "".join(f'<th class="num">{money(v, spend["unit"])}</th>' for v in totals) + '</tr></tfoot></table>'
                      + ('<p class="small">Cost Explorer, unblended, credits and refunds left out'
                         + ('; the last month is still an estimate' if spend["estimated"] else '')
                         + f'. <code>{esc(spend["repro"])}</code></p>'))
    else:
        spend_html = {
            "ok": '<p class="none">Cost Explorer shows no spend in this region for the last three months.</p>',
            "not collected": '<p class="none">Not read. Collect with <code>--cost</code> to see spend by service; AWS bills '
                             'Cost Explorer at $0.01 a request, one per region.</p>',
        }.get(spend["status"], f'<p class="none">Cost Explorer {esc(spend["status"])}: spend unknown. See Can\'t see.</p>')
    if hub["status"] == "ok" and hub["recommendations"]:
        rows = "".join(f'<tr><td class="name">{esc(r["resource"])}<div class="why">{esc(r["type"])}</div></td>'
                       f'<td>{esc(r["action"])}<div class="why">{esc(r["current"])}{" → " + esc(r["recommended"]) if r["recommended"] else ""}</div></td>'
                       f'<td class="num">{money(r["savings"], r["unit"])}</td><td>{esc(r["effort"])}{", restart" if r["restart"] else ""}</td>'
                       f'<td><code>aws cost-optimization-hub get-recommendation --region us-east-1 --recommendation-id {esc(r["id"])}</code> '
                       f'<button class="btn cmd" type="button">Copy</button></td></tr>' for r in hub["recommendations"])
        hub_html = (f'<p class="lead">About {money(hub["savings"])} a month in {plural(len(hub["recommendations"]), "recommendation")}. '
                    'Recommendations can overlap; the hub\'s own console groups them.</p><table><thead><tr><th>Resource</th>'
                    f'<th>Action</th><th class="num">Saves a month</th><th>Effort</th><th>Details</th></tr></thead>'
                    f'<tbody{paged(PAGE["table"], len(hub["recommendations"]))}>{rows}</tbody></table>')
    else:
        hub_html = {
            "ok": '<p class="none">Cost Optimization Hub has no recommendation for this region.</p>',
            "not enrolled": '<p class="none">The account is not enrolled in Cost Optimization Hub, so AWS has computed no '
                            'rightsizing, idle or Graviton recommendations. Enrolling is free and changes the account: the owner '
                            'decides (<code>aws cost-optimization-hub update-enrollment-status --status Active --region us-east-1</code>; '
                            'recommendations appear within a day, rightsizing after 14 days of metrics).</p>',
            "not collected": '<p class="none">Not read: this snapshot is older than the cost checks.</p>',
        }.get(hub["status"], f'<p class="none">Cost Optimization Hub {esc(hub["status"])}: recommendations unknown. See Can\'t see.</p>')
    top = "".join(f'<tr><td class="name">{esc(g["name"])}</td><td class="num">{g["gb"]:,.3f} GB</td><td class="num">{money(g["usd"])}</td>'
                  f'<td>{"expires" if g["expires"] else "<b>never expires</b>"}</td></tr>' for g in logs["top"])
    logs_html = (f'<p class="lead">{logs["total_gb"]:,.3f} GB stored, {logs["never_gb"]:,.3f} GB of it in groups that never expire: '
                 f'about {money(logs["never_usd"])} a month and growing, at ${logs["price"]} per GB-month (the us-east-1 price; '
                 f'other regions differ by cents). Ingestion is billed separately and is often the larger part.</p>'
                 + (f'<table><thead><tr><th>Log group</th><th class="num">Stored</th><th class="num">A month</th><th>Retention</th></tr>'
                    f'</thead><tbody>{top}</tbody></table>' if top else ""))
    open_ = [f for f in report["findings"] if not f.get("baselined")]
    idle, by_rule = idle_counts(open_)
    priced = sorted((f for f in open_ if f.get("monthly")), key=lambda f: (-f["monthly"], f["name"]))
    unused_html = (f'<p class="lead">About {money(sum(f["monthly"] for f in priced))} a month, estimated at us-east-1 prices, '
                   'grouped by kind, costliest first.</p>' + unused_groups(priced) if priced else "")
    split = "; ".join(x for x in (
        by_rule["IDLE"] and f'{plural(by_rule["IDLE"], "idle resource")} in <a href="#a-idle">{esc(ACTIONS["IDLE"])}</a>',
        by_rule["ELB_NO_TARGETS"] and f'{plural(by_rule["ELB_NO_TARGETS"], "load balancer")} in '
                                      f'<a href="#a-elb-no-targets">{esc(ACTIONS["ELB_NO_TARGETS"])}</a>') if x)
    return f"""<section class="panel" id="cost" role="tabpanel" aria-labelledby="tab-cost">
<h2>Spend in this region</h2>{spend_html}
<h2>Savings AWS recommends</h2>{hub_html}
<h2>Log storage</h2>{logs_html}
<h2>Paid for, maybe unused</h2>{unused_html}<p class="lead">{f'{idle} idle or empty: {split}.' if idle else "No idle resource found."}
Reviewed here: idle functions, queues, services and load balancers, unused provisioned concurrency, instances stopped for
30 days or more, unattached EBS volumes and unused Elastic IPs. Instance and database rightsizing and NAT gateways: Cost
Optimization Hub.</p></section>"""


def security_panel(security):
    if security["status"] != "ok":
        body = ('<p class="lead">No Prowler scan was imported, so this report says nothing about security. Run Prowler on the '
                'same account and region, then review again with its output:</p>'
                '<code>prowler aws --region REGION -M json-ocsf -o DIR</code> '
                '<button class="btn cmd" type="button">Copy</button><br><code>python review.py SNAPSHOT --prowler '
                'DIR/prowler-output-*.ocsf.json --html report.html</code> <button class="btn cmd" type="button">Copy</button>')
    else:
        counts = {}
        for f in security["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        rows = "".join(
            f'<tr><td><b>{esc(f["title"])}</b><div>{esc(f["detail"])}</div>'
            f'<div class="why">{esc(f["risk"])}</div></td><td class="name">{esc(f["name"] or f["resource"])}'
            + (f'<div><a class="pill" href="#w-{esc(anchor(f["workload"]))}">{esc(f["workload"])}</a></div>' if f["workload"] else "")
            + f'</td><td><span class="pill {SEVERITY_CLASS.get(f["severity"], "")}">{esc(f["severity"])}</span></td><td>{esc(f["fix"])}'
            + (f' <a href="{esc(f["link"])}" rel="noreferrer">More</a>' if f["link"].startswith("https://") else "")
            + f'<div class="why"><code>{esc(f["check"])}</code></div></td></tr>' for f in security["findings"])
        summary = ", ".join(f"{n} {s.lower()}" for s, n in counts.items()) or "nothing else failed"
        body = (f'<p class="lead">Prowler {esc(security["version"])}, scanned {esc(security["scanned"])}: {esc(summary)}. '
                f'{plural(security["covered"], "failed check")} this review answers with its own rule '
                '(dead-letter queues, runtimes, log retention, lifecycle, Container Insights, log drivers, alarm actions) '
                'are not repeated. Prowler findings are not in the baseline: mute them in Prowler.</p>'
                + (f'<table><thead><tr><th>Check</th><th>Resource</th><th>Severity</th><th>Fix</th></tr></thead>'
                   f'<tbody{paged(PAGE["findings"], len(security["findings"]))}>{rows}</tbody></table>'
                   if rows else '<p class="none">No failed check in this region.</p>'))
    return f"""<section class="panel" id="security" role="tabpanel" aria-labelledby="tab-security">
<h2>Security</h2>{body}</section>"""


def finding_row(f, today):
    owner = "" if f["owner"] == "unknown" else f["owner"]
    pills = "".join([
        f'<span class="pill">{esc(TYPE_NAMES.get(f["type"], f["type"]))}</span>',
        f'<span class="pill recent" title="created or changed in the last 30 days">changed {esc(f["changed"])}</span>' if f["recent"] else "",
        f'<a class="pill" href="#w-{esc(anchor(f["workload"]))}">{esc(f["workload"])}</a>' if f["workload"] else "",
    ])
    refs = ", ".join(x for x in (f["control"] and f"Security Hub {f['control']}", f["harness"]) if x)
    expired = f'<p class="why"><b>Baseline expired.</b> {esc(f["expired"])}</p>' if f.get("expired") else ""
    change = (f'<p class="small">Change: in stack {esc(f["stack"])}, edit the template.</p>' if f["stack"] else
              command(change_label(f["rule"]), f["fix_command"]) if f["fix_command"] else "")
    state = "" if f["status"] == "UNVERIFIED" else (
        '<span class="state expired">Baseline expired</span>' if f.get("expired") else '<span class="state"></span>')
    decide = "<div></div>" if f["status"] == "UNVERIFIED" else f"""
<div class="decide"><b>Decision</b>
 <input class="owner" aria-label="owner of {esc(f['name'])}" placeholder="owner" value="{esc(owner)}">
 <select aria-label="decision for {esc(f['name'])}"><option value="">decide…</option><option value="fix by">fix by</option>
  <option value="accept until">accept until</option><option value="delete by">delete by</option></select>
 <input class="until" type="date" aria-label="date for {esc(f['name'])}" min="{esc(today)}">
 <input class="note" aria-label="note for {esc(f['name'])}" placeholder="why, ticket">
</div>"""
    return f"""<details class="row fold" id="f-{esc(anchor(f['rule'] + f['arn']))}" data-id="{esc(f['rule'])}" data-resource="{esc(f['arn'])}" data-tier="{f['tier']}" data-type="{esc(f['type'])}">
<summary>{dot(f['tier'])}<b>{esc(f['title'])}</b><span class="name">{esc(f['name'])}</span><span class="small">{esc(f.get('last_seen') if f['rule'] in FAILURES else '')}</span><span>{esc(f['owner'])}</span>{state}</summary>
<div class="row-body"><div><p>{esc(f['detail'])}</p><p class="why">{esc(f['why'])}{' (' + esc(refs) + ')' if refs else ''}</p>{expired}
<p>{pills} <span class="small">Owner from {esc(f['owner_source'])}.</span></p>{command("Check", f["repro"])}{change}</div>{decide}</div></details>"""


def findings_panel(open_, today, report):
    types = sorted({f["type"] for f in open_})
    tier_options = "".join(f'<option value="{t}">{esc(TIERS[t][0])}</option>' for t in ORDER)
    type_options = "".join(f'<option value="{esc(t)}">{esc(TYPE_NAMES.get(t, t))}</option>' for t in types)
    rank = {t: i for i, t in enumerate(ORDER)}
    rows = "".join(finding_row(f, today) for f in sorted(open_, key=lambda f: rank[f["tier"]]))
    return f"""<section class="panel" id="findings" role="tabpanel" aria-labelledby="tab-findings">
<h2>All findings</h2><p class="lead">Every open finding, worst first. Open one for the read-only command that shows it,
the change that fixes it, and the decision: an owner, fix by, accept until or delete by, and a date. A decision stays a
draft in this page until you copy the baseline and save it as baseline.json next to the snapshot.</p>
<div class="tools"><input id="q" type="search" placeholder="Search names, owners, details" aria-label="Search findings">
<select id="tier" aria-label="Filter by harm"><option value="">Any harm</option>{tier_options}</select>
<select id="type" aria-label="Filter by type"><option value="">Any type</option>{type_options}</select>
<span id="shown" class="small"></span>
<button class="btn primary copy-baseline" type="button">Copy baseline</button><span class="status small"></span></div>
<div class="rows"><div class="rowhead" aria-hidden="true"><span></span><span></span><span>Finding</span><span>Resource</span>
<span>Last failure</span><span>Owner</span><span>Decision</span></div>
<div id="rows"{paged(PAGE['findings'], len(open_))}>{rows}</div></div>
{'' if open_ else '<p class="none">No open findings.</p>'}</section>"""


def blind_panel(report):
    rows = "".join(f"<tr><td>{esc(r['consequence'])}</td><td><code>{esc(r['api'])}</code></td>"
                   f"<td>{esc(r['status'])} {esc(r['code'])}, {plural(r['count'], 'call')}</td></tr>" for r in report["coverage"]) or \
        '<tr><td colspan="3" class="none">Every call this review makes was allowed.</td></tr>'
    managed = "".join(f"<li>{esc(name)}</li>" for name in report["aws_managed"]) or '<li class="none">None.</li>'
    return f"""<section class="panel" id="blind" role="tabpanel" aria-labelledby="tab-blind">
<h2>What this review can't see</h2><p class="lead">Each denied call hides something. Nothing here counts as a pass where
its call was denied; ask the account owner, or for read access to that API.</p>
<table><thead><tr><th>What it hides</th><th>Call</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Not measurable with read access</h2><p class="lead">S3 reads: per-bucket request counts need S3 Storage Lens advanced
metrics or CloudTrail data events, both paid changes in the account. Bucket findings are configuration only, and a
bucket is never called idle.</p>
<h2>Created by AWS services, not reviewed ({len(report['aws_managed'])})</h2><p class="lead">The account cannot fix these.
Old <code>cf-templates-*</code> or <code>elasticbeanstalk-*</code> buckets may be leftovers worth deleting.</p>
<details><summary>Show them</summary><ul>{managed}</ul></details></section>"""


def decisions_panel(findings, report):
    baselined = [f for f in findings if f.get("baselined")]
    baselined_html = "".join(f"<li><code>{esc(f['rule'])}</code> {esc(f['name'])}</li>" for f in baselined) or \
        '<li class="none">None: this report was made without a baseline, or nothing in it still applies.</li>'
    retired = "".join(f"<li><code>{esc(r)}</code></li>" for r in report["retired"]) or '<li class="none">None.</li>'
    return f"""<section class="panel" id="decisions" role="tabpanel" aria-labelledby="tab-decisions">
<h2>Decisions</h2><p class="lead">A decision keeps a finding out of the next report until its date. When the date passes,
the finding comes back with the owner's name, so nothing is accepted forever by accident.</p>
<ol><li>In <a href="#findings">All findings</a>, open a finding and pick fix by, accept until or delete by, an owner and a
date. It shows <b>Draft, not saved</b>: the page keeps nothing once closed.</li>
<li>Copy the baseline. Each copied finding shows <b>Copied: save as baseline.json</b>; save the copied text under that
name next to the snapshot.</li>
<li>Run the review again with <code>--baseline baseline.json</code>. Those findings leave All findings and are listed
below as loaded from the baseline.</li></ol>
<p><button class="btn primary copy-baseline" type="button">Copy baseline</button> <span class="status small"></span></p>
<h3 style="margin-top:22px">Loaded from the baseline ({len(baselined)})</h3><ul>{baselined_html}</ul>
<h3>Decisions that matched nothing ({len(report['retired'])})</h3><p class="small">The resource is fixed or gone; remove
these from baseline.json.</p><ul>{retired}</ul></section>"""


def page(report):
    findings = report["findings"]
    today = report["collected_at"][:10]
    open_ = [f for f in findings if not f.get("baselined")]
    counts = {t: sum(1 for f in open_ if f["tier"] == t) for t in ORDER}
    head, sub = verdict(open_, report)
    todo = actions(open_)
    legend = "".join(f'<li><button type="button" data-tier="{t}" title="{esc(TIERS[t][1])}"><span class="sw" '
                     f'style="background:var(--t{t})"></span><span class="n">{counts[t]}</span> {esc(TIERS[t][0])}</button></li>'
                     for t in ORDER if counts[t])
    security = report["security"]
    tabs = [("start", "Start here", ""), ("todo", "To do", len(todo)), ("workloads", "Workloads",
             sum(1 for g in report["workloads"] if g["name"] != ALONE)), ("cost", "Cost", ""),
            ("security", "Security", len(security["findings"]) if security["status"] == "ok" else "not imported"),
            ("findings", "All findings", len(open_)), ("blind", "Can't see", len(report["coverage"])), ("decisions", "Decisions", "")]
    nav = "".join(f'<button type="button" role="tab" id="tab-{key}" data-panel="{key}" aria-controls="{key}">{esc(label)}'
                  f'{f"<span class=c>{esc(count)}</span>" if count != "" else ""}</button>' for key, label, count in tabs)
    tools = ", ".join(f"{esc(k)} {esc(v)}" for k, v in sorted(report["tools"].items()))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Account review {esc(report['account'])} {esc(report['region'])}</title><style>{CSS}</style></head>
<body data-root="{esc(report['root'])}">
<header><div class="wrap">
<p class="where">Account {esc(report['account'])} in {esc(report['region'])}, read on {esc(today)} as {esc(report['caller'])}.
Holds account details: keep this file private.</p>
<h1>{head}</h1><p class="sub">{esc(sub)}</p>
{triage_bar(counts)}<ul class="legend">{legend}</ul>
<nav class="tabs" role="tablist" aria-label="Report sections">{nav}</nav></div></header>
<main class="wrap"><textarea id="out" aria-label="Copied text"></textarea>
{overview(open_, report, todo, report['workloads'])}
{todo_panel(todo, report)}
{workloads_panel(report['workloads'], report['rules'])}
{cost_panel(report['cost'], report)}
{security_panel(security)}
{findings_panel(open_, today, report)}
{blind_panel(report)}
{decisions_panel(findings, report)}
<p class="small">Traffic window {report['window_days']} days. Runtime dates read {esc(report['runtimes_read'])}. {tools}.</p>
</main><script>{JS}</script></body></html>
"""


def text(fragment):
    return unescape(re.sub(r"<[^>]+>", "", fragment))


def summary(report, html_path=""):
    """The report's first page as short Markdown, from the same functions as the HTML, for the agent to summarise
    from: the snapshot and findings JSON of a large account run to hundreds of thousands of tokens."""
    findings = report["findings"]
    open_ = [f for f in findings if not f.get("baselined")]
    head, sub = verdict(open_, report)
    counts = {t: sum(1 for f in open_ if f["tier"] == t) for t in ORDER}
    todo = actions(open_)
    out = [f"# Account review {report['account']} {report['region']}, read {report['collected_at'][:10]}", "",
           text(head), "", sub, "",
           "Open findings by harm: " + (", ".join(f"{TIERS[t][0].lower()} {counts[t]}" for t in ORDER if counts[t]) or "none")
           + f"; {sum(1 for f in findings if f.get('baselined'))} kept out by the baseline.", "", "## Not read", ""]
    out += [f"- {label}: {line}" for label, line, _, _ in not_read(report)]
    tier1 = sorted((f for f in open_ if f["tier"] == 1), key=lambda f: (f["name"], not f["last_seen"]))  # failure first
    out += ["", "## Failing, nobody alerted", ""] + ([
        f"- {f['name']}: {lead(f)}. Owner {f['owner']}. Check: `{f['repro']}`" for f in tier1] or ["- None."])
    out += ["", "## Do these first", ""] + [
        f"{i}. {ACTIONS.get(rule, rule)}: {plural(len(items), 'resource')}; owners "
        + ", ".join(sorted({f['owner'] for f in items})[:3]) + (" and others" if len({f["owner"] for f in items}) > 3 else "")
        for i, (rule, items) in enumerate(todo[:5], 1)]
    at_risk = [g for g in report["workloads"] if g["name"] != ALONE and g["first"]][:5]
    out += ["", "## Workloads at risk", ""] + ([
        f"- {g['name']}: {lead(g['first'])} ({g['first']['name']}); owner {', '.join(g['owners']) or 'unknown'}"
        for g in at_risk] or ["- None."])
    cost, priced = report["cost"], [f for f in open_ if f.get("monthly")]
    out += ["", "## Cost", ""]
    if cost["spend"]["status"] == "ok" and cost["spend"]["rows"]:
        last = cost["spend"]["months"][-1]
        total = round(sum(values[-1] for _, values in cost["spend"]["rows"]), 2)
        out.append(f"- Spend in {last}: {money(total, cost['spend']['unit'])}"
                   + (" (still an estimate)" if cost["spend"]["estimated"] else ""))
    out.append(f"- Cost Optimization Hub: {cost['hub']['status']}"
               + (f", about {money(cost['hub']['savings'])} a month in {plural(len(cost['hub']['recommendations']), 'recommendation')}"
                  if cost["hub"]["status"] == "ok" else ""))
    out.append(f"- Logs that never expire: about {money(cost['logs']['never_usd'])} a month to store")
    out += [f"- {label}: {plural(len(items), 'resource')}, {money(total)} a month" for label, items, total in unused_by_kind(priced)]
    if priced:
        out.append(f"- Paid for, maybe unused, in all: {money(sum(f['monthly'] for f in priced))} a month")
    out += ["", "## Can't see", ""] + ([f"- {r['api']} ({r['status']} {r['code']}): {r['consequence']}" for r in report["coverage"]]
                                       or ["- Every call was allowed."])
    if html_path:
        out += ["", f"Full report: {html_path}"]
    return "\n".join(out) + "\n"
