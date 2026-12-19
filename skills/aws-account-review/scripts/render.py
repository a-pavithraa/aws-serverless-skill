"""One self-contained HTML page from review.build(): no network, no external files, same input gives same bytes.

Tabs: Start here (status, one priority list, what was not read, workloads at risk, hygiene), Monitoring, Workloads
(ranked, each with why its resources belong together, a flow drawing and the first thing to check), Cost (spend,
savings, log storage), Security (Prowler's failed checks, only when given), All findings (the harm table, filters and
decisions), Decisions. Pages without a tab, opened by links: To do (All findings by kind of problem: check, change,
prevent), Can't see (denied calls), and Security when no scan was imported. Long lists are paged in the browser.
Without JavaScript every page and every item shows, one after another.
"""

import hashlib
import json
import re
from datetime import date
from html import escape, unescape

TIERS = {
    1: ("Failing, nobody alerted", "Failed in the last 7 days, and nobody is alerted."),
    2: ("Nobody would be alerted", "Running with traffic; a failure would go unnoticed."),
    3: ("Failed, alarm routed", "Failed in the review window, and an alert route exists. Whether an alert reached someone for this failure is not verified: check someone acted on it."),
    4: ("Configuration", "Costs money or hides problems; not urgent."),
    5: ("Idle", "Paid for and unused: no traffic, nothing attached, stopped, or left behind. Confirm with the owner before deleting."),
    0: ("Can't check", "This caller cannot read what decides these. They are not passes."),
}
ORDER = (1, 2, 3, 4, 5, 0)
# review.WASTE, with what one finding counts: tier 5, cleanup candidates
WASTE = {"IDLE": "idle resource", "ELB_NO_TARGETS": "load balancer", "ALARM_ORPHANED": "alarm"}
FAILURES = {"LAMBDA_ERRORS", "LAMBDA_THROTTLES", "SQS_MESSAGE_AGE", "DLQ_HAS_MESSAGES", "ECS_UNSTABLE", "ELB_NO_HEALTHY_TARGET",
            "EVENTS_FAILED", "CONNECT_FAILURES", "SFN_FAILED", "APIGW_5XX", "STREAM_ITERATOR_AGE"}

ACTIONS = {
    "LAMBDA_ERRORS": "Find out why these functions fail",
    "DLQ_HAS_MESSAGES": "Deal with messages waiting in dead-letter queues",
    "SQS_MESSAGE_AGE": "Find out why these queues fall behind",
    "ECS_UNSTABLE": "Fix services running below their desired count",
    "EVENTS_FAILED": "Find why EventBridge rules could not deliver",
    "CONNECT_FAILURES": "Find why the contact center rejected calls or a flow failed",
    "SFN_FAILED": "Find why state machine executions failed",
    "APIGW_5XX": "Find why APIs answer with server errors",
    "STREAM_ITERATOR_AGE": "Find why stream consumers fall behind",
    "SFN_NOT_OBSERVED": "Add a failed-execution alarm to state machines",
    "APIGW_NOT_OBSERVED": "Add a 5xx alarm to APIs",
    "STREAM_NO_FAILURE_HANDLING": "Stop failing records from blocking streams",
    "EVENTS_NOT_OBSERVED": "Add a delivery-failure alarm to EventBridge rules",
    "CONNECT_NOT_OBSERVED": "Add an alarm to the contact center",
    "EVENTS_TARGET_NO_DLQ": "Give EventBridge targets a dead-letter queue",
    "CONNECT_FLOW_LOGS": "Turn on contact flow logs",
    "LAMBDA_THROTTLES": "Give throttled functions room",
    "LAMBDA_NOT_OBSERVED": "Add an alarm to running functions",
    "DLQ_NOT_OBSERVED": "Add an alarm to dead-letter queues",
    "ECS_NOT_OBSERVED": "Add an alarm to running services",
    "SQS_NOT_OBSERVED": "Add a backlog alarm to running queues",
    "ELB_NOT_OBSERVED": "Add an error alarm to load balancers",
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
    "ALARM_ORPHANED": "Delete alarms on resources that are gone",
    "APIGW_CACHE_UNUSED": "Turn off API caches nothing hits",
    "DDB_CAPACITY_UNUSED": "Cut table capacity nobody uses",
    "KINESIS_SHARDS_UNUSED": "Cut stream shards nobody uses",
    "CLOUDTRAIL_DUPLICATE": "Stop paying for a second copy of management events",
    "S3_LIFECYCLE_GAPS": "Expire old versions and unfinished uploads",
    "LAMBDA_TRACING": "Turn on tracing",
    "IDLE": "Confirm and delete idle resources",
    "ALARM_TOPIC_UNVERIFIED": "Ask who receives these alarm topics",
    "TAG_MISSING": "Tag the resources that belong to this scope",
}
TYPE_NAMES = {"function": "function", "queue": "queue", "topic": "topic", "log_group": "log group", "bucket": "bucket",
              "cluster": "ECS cluster", "service": "ECS service", "outside": "trigger", "load_balancer": "load balancer",
              "instance": "EC2 instance", "volume": "EBS volume", "address": "Elastic IP", "event_rule": "EventBridge rule",
              "connect_instance": "Connect instance", "state_machine": "state machine", "api": "API", "table": "DynamoDB table",
              "stream": "Kinesis stream", "nat_gateway": "NAT gateway", "vpc_endpoint": "interface endpoint", "trail": "trail",
              "alarm": "alarm"}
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
--t1:#c21f32;--t2:#d9622b;--t3:#b7871a;--t4:#44718f;--t5:#8a7a63;--t0:#6b777d;--none:#a9b4b9;
--head:"Bahnschrift","DIN Alternate","DIN 2014","Barlow Semi Condensed","Arial Narrow",sans-serif;
--body:"Segoe UI",system-ui,-apple-system,Roboto,sans-serif;--mono:"Cascadia Mono",Consolas,ui-monospace,monospace}
*{box-sizing:border-box}html{background:var(--paper)}
body{margin:0;font:15px/1.5 var(--body);color:var(--ink)}
.wrap{max-width:1180px;margin:0 auto;padding:0 28px}
header{background:var(--sheet);border-bottom:1px solid var(--line);padding:22px 0 18px}header:has(+.tabbar){border-bottom:0}
.tabbar{position:sticky;top:0;z-index:10;background:var(--sheet);border-bottom:1px solid var(--line)}
.where{color:var(--muted);font-size:14px;margin:0 0 16px;max-width:62em}
table.summary{border:0;background:none;margin:0 0 14px;font-variant-numeric:tabular-nums}
.summary caption{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.summary th,.summary td{background:none;border-bottom:1px solid var(--line);padding:7px 12px 7px 0;text-align:left;vertical-align:baseline;font:400 15px/1.45 var(--body);color:var(--ink)}
.summary thead th{font-size:12px;color:var(--muted);padding-top:0}.summary thead th.num{text-align:right;padding-right:20px}
.summary td.num{font:600 17px/1.3 var(--head);text-align:right;padding-right:20px;width:4em}
.summary tbody th{white-space:nowrap;width:1%}.summary tbody th button{border:0;background:none;padding:0;font:inherit;color:var(--ink);
cursor:pointer;display:flex;gap:8px;align-items:center}.summary tbody th button:hover{text-decoration:underline}
.summary tr.t1 th{font-weight:600}.summary tr.t1 td.num{color:var(--t1)}
h1{font:600 clamp(24px,2.6vw,30px)/1.15 var(--head);letter-spacing:-.005em;margin:4px 0 4px}
.status{margin:6px 0 0;display:flex;flex-wrap:wrap;gap:4px 22px;align-items:center;font:400 15px/1.45 var(--body)}
.status button[data-tier]{border:0;background:none;padding:0;font:inherit;color:var(--ink);cursor:pointer;display:inline-flex;gap:8px;
align-items:baseline;text-align:left}.status button[data-tier] .sw{flex:none;align-self:center}
.status a{color:var(--ink);display:inline-flex;gap:8px;align-items:baseline}.status a .sw{flex:none;align-self:center}
.status button[data-tier]:hover{text-decoration:underline}.status button[data-tier="1"]{font-weight:600}.status-detail{margin:4px 0 0}
.brief p.uncited{max-width:none;margin:4px 0 10px;padding:8px 14px;border-left:3px solid var(--t1);background:var(--sheet)}
#findings .triage{margin-bottom:14px}.views{margin:4px 0 12px}.views b{font-weight:600}.lower{margin:14px 0 4px;color:var(--muted)}.lower b{color:var(--ink)}
.triage{display:block;width:100%;height:22px;border-radius:3px;overflow:hidden}
.sw{width:11px;height:11px;border-radius:2px;display:inline-block;flex:none}
nav.tabs{display:flex;gap:0 4px;overflow-x:auto;scrollbar-width:thin}
.panel,.panel details,.panel section{scroll-margin-top:64px}
nav.tabs button{font:500 15px var(--head);letter-spacing:.01em;border:0;background:none;color:var(--muted);padding:10px 10px 11px;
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
table{width:100%;border-collapse:collapse;background:var(--sheet);border:1px solid var(--line)}table.fixed{table-layout:fixed}
th,td{text-align:left;vertical-align:top;padding:9px 10px;border-top:1px solid var(--line)}
th{font:500 13px var(--head);color:var(--muted);background:var(--wash)}
td.name{word-break:break-all;min-width:160px}
code{font:12.5px/1.45 var(--mono);word-break:break-all}
.pill{display:inline-block;font-size:12px;line-height:18px;border-radius:9px;padding:0 8px;margin:2px 4px 2px 0;
background:#f1f4f5;border:1px solid var(--line);white-space:nowrap}
.pill.t1{border-color:var(--t1);color:var(--t1)}.pill.t2{border-color:var(--t2);color:#a6461a}.pill.t3{border-color:var(--t3);color:#806008}
.pill.t4{border-color:var(--t4);color:var(--t4)}.pill.t5{border-color:var(--t5);color:#6b5d48}.pill.t0{border-color:var(--t0);color:var(--t0)}
.pill.recent{background:#fff3df;border-color:#e6b467}
.cell{font-size:13px;white-space:nowrap}.cell.ok{color:#55703f}.cell.gap,.cell.gap a{color:#a6461a;font-weight:600}
.cell.unknown{color:var(--t0)}.cell.na{color:var(--muted)}
.brief{border:1px solid #c9b8e6;background:#faf7ff;padding:14px 18px;margin:0 0 26px}
.partial{display:flex;flex-wrap:wrap;gap:4px 14px;align-items:baseline;justify-content:space-between;background:#fff6e6;border:1px solid #f0d19a;border-left:4px solid #d89a2b;padding:8px 12px;margin:0 0 16px;font-size:14px}
.brief-head{display:flex;align-items:center;gap:6px 12px;flex-wrap:wrap;margin:0 0 12px}.brief-head h2{margin:0;flex:1}
.brief details.concl{background:var(--sheet);border:1px solid #ddd0f0;border-radius:6px;margin:0 0 10px;padding:0 16px}
.brief details.concl[open]{padding-bottom:12px}
.brief details.concl>summary{display:grid;grid-template-columns:10px 10px minmax(0,1fr) auto;gap:2px 10px;align-items:baseline;padding:12px 0}
.brief details.concl>summary .dot{align-self:center;margin:0}.brief details.concl>summary h3{margin:0;grid-column:3}
.brief details.concl>summary>.small{grid-column:4;grid-row:1;color:var(--muted)}
.brief .preview{grid-column:3;font-size:13px;color:var(--muted);overflow:hidden;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2}
.brief details.concl[open] .preview{display:none}
dl.kv{display:grid;grid-template-columns:7.5em minmax(0,1fr);gap:8px 14px;margin:2px 0 0}
dl.kv dt{font:600 11.5px/1.9 var(--head);letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}dl.kv dd{margin:0;max-width:62em}
dl.kv .cmdline{margin:0;background:var(--wash);border:1px solid var(--line);border-radius:4px;padding:6px 8px;align-items:center}
.evidence{display:flex;flex-wrap:wrap;align-items:center;gap:6px;border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
.evidence .chip{font-size:12.5px;border:1px solid var(--line);border-radius:12px;padding:2px 10px;color:var(--ink);text-decoration:none}
.evidence .chip:hover{border-color:var(--act);color:var(--act)}.evidence .ask-why{margin-left:auto}
.owner-q{border:1px dashed #c9b8e6;border-radius:6px;padding:10px 14px;margin:4px 0 0;background:var(--sheet)}
@media(max-width:700px){dl.kv{grid-template-columns:1fr;gap:2px}dl.kv dd{margin-bottom:6px}}
.brief h3{margin:14px 0 4px}.brief p{margin:4px 0;max-width:62em}
.pending{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;background:#fff6e6;border:1px solid #f0d19a;padding:6px 12px;margin:10px 0 0;font-size:14px;max-width:62em}.pending[hidden]{display:none}
.scope{background:#eef6f8;border:1px solid #b9d7de;padding:8px 12px;margin:10px 0 0;font-size:14px;max-width:62em}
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
.steps{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 20px;margin:14px 0}
.step.prevent{grid-column:1/-1}.step{background:var(--wash);border:1px solid var(--line);padding:12px 14px}.step p{margin:0 0 8px}
details.change>summary{cursor:pointer;color:var(--act);margin:2px 0}
.cmdline{margin:3px 0;display:flex;gap:6px;align-items:center}.cmdline{align-items:flex-start}.cmdline code{flex:1;min-width:0;white-space:nowrap;overflow-x:auto;padding-bottom:3px}.cmdline code span{display:inline}.cmdline .btn{flex:none}.cmdline .small{display:inline-block;min-width:4.2em;margin-right:4px}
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
.tools input[type=search]{min-width:240px}.tools select{max-width:260px}
.bulk{display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center;margin:-4px 0 14px;padding:10px 12px;background:var(--wash);border:1px solid var(--line)}
.bulk[hidden]{display:none}.bulk p{flex:1 1 100%;margin:0}
.bulk input{font:inherit;font-size:14px;padding:4px 7px;border:1px solid var(--line);border-radius:4px;background:var(--sheet)}
.rows{background:var(--sheet);border:1px solid var(--line)}
.rowhead,details.row>summary{display:grid;grid-template-columns:8px 10px minmax(0,2fr) minmax(0,1.6fr) 92px minmax(0,1fr) 150px;
gap:4px 12px;align-items:start;padding:9px 12px}
.rowhead{font:500 13px var(--head);color:var(--muted);background:var(--wash)}
details.row{border-top:1px solid var(--line)}details.row[open]>summary{background:var(--wash)}
details.row .name{word-break:break-all}
.row-body{display:grid;grid-template-columns:minmax(0,1fr) 230px;gap:12px 28px;padding:8px 12px 16px 42px}
.row-body p{margin:0 0 8px}
.state{font-size:12px;color:var(--muted)}.state.draft,.state.expired{color:#7a4a00}.state.planned{color:var(--ink)}.state.copied{color:var(--act);font-weight:600}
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
@media print{.cmdline code{white-space:normal}.cmdline code span{display:inline-block;max-width:100%;overflow-wrap:anywhere}
nav.tabs,.tools,.decide,.pager,button{display:none}.js .panel{display:block}
[data-page]>tr[hidden]{display:table-row}[data-page]>details[hidden]{display:block}}
.agent-acts{display:flex;gap:6px;align-items:center;flex-wrap:wrap}.agent-acts[hidden]{display:none}
details.row.queued>summary{box-shadow:inset 3px 0 0 var(--act)}
body.agent-on{padding-right:min(400px,38vw)}
#agent-panel{position:fixed;top:0;right:0;bottom:0;width:min(400px,38vw);z-index:20;display:flex;flex-direction:column;
background:var(--sheet);border-left:1px solid var(--line);box-shadow:-6px 0 18px rgba(20,33,43,.06)}
#agent-panel[hidden],#ask-pop[hidden],#agent-toggle[hidden],#annotate[hidden]{display:none}
.ask-why{font-size:12px;padding:1px 9px;margin-left:6px;vertical-align:1px;color:var(--act);border-color:#b4d0d6}
#annotate{position:absolute;z-index:29;padding:3px 10px;box-shadow:0 4px 12px rgba(20,33,43,.2)}
.ap-head{display:flex;align-items:center;gap:9px;padding:14px 16px;border-bottom:1px solid var(--line)}
.ap-head h2{font:600 18px var(--head);margin:0;flex:1}.ap-head .ap-live{flex:none}
.ap-live{width:9px;height:9px;border-radius:50%;background:var(--none)}.ap-live.on{background:#55703f}.ap-live.idle{background:var(--t3)}.ap-live.off{background:var(--t1)}
.ap-state{flex:1 1 100%;order:3;margin-top:-4px}.ap-head{flex-wrap:wrap}
.ap-log{flex:1;overflow-y:auto;padding:14px 16px;display:flex;flex-direction:column;gap:12px;background:var(--wash)}
.ap-empty{color:var(--muted);font-size:13px;margin:0}
.starters{display:grid;gap:4px}.starters .btn{font-size:12.5px;padding:3px 9px}.starters .btn{text-align:left;color:var(--act);border-color:#b4d0d6}
.msg{max-width:94%;padding:9px 12px;border-radius:10px;font-size:14px;line-height:1.45;white-space:pre-wrap;overflow-wrap:anywhere}
.msg.owner{align-self:flex-end;background:#e1eef0;border:1px solid #c3d9de;border-bottom-right-radius:3px}
.msg.agent{align-self:flex-start;background:var(--sheet);border:1px solid var(--line);border-bottom-left-radius:3px}
.msg .cmd-block{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:6px 0;padding:8px;white-space:normal;
background:var(--wash);border:1px solid var(--line);border-radius:6px}.msg .cmd-block code{flex:1 1 100%;overflow-wrap:anywhere}
.msg ul{margin:6px 0 0;padding-left:18px;white-space:normal}.msg li{margin:2px 0}
.msg .meta{display:block;font-size:11.5px;color:var(--muted);margin-top:6px;white-space:normal}
.msg .meta.answered{color:var(--act);font-weight:600}
.ap-compose{border-top:1px solid var(--line);padding:12px 16px 14px;display:grid;gap:8px}
.chips{display:flex;flex-wrap:wrap;gap:6px}.chips:empty{display:none}
.chip{display:inline-flex;align-items:center;gap:4px;max-width:100%;font-size:12.5px;padding:2px 3px 2px 10px;
border:1px solid #b4d0d6;border-radius:999px;background:#eef6f7;color:var(--act)}
a.chip{padding:2px 10px;text-decoration:none}a.chip:hover{background:#d5e7ea}
.chip span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chip button{border:0;background:none;color:inherit;font-size:15px;line-height:1;padding:0 5px;border-radius:50%}
.chip button:hover{background:#d5e7ea}
.ap-compose textarea,#ask-pop textarea{display:block;width:100%;height:76px;margin:0;padding:8px 10px;font:14px/1.45 var(--body);
border:1px solid var(--line);border-radius:6px;resize:vertical}
.ap-send{display:flex;gap:8px;align-items:center;justify-content:space-between}
.ap-preview{margin:0}.ap-preview summary{color:var(--muted)}
.ap-preview pre{max-height:30vh;overflow:auto;margin:6px 0 0;padding:10px;font:11.5px/1.4 var(--mono);white-space:pre-wrap;
background:var(--wash);border:1px solid var(--line);border-radius:6px}
#agent-toggle{position:fixed;right:18px;bottom:18px;z-index:21;box-shadow:0 4px 14px rgba(20,33,43,.2)}
#ask-pop{position:absolute;z-index:30;width:340px;display:grid;gap:8px;padding:12px;background:var(--sheet);
border:1px solid var(--line);border-radius:8px;box-shadow:0 10px 28px rgba(20,33,43,.2)}
#ask-what{font-size:13px;font-weight:600}
@media(max-width:1000px){body.agent-on{padding-right:0}#agent-panel{top:auto;width:100%;height:65vh;border-left:0;border-top:1px solid var(--line)}}
@media print{#agent-panel,#agent-toggle,#ask-pop,#annotate,.agent-acts{display:none}body.agent-on{padding-right:0}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto;transition:none!important}}
"""

JS = """
document.documentElement.classList.add('js');
const root = document.body.dataset.root;
const tabs = [...document.querySelectorAll('nav.tabs button')];
const viewName = s => s.dataset.name || document.getElementById('tab-' + s.id)?.firstChild.textContent || 'Report';
function activate(id){
  const owner = document.getElementById(id)?.dataset.tab || id;  // To do, Can't see: their tab stays focusable
  tabs.forEach(t => { const on = t.dataset.panel === owner; t.setAttribute('aria-selected', on); t.tabIndex = on ? 0 : -1; });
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
  const el = document.getElementById(id);
  if (!el) { if (id.startsWith('f-')) reveal('decisions'); return; }  // an accepted finding has no row
  const panel = el.closest('.panel'); if (panel) activate(panel.id);
  if (el.dataset.out) clearFilters();
  for (let node = el; node && node !== panel; node = node.parentElement) {
    if (node.parentElement && node.parentElement.pager) node.parentElement.pager.show(node);
    if (node.tagName === 'DETAILS') node.open = true;
  }
  // The header is tall: a panel opened from the top would start below the fold and look like nothing happened.
  el.scrollIntoView({block: 'start'});
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => {
    if (t.dataset.panel === 'findings') showAll();  // the tab promises every finding; a filter set from elsewhere would hide most
    activate(t.dataset.panel); history.replaceState(null, '', '#' + t.dataset.panel);
  });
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
document.querySelectorAll('.expand-all').forEach(b => {
  const all = [...b.closest('.brief').querySelectorAll('details.concl')];
  const label = () => { b.textContent = all.every(d => d.open) ? 'Collapse all' : 'Expand all'; };
  b.hidden = false; label();
  b.addEventListener('click', () => { const open = !all.every(d => d.open); all.forEach(d => { d.open = open; }); label(); });
  all.forEach(d => d.addEventListener('toggle', label));
});
// conclusions start folded; a printed report must still carry their evidence
let folded = [];
addEventListener('beforeprint', () => {
  folded = [...document.querySelectorAll('details.concl:not([open])')]; folded.forEach(d => { d.open = true; });
});
addEventListener('afterprint', () => { folded.forEach(d => { d.open = false; }); folded = []; });

const rows = document.getElementById('rows'), search = document.getElementById('q');
const tierFilter = document.getElementById('tier'), typeFilter = document.getElementById('type');
const ruleFilter = document.getElementById('rule'), ownerFilter = document.getElementById('owner');
const decisionFilter = document.getElementById('decision');
const filters = [search, tierFilter, typeFilter, ruleFilter, ownerFilter, decisionFilter];
const decidable = () => [...rows.children].filter(row => !row.dataset.out && row.querySelector('.decide select'));
function filter(){
  const q = search.value.trim().toLowerCase(); let shown = 0;
  [...rows.children].forEach(row => {
    const ok = (!tierFilter.value || row.dataset.tier === tierFilter.value) && (!typeFilter.value || row.dataset.type === typeFilter.value)
      && (!ruleFilter.value || row.dataset.id === ruleFilter.value) && (!ownerFilter.value || row.dataset.owner === ownerFilter.value)
      && (!decisionFilter.value || row.dataset.decision === decisionFilter.value)
      && (!q || row.textContent.toLowerCase().includes(q));
    if (ok) { delete row.dataset.out; shown++; } else row.dataset.out = '1';
  });
  const narrowed = filters.some(f => f.value.trim());
  document.getElementById('shown').textContent = shown + ' of ' + rows.children.length + ' shown';
  document.getElementById('show-all').hidden = !narrowed;
  // Deciding in bulk only on a filtered set: one click must not decide every finding in the account.
  const bulk = document.getElementById('bulk'), n = decidable().length;
  bulk.hidden = !narrowed || !n; document.getElementById('bulk-n').textContent = n;
  if (rows.pager) rows.pager.reset();  // short lists have no pager
}
filters.forEach(el => el.addEventListener('input', filter));
function showAll(){ filters.forEach(f => f.value = ''); filter(); }
document.getElementById('show-all').addEventListener('click', showAll);
// "Each finding (N)" promises the whole list, so coming back from To do drops a filter set earlier
document.querySelectorAll('.views a[href="#findings"]').forEach(a => a.addEventListener('click', showAll));
document.querySelectorAll('button[data-tier]').forEach(b => b.addEventListener('click', () => {
  filters.forEach(f => f.value = ''); tierFilter.value = b.dataset.tier; filter(); reveal('findings');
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
  if (wlList.pager) wlList.pager.reset();
}
wlSearch.addEventListener('input', findWorkload);
function clearFilters(){ filters.forEach(f => f.value = ''); wlSearch.value = ''; filter(); findWorkload(); }
filter();
activate(tabs[0].dataset.panel);
if (location.hash) reveal(location.hash.slice(1));
window.addEventListener('hashchange', () => reveal(location.hash.slice(1)));

const decisionsTab = document.getElementById('tab-decisions');
function mark(row, text, kind){
  const state = row.querySelector('.state'); state.textContent = text; state.className = 'state ' + kind;
  const unsaved = rows.querySelectorAll('.state.draft').length;
  let badge = decisionsTab.querySelector('.c');
  if (!badge) { badge = document.createElement('span'); badge.className = 'c'; decisionsTab.append(badge); }
  badge.textContent = unsaved ? unsaved + ' unsaved' : '';
}
function touched(row){ if (row.querySelector('select').value) mark(row, 'Draft, not saved', 'draft');
  else { const loaded = row.querySelector('.state').dataset; mark(row, loaded.text, loaded.kind); } }
document.querySelectorAll('#rows .decide').forEach(box => ['input', 'change'].forEach(type => box.addEventListener(type, () =>
  touched(box.closest('details.row')))));
// Drafts live only in the page: leaving it loses them, a bulk decision on hundreds of rows included.
window.addEventListener('beforeunload', e => { if (rows.querySelector('.state.draft')) e.preventDefault(); });
const bulkOwner = document.getElementById('bulk-owner'), bulkStatus = document.getElementById('bulk-status');
function fillOwner(row, owner){
  const box = row.querySelector('input.owner');
  if (!owner || box.value.trim()) return false;
  box.value = owner; touched(row); return true;
}
document.getElementById('bulk-set-owner').addEventListener('click', () => {
  const owner = bulkOwner.value.trim();
  if (!owner) { bulkStatus.textContent = 'Write an owner first'; return; }
  const shown = decidable(), set = shown.filter(row => fillOwner(row, owner)).length;
  bulkStatus.textContent = 'Owner ' + owner + ' set on ' + set + '; ' + (shown.length - set) + ' already had one';
});
document.getElementById('bulk-accept').addEventListener('click', () => {
  const until = document.getElementById('bulk-until').value, note = document.getElementById('bulk-note').value.trim();
  if (!until) { bulkStatus.textContent = 'Pick the date the risk is accepted until'; return; }
  let accepted = 0, kept = 0, ownerless = 0;
  decidable().forEach(row => {
    const select = row.querySelector('select');
    if (select.value || ['planned', 'accepted'].includes(row.dataset.decision)) { kept++; return; }
    fillOwner(row, bulkOwner.value.trim());
    if (!row.querySelector('input.owner').value.trim()) { ownerless++; return; }
    select.value = 'accept until'; row.querySelector('input.until').value = until;
    if (note && !row.querySelector('input.note').value.trim()) row.querySelector('input.note').value = note;
    touched(row); accepted++;
  });
  bulkStatus.textContent = (accepted ? 'Accepted until ' + until + ' on ' + accepted + ', not saved yet' : 'None accepted')
    + (kept ? '; ' + kept + ' kept their own decision' : '') + (ownerless ? '; ' + ownerless + ' have no owner: write one above' : '');
});
// Served by serve.py, the page saves decisions and has an Agent panel. Opened as a file, it can only hand them over.
const agent = window.REVIEW_AGENT, store = agent && agent.decisions;
const loaded = JSON.parse(document.getElementById('loaded-decisions').textContent);
const scoped = document.body.dataset.scoped === '1', today = document.body.dataset.today;
const keyOf = e => [e.id, e.root, e.resource].join(' ');
const byKey = entries => new Map(entries.map(e => [keyOf(e), e]));
const titles = new Map(JSON.parse(document.getElementById('finding-index').textContent)
  .map(([rule, arn, title]) => [[rule, root, arn].join(' '), title]));
const rendered = byKey(loaded.filter(e => titles.has(keyOf(e))));  // what this report's counts already reflect
let saved = store && !store.error ? byKey(store.entries) : rendered;  // what the file holds, as last seen
const day = iso => new Date(iso + 'T00:00').toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric'});

function describe(entry, today){
  const [, type, note] = /^\\s*(?:(fix by|accept until|delete by)\\b)?[\\s:]*([\\s\\S]*)$/.exec(entry.reason);
  const kind = type || 'accept until';
  return {entry, type: kind, note: note.trim(), state: entry.expires < today ? 'Expired' : kind === 'accept until' ? 'Accepted' : 'Planned'};
}
function ordered(entries, today){
  const rank = {Expired: 0, Planned: 1, Accepted: 2};
  return entries.map(e => describe(e, today)).sort((a, b) => rank[a.state] - rank[b.state]
    || a.entry.expires.localeCompare(b.entry.expires) || (a.entry.id + a.entry.resource).localeCompare(b.entry.id + b.entry.resource));
}
// A note in pieces: the http and https URLs in it, and the text between them
function pieces(note){
  return note.split(/(https?:\\/\\/[^\\s<>"']*[^\\s<>"'.,;:)])/).filter(Boolean)
    .map(part => ({text: part, link: /^https?:\\/\\/./.test(part)}));
}
function changedKeys(saved, rendered){
  const same = (a, b) => a && b ? ['owner', 'reason', 'expires'].every(k => a[k] === b[k]) : a === b;
  return new Set([...saved.keys(), ...rendered.keys()].filter(k => !same(saved.get(k), rendered.get(k))));
}

function drafts(){
  const found = [], missing = [];
  [...rows.children].forEach(row => {
    const select = row.querySelector('select');
    if (!select || !select.value) return;  // rows you can't check have no decision
    const owner = row.querySelector('input.owner').value.trim();
    const until = row.querySelector('input.until').value;
    const note = row.querySelector('input.note').value.trim();
    if (!owner || !until) { missing.push(row); mark(row, 'Needs an owner and a date', 'draft'); return; }
    found.push({row, entry: {id: row.dataset.id, root: root, resource: row.dataset.resource, owner: owner,
                             reason: select.value + (note ? ': ' + note : ''), expires: until}});
  });
  return [found, missing.length ? '. ' + missing.length + ' skipped because owner or date is empty' : ''];
}
function status(text){ document.querySelectorAll('.copy-status').forEach(s => s.textContent = text); }
// The file handed over is the whole baseline: decisions it was loaded with, then the drafts, which replace a loaded
// decision on the same finding. A scoped page holds only its own, so it hands over the drafts for merging instead.
function merged(loaded, drafts, scoped){
  const key = e => [e.id, e.root, e.resource].join(' ');
  const drafted = new Set(drafts.map(key));
  const kept = scoped ? [] : loaded.filter(e => !drafted.has(key(e)));
  return [kept.concat(drafts).sort((a, b) => (a.id + a.resource).localeCompare(b.id + b.resource)), kept.length];
}
function handOver(done, verb){
  const [found, skipped] = drafts();
  const [entries, kept] = merged(loaded, found.map(d => d.entry), scoped);
  found.forEach(d => mark(d.row, done, 'copied'));
  status(scoped ? found.length + ' new decision(s) ' + verb + '. This page is scoped: add them to the findings in baseline.json, keeping the rest' + skipped
                : entries.length + ' decision(s) ' + verb + ' (' + kept + ' loaded, ' + found.length + ' new)' + skipped);
  return JSON.stringify({findings: entries}, null, 2) + '\\n';
}
document.querySelectorAll('.copy-baseline').forEach(button => button.addEventListener('click', () =>
  copyText(handOver('Copied: save as baseline.json', 'copied'), button)));
document.querySelectorAll('.download-decisions').forEach(button => button.addEventListener('click', () => {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([handOver('Downloaded as baseline.json', 'downloaded')], {type: 'application/json'}));
  link.download = 'baseline.json'; link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}));

// Rows whose decision changed since the render say so; the counts around them change only with the next render.
function showSaved(){
  const changed = changedKeys(saved, rendered);
  [...rows.children].forEach(row => {
    const state = row.querySelector('.state'), key = [row.dataset.id, root, row.dataset.resource].join(' ');
    if (!state) return;
    row.first = row.first || {text: state.dataset.text, kind: state.dataset.kind, decision: row.dataset.decision};
    const entry = saved.get(key), seen = entry && describe(entry, today);
    const now = !changed.has(key) ? row.first : entry
      ? {text: 'Saved: ' + seen.type + ' ' + day(entry.expires), kind: 'copied', decision: seen.state.toLowerCase()}
      : {text: 'Decision removed', kind: 'copied', decision: 'none'};
    state.dataset.text = now.text; state.dataset.kind = now.kind; row.dataset.decision = now.decision;
    if (!row.querySelector('select').value && state.textContent !== now.text) touched(row);
  });
  const notice = document.getElementById('pending');
  notice.hidden = !store || !changed.size;
  notice.querySelector('span').textContent = changed.size + (changed.size === 1 ? ' saved change to decisions is' : ' saved changes to decisions are')
    + " not in this report's counts yet.";
  drawDecisions(changed);
}
function cell(...content){ const td = document.createElement('td'); td.append(...content); return td; }
function anchorTo(href, text){
  const a = document.createElement('a'); a.href = href; a.textContent = text;
  if (!href.startsWith('#')) { a.target = '_blank'; a.rel = 'noreferrer'; }
  return a;
}
function drawDecisions(changed){
  const rowOf = new Map([...rows.children].map(r => [[r.dataset.id, root, r.dataset.resource].join(' '), r.id]));
  const gone = [...rendered.values()].filter(e => !saved.has(keyOf(e)));
  const body = document.getElementById('decision-rows');
  const draw = (seen, removed) => {
    const key = keyOf(seen.entry), name = seen.entry.resource.split(/[:/]/).pop(), tr = document.createElement('tr');
    const pick = document.createElement('input'), undo = !removed && seen.state === 'Accepted' && store && !store.error;
    pick.type = 'checkbox'; pick.className = 'reopen-pick'; pick.value = key; pick.setAttribute('aria-label', 'Select ' + name);
    const button = document.createElement('button');
    button.type = 'button'; button.className = 'btn'; button.textContent = 'Reopen'; button.addEventListener('click', () => reopen([key]));
    const where = document.createElement('div'); where.className = 'small';
    where.append(rowOf.has(key) ? anchorTo('#' + rowOf.get(key), name) : name);
    tr.append(cell(...(undo ? [pick] : [])), cell(titles.get(key), where), cell(seen.type + ' ' + day(seen.entry.expires)),
      cell(removed ? 'Reopened: back in the list after a refresh' : seen.state + (changed.has(key) ? ', not in the counts yet' : '')),
      cell(seen.entry.owner), cell(...pieces(seen.note).map(p => p.link ? anchorTo(p.text, p.text) : p.text)), cell(...(undo ? [button] : [])));
    return tr;
  };
  body.replaceChildren(...ordered([...saved.values()], today).map(seen => draw(seen, false)),
                       ...ordered(gone, today).map(seen => draw(seen, true)));
  document.getElementById('decision-table').hidden = !body.children.length;
  document.getElementById('no-decisions').hidden = !!body.children.length;
  document.getElementById('reopen-selected').hidden = body.querySelectorAll('.reopen-pick').length < 2;
}
function reopen(keys){
  save(keys.map(key => ({was: saved.get(key), now: null})), keys.length + (keys.length === 1 ? ' finding' : ' findings') + ' reopened', () => {});
}
document.getElementById('reopen-selected').addEventListener('click', () => {
  const keys = [...document.querySelectorAll('.reopen-pick:checked')].map(box => box.value);
  if (keys.length) reopen(keys); else status('Select the accepted findings to reopen');
});
function save(changes, text, done){
  const buttons = document.querySelectorAll('.save-decisions, #decisions .btn');
  buttons.forEach(b => b.disabled = true); status('Saving…');
  fetch('decisions', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Review-Token': agent.token},
                      body: JSON.stringify({changes})})
    .then(r => r.json().then(answer => {
      if (answer.decisions) saved = byKey(answer.decisions);  // after a conflict too, so the owner sees what changed
      if (!r.ok) throw new Error(answer.error + (r.status === 409 ? '. Decisions now shows the current ones; save again to replace them' : ''));
      done(); status(text);
    }))
    .catch(e => status('Not saved: ' + (e instanceof TypeError ? 'the server stopped; ask the agent to run serve.py start' : e.message)))
    .finally(() => { buttons.forEach(b => b.disabled = false); showSaved(); });
}
document.querySelectorAll('.save-decisions').forEach(button => button.addEventListener('click', () => {
  const [found, skipped] = drafts();
  if (!found.length) { status('No decision with an owner and a date to save' + skipped); return; }
  save(found.map(d => ({was: saved.get(keyOf(d.entry)) || null, now: d.entry})),
       'Saved ' + found.length + (found.length === 1 ? ' decision' : ' decisions') + ' to ' + store.file + skipped,
       () => found.forEach(d => { d.row.querySelector('select').value = ''; d.row.querySelector('.state').textContent = ''; }));
}));
if (store) {
  document.querySelectorAll('.when-served').forEach(e => e.hidden = false);
  document.querySelectorAll('.when-file').forEach(e => e.hidden = true);
  document.getElementById('store-path').textContent = store.path;
  if (store.error) {
    document.querySelectorAll('.save-decisions').forEach(b => b.disabled = true);
    status('Nothing can be saved: ' + store.error);
  }
}
showSaved();
// The Agent panel: findings are added to a message; the owner sends it; the agent reads it when it next checks and
// answers into the panel.
if (agent) {
  const $ = id => document.getElementById(id);
  const panel = $('agent-panel'), toggle = $('agent-toggle'), log = panel.querySelector('.ap-log');
  const chips = panel.querySelector('.chips'), text = $('ap-text'), sendButton = $('ap-send');
  const preview = panel.querySelector('.ap-preview pre'), pop = $('ask-pop'), note = $('ask-note');
  const intents = {explain: 'Explain', fix: 'Suggest a fix', question: 'Ask'};
  const short = arn => arn.split(/[:/]/).pop();
  const queue = [];
  let pending = null, shown = '', replies = 0, read = null;  // read: agent replies seen; history at load counts as seen
  function el(tag, cls, content){ const e = document.createElement(tag); if (cls) e.className = cls; if (content) e.textContent = content; return e; }
  function open(on){
    panel.hidden = !on; toggle.hidden = on; document.body.classList.toggle('agent-on', on);
    if (on) log.scrollTop = log.scrollHeight;
    try { localStorage.setItem('review-agent-open', on ? '1' : '0'); } catch (e) {}
    label();
  }
  function label(){
    if (!panel.hidden) read = replies;
    toggle.textContent = 'Agent' + (queue.length ? ' (' + queue.length + ' to send)' : '')
      + (replies > read ? ' · ' + (replies - read) + ' new' : '');
  }
  function message(){ return {text: text.value.trim(), items: queue.map(q => q.item)}; }
  function draw(){
    chips.replaceChildren(...queue.map((q, i) => {
      const chip = el('span', 'chip'), remove = el('button', '', '×');
      remove.type = 'button'; remove.setAttribute('aria-label', 'Remove ' + q.label);
      remove.addEventListener('click', () => { queue.splice(i, 1); draw(); });
      chip.append(el('span', '', q.label), remove); chip.title = q.label; return chip;
    }));
    const queued = new Set(queue.filter(q => q.row).map(q => q.row));
    document.querySelectorAll('details.row').forEach(row => row.classList.toggle('queued', queued.has(row)));
    sendButton.textContent = 'Send to agent' + (queue.length ? ' (' + queue.length + ')' : '');
    sendButton.disabled = !queue.length && !text.value.trim();
    label();
    preview.textContent = JSON.stringify(message(), null, 2);
    panel.querySelector('.ap-preview summary').textContent = 'What the agent gets (' + queue.length + ' item' + (queue.length === 1 ? '' : 's') + ')';
  }
  function add(entry){
    const same = queue.findIndex(q => q.key === entry.key);
    if (same >= 0) queue.splice(same, 1, entry); else queue.push(entry);
    draw(); open(true);
  }
  function close(){ pop.hidden = true; pending = null; }

  document.querySelectorAll('.agent').forEach(e => e.hidden = false);
  document.querySelectorAll('.agent-acts .ask').forEach(button => button.addEventListener('click', () => {
    const row = button.closest('details.row'), intent = button.dataset.intent;
    const request = row.querySelector('textarea[id^="i-"]');
    pending = {row, intent, request};
    $('ask-what').textContent = intents[intent] + ': ' + row.querySelector('summary b').textContent + ', ' + short(row.dataset.resource);
    note.placeholder = intent === 'question'
      ? 'Your question' + (request ? ' (leave empty to send the investigation request)' : '')
      : 'Anything the agent should know (optional)';
    show(button.getBoundingClientRect());
  }));
  function show(box){
    note.value = ''; $('ask-status').textContent = '';
    pop.style.top = (box.bottom + window.scrollY + 6) + 'px';
    pop.style.left = Math.max(8, Math.min(box.left, document.documentElement.clientWidth - 356)) + window.scrollX + 'px';
    pop.hidden = false; note.focus();
  }
  // Point and annotate: select any text in the report, then Annotate sends the quote, where it is and a note.
  const mark = $('annotate'), inReport = n => n && !panel.contains(n) && !pop.contains(n) && document.body.contains(n);
  function selected(){
    const sel = window.getSelection(), quote = sel.toString().replace(/\\s+/g, ' ').trim();
    if (!quote || !sel.rangeCount || !inReport(sel.anchorNode) || !inReport(sel.focusNode)) return null;
    const range = sel.getRangeAt(0), node = range.commonAncestorContainer;
    return {quote: quote.slice(0, 1000), range, at: node.nodeType === 1 ? node : node.parentElement};
  }
  document.addEventListener('selectionchange', () => { if (!selected()) mark.hidden = true; });
  ['mouseup', 'keyup'].forEach(type => document.addEventListener(type, () => setTimeout(() => {
    const hit = selected();
    if (!hit) return;
    const box = hit.range.getBoundingClientRect();
    mark.style.top = (box.bottom + window.scrollY + 4) + 'px';
    mark.style.left = Math.min(box.right, document.documentElement.clientWidth - 110) + window.scrollX + 'px';
    mark.hidden = false;
  })));
  mark.addEventListener('mousedown', e => e.preventDefault());  // keep the selection
  mark.addEventListener('click', () => {
    const hit = selected();
    mark.hidden = true;
    if (!hit) return;
    annotate('Annotate', hit.quote, hit.at, '', hit.range.getBoundingClientRect());
  });
  function annotate(verb, quote, at, finding, box){
    const section = at.closest('.panel'), row = at.closest('details.row'), tab = section && viewName(section);
    pending = {row, annotation: {quote, where: tab ? tab : at.closest('header') ? 'Report headline' : 'Report',
               finding: finding || (row ? row.dataset.id + ' ' + row.dataset.resource : at.closest('[data-finding]')?.dataset.finding || '')}};
    $('ask-what').textContent = verb + ': “' + (quote.length > 90 ? quote.slice(0, 90) + '…' : quote) + '”';
    note.placeholder = 'Your question (leave empty to ask why the report says this)';
    show(box);
  }
  // A check is one click: it goes to the agent on its own, leaving whatever is being written in the panel alone.
  function runCheck(button, quote, where, finding){
    button.disabled = true; open(true);
    post({text: '', items: [{kind: 'annotation', quote, where, finding, note: 'Run this read-only check and tell me what it shows.'}]},
         () => {}).finally(() => { button.disabled = false; });
  }
  document.querySelectorAll('.run-check').forEach(button => button.addEventListener('click', () => {
    const row = button.closest('details.row'), section = button.closest('.panel');
    const finding = row ? row.dataset.id + ' ' + row.dataset.resource : (button.closest('[data-finding]')?.dataset.finding || '');
    runCheck(button, button.parentElement.querySelector('code').textContent,
             section ? viewName(section) : 'Report', finding);
  }));
  // Ask why: on the conclusions and tasks, where a reader wants the reasoning; the quote is the claim beside it.
  document.querySelectorAll('.ask-why').forEach(button => button.addEventListener('click', () =>
    annotate('Ask why', button.dataset.quote, button, button.dataset.finding, button.getBoundingClientRect())));
  $('ask-cancel').addEventListener('click', close);
  pop.addEventListener('keydown', e => { if (e.key === 'Escape') close(); if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) $('ask-add').click(); });
  $('ask-add').addEventListener('click', () => {
    const {row, intent, request, annotation} = pending;
    if (annotation) {
      const quote = annotation.quote, words = note.value.trim();
      const target = annotation.finding ? short(annotation.finding) : annotation.where;
      add({key: 'annotation ' + annotation.where + ' ' + quote, row,
           label: target + ' · ' + (words ? '“' + (words.length > 32 ? words.slice(0, 32) + '…' : words) + '”' : 'why?'),
           item: {kind: 'annotation', ...annotation,
                  note: words || 'Why does the report say this? What is it based on, and what would change it?'}});
      return close();
    }
    const words = note.value.trim() || (intent === 'question' && request ? request.value : '');
    if (intent === 'question' && !words) { $('ask-status').textContent = 'Write a question first'; return; }
    const finding = row.dataset.id + ' ' + row.dataset.resource;
    add({key: finding + ' ' + intent, row, label: short(row.dataset.resource) + ' · ' + intents[intent]
           + (note.value.trim() ? ' “' + note.value.trim().slice(0, 24) + (note.value.trim().length > 24 ? '…' : '') + '”' : ''),
         item: {kind: 'finding', finding, intent, note: words}});
    close();
  });
  $('ask-refresh').addEventListener('click', () => {
    open(true);
    post({text: 'Refresh this report: render it again with the same options, so its counts include the saved decisions.', items: []}, () => {});
  });
  panel.querySelectorAll('.starters button').forEach(b => b.addEventListener('click', () => { text.value = b.textContent; draw(); text.focus(); }));
  text.addEventListener('input', draw);
  text.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) sendButton.click(); });
  function post(body, sent){
    $('ap-status').textContent = 'Sending…';
    return fetch('send', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Review-Token': agent.token},
                          body: JSON.stringify(body)})
      .then(r => r.json().then(answer => { if (!r.ok) throw new Error(answer.error || r.status); }))
      .then(() => { sent(); $('ap-status').textContent = 'Sent'; draw(); refresh(); })
      .catch(e => { $('ap-status').textContent = 'Not sent: ' + e.message; draw(); });
  }
  sendButton.addEventListener('click', () => {
    sendButton.disabled = true;
    post(message(), () => { queue.length = 0; text.value = ''; });
  });
  $('ap-hide').addEventListener('click', () => open(false));
  toggle.addEventListener('click', () => open(true));

  // Commands the agent quotes in backticks: Copy, and Run only when it reads and nothing chains another command.
  const readOnly = cmd => /^aws [\\w-]+ (describe|get|list|filter|lookup|search)-[\\w-]+( |$)/.test(cmd) && !/[;&|<>`$\\r\\n]/.test(cmd);
  function codeBox(cmd, block){
    const box = el('span', block || cmd.startsWith('aws ') ? 'cmd-block' : ''), copy = el('button', 'btn', 'Copy');
    box.append(el('code', '', cmd));
    if (!box.className) return box;
    copy.type = 'button'; copy.addEventListener('click', () => copyText(cmd, copy)); box.append(copy);
    if (readOnly(cmd)) {
      const run = el('button', 'btn primary', 'Run it');
      run.type = 'button'; run.addEventListener('click', () => runCheck(run, cmd, 'Agent reply', '')); box.append(run);
    }
    return box;
  }
  // An agent's reply: `code`, **bold** and lines starting "- " or "* " as a list; any other text shows as written.
  function inline(text){
    return text.split(/(`[^`\\n]+`|\\*\\*[^*\\n]+\\*\\*)/).filter(Boolean).map(part =>
      part.startsWith('`') ? codeBox(part.slice(1, -1).trim(), false)
      : /^\\*\\*[^*\\n]+\\*\\*$/.test(part) ? el('b', '', part.slice(2, -2)) : document.createTextNode(part));
  }
  function prose(text){
    const nodes = [];
    let list = null;
    text.split('\\n').forEach(line => {
      const item = /^\\s*[-*] +(.*)$/.exec(line);
      if (item) {
        if (!list) {  // a list is a block: the blank lines before it would show as a gap
          while (nodes.length && nodes[nodes.length - 1].textContent === '\\n') nodes.pop();
          list = el('ul'); nodes.push(list);
        }
        const li = el('li'); li.append(...inline(item[1])); list.append(li);
        return;
      }
      list = null;
      if (nodes.length && nodes[nodes.length - 1].tagName !== 'UL') nodes.push(document.createTextNode('\\n'));
      nodes.push(...inline(line));
    });
    return nodes;
  }
  function rich(text){
    const parts = text.split(/(```[\\s\\S]*?```)/);
    return parts.flatMap((part, i) => {
      if (i % 2) return [codeBox(part.replace(/^```[\\w-]*\\n?|```$/g, '').trim(), true)];
      if (i > 0) part = part.replace(/^\\n+/, '');  // a command box is a block: no blank lines beside it
      if (i < parts.length - 1) part = part.replace(/\\n+$/, '');
      return prose(part);
    });
  }
  function bubble(entry, entries, seen){
    const div = el('div', 'msg ' + entry.from);
    if (entry.text) div.append(...(entry.from === 'agent' ? rich(entry.text) : [entry.text]));
    if (entry.items.length) {
      const list = el('ul');
      entry.items.forEach(item => list.append(el('li', '', item.kind === 'decisions'  // conversations from older releases
        ? item.findings.length + ' decision(s)'
        : item.kind === 'annotation'
        ? 'On “' + (item.quote.length > 120 ? item.quote.slice(0, 120) + '…' : item.quote) + '” in ' + item.where + ': ' + item.note
        : intents[item.intent] + ': ' + item.title + ', ' + short(item.finding)
          + (item.note ? ' (' + (item.note.length > 140 ? item.note.slice(0, 140) + '…' : item.note) + ')' : ''))));
      div.append(list);
    }
    const time = new Date(entry.at).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});
    let state = '', cls = 'meta';
    if (entry.from === 'owner') {
      if (entries.some(e => e.from === 'agent' && e.to === entry.seq)) { state = 'Answered'; cls += ' answered'; }
      else state = seen >= entry.seq ? 'Seen by the agent, working on it' : 'Sent, waiting for the agent to check';
    }
    div.append(el('span', cls, (entry.from === 'owner' ? 'You' : 'Agent') + ' · ' + time + (state ? ' · ' + state : '')));
    return div;
  }
  function refresh(){
    fetch('conversation', {headers: {'X-Review-Token': agent.token}, cache: 'no-store'})
      .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(({entries, seen, listening}) => {
        replies = entries.filter(e => e.from === 'agent').length;
        if (read === null) read = replies;
        label();
        const working = entries.some(e => e.from === 'owner' && e.seq <= seen && !entries.some(a => a.to === e.seq));
        panel.querySelector('.ap-live').className = 'ap-live ' + (listening || working ? 'on' : 'idle');
        panel.querySelector('.ap-state').textContent = listening ? 'listening' : working ? 'working on your message'
          : 'not listening: what you send waits until the agent runs poll';
        const now = JSON.stringify([entries, seen]);
        if (now === shown) return;
        const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
        shown = now;
        if (entries.length) log.replaceChildren(...entries.map(e => bubble(e, entries, seen)));
        if (atEnd || entries.length && entries[entries.length - 1].from === 'agent') log.scrollTop = log.scrollHeight;
      })
      .catch(() => { panel.querySelector('.ap-live').className = 'ap-live off';
                     panel.querySelector('.ap-state').textContent = 'server stopped: nothing can be sent; ask the agent to run serve.py start'; });
  }
  let stayClosed = false;
  try { stayClosed = localStorage.getItem('review-agent-open') === '0'; } catch (e) {}
  draw(); open(!stayClosed); refresh(); setInterval(refresh, 3000);
}
"""


def esc(value):
    return escape(str(value if value is not None else ""), quote=True)


def tier_class(tier):
    return f"t{tier}" if tier is not None else ""


def plural(n, word, many=None):
    return f"{n} {word if n == 1 else many or word + 's'}"


def anchor(text):
    """An id or file name for the text. Names that differ only in case or punctuation would share a slug, so any text
    the slug changes gets a short hash of itself."""
    text = str(text)
    slug = "".join(c if c.isalnum() else "-" for c in text).strip("-").lower()
    return slug if slug == text else f"{slug}-{hashlib.sha1(text.encode('utf-8')).hexdigest()[:6]}"


def dot(tier):
    label = TIERS[tier][0] if tier in TIERS else "Nothing to fix"
    return f'<span class="dot {tier_class(tier)}" role="img" aria-label="{esc(label)}" title="{esc(label)}"></span>'


def last_failure(f, today):
    """The date and its age, so a failure from months ago is not read as current; for waste, what it costs and since when."""
    if f.get("monthly") and f["rule"] not in FAILURES:
        return f'{money(f["monthly"])} a month' + (f'<br>{esc(f["since"])}' if f.get("since") else "")
    if f.get("since"):
        return esc(f["since"])
    if f["rule"] not in FAILURES or not f.get("last_seen"):
        return ""
    gap = (date.fromisoformat(today) - date.fromisoformat(f["last_seen"][:10])).days
    return f'{esc(f["last_seen"])}<br>{"day of the review" if not gap else plural(gap, "day") + " before"}'


def lead(finding):
    """A finding in one line, failures first: what failed, when it was last seen, and whether anyone is told."""
    text = finding["title"]
    if finding["rule"] in FAILURES and finding.get("last_seen"):
        text += f", last seen {finding['last_seen']}"
        text += {1: "; nobody is alerted", 2: "; nobody is alerted", 3: "; an alert route exists, delivery not verified"}.get(finding["tier"], "")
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
    same = {}  # one trigger reached two ways (a resource policy's ARN and a rule's target) is one box
    for ref, label in sorted(group["outside"].items()):
        same.setdefault(label, ref)
        nodes[same[label]] = {"arn": same[label], "name": label, "type": "outside", "tier": None, "rules": []}
    one = {ref: same[label] for ref, label in group["outside"].items()}
    edges = sorted({(one.get(s, s), one.get(d, d), k) for s, d, k in group["edges"]})
    edges = [(s, d, k) for s, d, k in edges if s in nodes and d in nodes and s != d]
    nodes, edges = fold(nodes, edges)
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
    columns, row_of = {}, {}
    for n in sorted(nodes, key=lambda n: (nodes[n]["type"] != "outside", nodes[n]["type"], nodes[n]["name"], n)):
        columns.setdefault(depth[n], []).append(n)
    for key in sorted(columns):  # each box level with the boxes it comes from, so fewer links cross; ties keep name order
        def pull(n):
            rows = [row_of[s] for s, d, _ in edges if d == n and s in row_of]
            return sum(rows) / len(rows) if rows else float("inf")
        columns[key].sort(key=pull)
        row_of.update({n: i for i, n in enumerate(columns[key])})
    bw, bh, gx, gy = 184, 40, 76, 14
    pos = {}
    for col, (_, members) in enumerate(sorted(columns.items())):
        for row, n in enumerate(members):
            pos[n] = (8 + col * (bw + gx), 8 + row * (bh + gy))
    width = 16 + len(columns) * (bw + gx) - gx
    height = 16 + max(len(m) for m in columns.values()) * (bh + gy) - gy
    back = any(pos[d][0] <= pos[s][0] for s, d, _ in edges)  # a cycle, or a link within one column
    below = height + 6
    if back:
        height += 44
    arrow = f"arrow-{anchor(group['name'])}"  # one per drawing: ids are page-wide
    parts = [f'<defs><marker id="{esc(arrow)}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">'
             '<path d="M0,0 L8,4 L0,8 z" fill="#7d8c93"/></marker></defs>']
    labelled = {}  # (source, target) -> labels already drawn: parallel edges share a path, so their labels stack
    for s, d, kind in edges:
        (x1, y1), (x2, y2) = pos[s], pos[d]
        dash = ' stroke-dasharray="4 3"' if "dead-letter" in kind or "OnFailure" in kind else ""
        if x2 <= x1:  # back: leave from the bottom, run under the boxes, come up into the target
            x1, y1, x2, y2 = x1 + bw / 2, y1 + bh, x2 + bw / 2, y2 + bh + 2
            path = f"M{x1:.0f},{y1:.0f} C{x1:.0f},{below + 30:.0f} {x2:.0f},{below + 30:.0f} {x2:.0f},{y2:.0f}"
            label_y = below + 30
        else:
            x1, y1, x2, y2 = x1 + bw, y1 + bh / 2, x2, y2 + bh / 2
            bend = max(abs(x2 - x1) / 2, 30)
            path = f"M{x1:.0f},{y1:.0f} C{x1 + bend:.0f},{y1:.0f} {x2 - bend:.0f},{y2:.0f} {x2 - 2:.0f},{y2:.0f}"
            label_y = (y1 + y2) / 2 - 4
        parts.append(f'<path d="{path}" '
                     f'fill="none" stroke="#7d8c93" stroke-width="1.3"{dash} marker-end="url(#{esc(arrow)})"><title>{esc(kind)}</title></path>')
        label, drawn = link_label(kind)[0], labelled.setdefault((s, d), [])
        if label in drawn:
            continue
        label_y += 12 * len(drawn)
        drawn.append(label)
        parts.append(f'<text x="{(x1 + x2) / 2:.0f}" y="{label_y:.0f}" text-anchor="middle" font-size="10.5" '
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
        stack = ""
        if node.get("members"):
            tip = ", ".join(node["members"][:40]) + (f" and {len(node['members']) - 40} more" if len(node["members"]) > 40 else "")
            subtitle = f"same links, {node['fixing']} to fix" if node["fixing"] else "same links"
            stack = "".join(f'<rect x="{x + o}" y="{y - o}" width="{bw}" height="{bh}" rx="4" fill="#fff" stroke="{colour}" '
                            f'stroke-width="1"/>' for o in (6, 3))
        parts.append(f'<g><title>{esc(tip)}</title>{stack}<rect x="{x}" y="{y}" width="{bw}" height="{bh}" rx="4" fill="#fff" '
                     f'stroke="{colour}"{border}/>'
                     f'<rect x="{x}" y="{y}" width="5" height="{bh}" rx="2" fill="{stripe}"/>'
                     f'<text x="{x + 12}" y="{y + 16}" font-size="12.5" font-family="Segoe UI,system-ui,sans-serif" fill="#14212b">'
                     f'{esc(name)}</text><text x="{x + 12}" y="{y + 31}" font-size="11" '
                     f'font-family="Segoe UI,system-ui,sans-serif" fill="#596872">{esc(subtitle)}</text></g>')
    return f'<div class="flow"><svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" ' \
           f'aria-label="How the resources of {esc(group["name"])} connect">{"".join(parts)}</svg></div>'


def fold(nodes, edges, least=3):
    """Boxes of one type with exactly the same links, such as 18 queues sending to one dead-letter queue, become one
    stacked box: drawn one by one they make a drawing too tall to read, or too big to draw at all."""
    alike = {}
    for n in sorted(nodes, key=lambda n: (nodes[n]["name"], n)):
        ins = frozenset((s, k) for s, d, k in edges if d == n)
        outs = frozenset((d, k) for s, d, k in edges if s == n)
        if ins or outs:  # boxes with no links are alike only in having none
            alike.setdefault((nodes[n]["type"], ins, outs), []).append(n)
    nodes, into = dict(nodes), {}
    rank = {t: i for i, t in enumerate(ORDER)}
    for (kind, _, _), members in alike.items():
        if len(members) < least:
            continue
        tiers = [nodes[n]["tier"] for n in members if nodes[n]["tier"] is not None]
        box = {"arn": members[0], "name": plural(len(members), TYPE_NAMES.get(kind, kind)), "type": kind,
               "tier": min(tiers, key=rank.get) if tiers else None, "rules": [],
               "members": [nodes[n]["name"] for n in members], "fixing": sum(1 for n in members if nodes[n]["rules"])}
        for n in members:
            into[n] = members[0]
            del nodes[n]
        nodes[members[0]] = box
    return nodes, sorted({(into.get(s, s), into.get(d, d), k) for s, d, k in edges})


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
    if group["name"] == ALONE:
        return "Linked to no other reviewed resource; arrows here come from triggers outside the review"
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
    return (f'<div class="first-step" data-finding="{esc(first["rule"] + " " + first["arn"])}"><p><b>Start with:</b> '
            f'{esc(title)} on <a href="#f-{esc(anchor(first["rule"] + first["arn"]))}">{esc(first["name"])}</a>: '
            f'{esc(first["detail"])}.</p>'
            f'<code>{esc(first["repro"])}</code> <button class="btn cmd" type="button">Copy</button>{RUN_CHECK}'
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
    return (f'<table class="rank"><thead><tr><th>Workload</th><th>Most important</th><th>Likely owner</th><th>Open</th></tr></thead>'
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
    rules = {rule: sum(1 for f in open_ if f["rule"] == rule and f["tier"] == 5) for rule in WASTE}
    return resources, rules


VERBS = {"SQS_MESSAGE_AGE": "fell behind", "DLQ_HAS_MESSAGES": "held failed messages",
         "LAMBDA_THROTTLES": "was throttled", "ELB_NO_HEALTHY_TARGET": "had no healthy target",
         "ECS_UNSTABLE": "ran below its desired count", "EVENTS_FAILED": "failed to deliver events",
         "CONNECT_FAILURES": "rejected calls or failed a flow", "SFN_FAILED": "had failed executions",
         "APIGW_5XX": "answered with server errors", "STREAM_ITERATOR_AGE": "fell behind its stream"}
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def short(day, today):
    d = date.fromisoformat(day[:10])
    return f"{d.day} {MONTHS[d.month - 1]}" + ("" if d.year == int(today[:4]) else f" {d.year}")


def planned(f):
    """Decided to fix or delete, and not yet due: still a problem, so still in the list."""
    return bool(f.get("decision")) and not f.get("baselined") and not f.get("expired")


def decision_state(f):
    return ("unverified" if f["status"] == "UNVERIFIED" else "planned" if planned(f) else "expired" if f.get("expired")
            else "none")


def decision_text(f, today):
    d = f["decision"]
    return f"{d['type']} {short(d['until'], today)}, {d['owner']}" + (f": {d['note']}" if d["note"] else "")


def named_link(f):
    text = f["name"] if not f["workload"] or f["workload"] == f["name"] else f"{f['name']} ({f['workload']})"
    target = f"w-{anchor(f['workload'])}" if f["workload"] else f"f-{anchor(f['rule'] + f['arn'])}"
    return f'<a href="#{esc(target)}">{esc(text)}</a>'


def tier_phrase(report, tier):
    """Resources in a tier and the verdict's words for them, decided ones named.

    Counts what the snapshot observed, decided or not: a decision does not undo a failure. A resource counts as
    planned or accepted only when every finding it has in the tier is decided.
    """
    found = {}
    for f in report["findings"]:
        if f["tier"] == tier:
            found.setdefault(f["arn"], []).append(f)
    accepted = sum(all(f.get("baselined") for f in fs) for fs in found.values())
    plans = sum(all(f.get("baselined") or planned(f) for f in fs) for fs in found.values()) - accepted
    decided = ", ".join(f"{n} {word}" for n, word in ((plans, "planned"), (accepted, "accepted")) if n)
    words = {1: f"{plural(len(found), 'resource')} failing, nobody alerted",
             2: f"{plural(len(found), 'running resource')} with no alarm",
             3: f"{plural(len(found), 'resource')} failing; an alert route exists, delivery not verified"}.get(tier, "")
    return len(found), words + (f" ({decided})" if decided else "")


def verdict(open_, report):
    """A one-line status, the latest unalerted failure and earlier failures still unalarmed (HTML: they link resources)."""
    (one, one_text), (two, two_text), (three, three_text) = (tier_phrase(report, t) for t in (1, 2, 3))
    unreadable, unverified = len(report.get("coverage", [])), tier_phrase(report, 0)[0]
    today = report["collected_at"][:10]
    if one:
        head = one_text
    elif three:
        head = three_text
    elif two:
        head = f"No failures, but {two_text}"
    elif unreadable or unverified:
        head = ("No failures seen, but this review could not read everything: "
                + " and ".join(part for part in (plural(unreadable, "API operation") + " unreadable" if unreadable else "",
                                                 plural(unverified, "resource") + " unchecked" if unverified else "") if part))
    else:
        head = "No failures, and every running resource has an alarm"
    latest = sorted((f for f in open_ if f["tier"] == 1 and f.get("last_seen")),
                    key=lambda f: (f["last_seen"], f["name"]), reverse=True)
    last = ""
    if latest:
        f = latest[0]
        if one == 1 and len(f["days"]) > 1:
            last = (f"{named_link(f)} {VERBS.get(f['rule'], 'has failed')} on {len(f['days'])} days since "
                    f"{short(f['days'][0], today)}, last on {short(f['last_seen'], today)}.")
        else:
            last = f"Most recent: {named_link(f)} {VERBS.get(f['rule'], 'failed')} on {short(f['last_seen'], today)}."
    older = {f["arn"]: f["last_seen"] for f in open_ if f["rule"] in FAILURES and f.get("last_seen") and f["tier"] == 2}
    earlier = (f"{plural(len(older), 'resource')} failed earlier in the last {report['window_days']} days (last on "
               f"{short(max(older.values()), today)}) and still {'has' if len(older) == 1 else 'have'} no alarm."
               if older else "")
    return head, last, earlier


def caller_kind(arn):
    """Who read the account, without a person's name: the page says it is private, so it must not print one."""
    kind = arn.split(":")[-1]
    if kind == "root":
        return "the root user"
    if kind.startswith("assumed-role/"):
        return f"role {kind.split('/')[1]}"
    return "an IAM user" if kind.startswith("user/") else "an IAM identity"


def status_line(open_, report):
    """Under the title: the verdict's words for tiers 1 to 3, each filtering All findings, and the latest failure."""
    head, last, earlier = verdict(open_, report)
    items = [(t, words) for t in (1, 2, 3) for n, words in [tier_phrase(report, t)] if n]
    if not items:
        return f'<p class="status"><b>{esc(head)}</b></p>'
    quote = text(f"{head}. {last}")
    still_open = {f["tier"] for f in open_}
    parts = "".join(
        (f'<button type="button" data-tier="{t}"><span class="sw" style="background:var(--t{t})"></span>{esc(words)}</button>'
         if t in still_open else
         f'<a href="#decisions"><span class="sw" style="background:var(--t{t})"></span>{esc(words)}</a>')
        + (ask_why(quote) if t == 1 else "") for t, words in items)
    detail = " ".join(x for x in (last, earlier) if x)
    return f'<p class="status">{parts}</p>' + (f'<p class="small status-detail">{detail}</p>' if detail else "")


def summary_table(open_, report, counts):
    """Atop All findings: open findings by harm, each row filtering the list, then resources nobody owns."""
    head, last, earlier = verdict(open_, report)
    resources = {t: len({f["arn"] for f in open_ if f["tier"] == t}) for t in ORDER}
    notes = {1: f"On {plural(resources[1], 'resource')}. {last}".strip(), 2: f"{esc(TIERS[2][1])} {earlier}".strip()}
    rows = "".join(
        f'<tr class="t{t}"><th><button type="button" data-tier="{t}"><span class="sw" style="background:var(--t{t})"></span>'
        f'{esc(TIERS[t][0])}</button></th><td class="num">{counts[t]}</td><td>{notes.get(t) or esc(TIERS[t][1])}</td></tr>'
        for t in ORDER if counts[t])
    unknown, total = report["owners"].get("unknown", 0), sum(report["resources"].values())
    if unknown:
        rows += (f'<tr><th>No recorded owner</th><td class="num">{unknown}</td><td>Resources, of {total}. A decision in '
                 f'All findings records the real owner.</td></tr>')
    return (f'<table class="summary"><caption>{esc(head)}</caption><thead><tr><th>Open findings</th>'
            f'<th class="num">Findings</th><th>What it means</th></tr></thead><tbody>{rows}</tbody></table>')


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
            ("Spend", spend_text, "cost", "Cost"), ("Access", blind_text, "blind", "What is hidden" if denied else "Details")]


def not_read_html(report):
    return '<dl class="read">' + "".join(
        f'<dt>{label}</dt><dd>{esc(text)}' + (f' <a href="#{tab}">{link}</a>' if link else "") + '</dd>'
        for label, text, tab, link in not_read(report)) + '</dl>'


def partial_view(report):
    """Above the fold on Start here: what this review did not read, so its silence is not read as a pass."""
    denied, spend, security = len(report["coverage"]), report["cost"]["spend"]["status"], report["security"]["status"]
    gaps = ([f'{plural(denied, "kind of call", "kinds of call")} denied (<a href="#blind">what is hidden</a>)']
            if denied else [])
    if spend != "ok":
        gaps.append('Spend not read (<a href="#cost">needs --cost</a>)' if spend == "not collected"
                    else f'Cost Explorer {esc(spend)} (<a href="#cost">cost</a>)')
    if security != "ok":
        gaps.append('No security scan imported (<a href="#security">how to add it</a>)')
    if not gaps:
        return ""
    return (f'<p class="partial"><b>Partial view:</b> <span>{" · ".join(gaps)}</span>'
            '<span class="small">Unread checks are not passes.</span></p>')


def owner_question(brief):
    return (f'<div class="owner-q"><b>Question for the owner:</b> {esc(brief["question"]["text"])}</div>'
            if brief and brief["question"] else "")


def uncited(open_, decisions):
    """Under the conclusions: failing resources nobody is alerted about that no conclusion cites, so none is hidden."""
    cited = {c.split(" ", 1)[1] for d in decisions for c in d["cites"]}
    missed = {}
    for f in sorted(open_, key=lambda f: (f["rule"] not in FAILURES, f["name"])):  # link the failure, not its missing alarm
        if f["tier"] == 1 and f["arn"] not in cited:
            missed.setdefault(f["arn"], f)
    if not missed:
        return ""
    links = ", ".join(f'<a href="#f-{esc(anchor(f["rule"] + f["arn"]))}">{esc(f["name"])}</a>'
                      for f in sorted(missed.values(), key=lambda f: f["name"]))
    return (f'<p class="uncited">{plural(len(missed), "more resource")} failing, nobody alerted, not in these '
            f'conclusions: {links}</p>')


def brief_panel(report, rules, open_):
    """The agent's reply, on the first page the owner sees: labelled as its interpretation, linked to its evidence."""
    brief = report.get("brief")
    if not brief or not brief["decisions"]:
        return ""
    author = (brief["decisions"][0]["author"] if brief["decisions"] else (brief["question"] or {}).get("author", ""))
    tiers = {f["rule"] + " " + f["arn"]: f["tier"] for f in report["findings"]}
    accepted = {f["rule"] + " " + f["arn"]: f["decision"]["until"] for f in report["findings"] if f.get("baselined")}
    rank = {t: i for i, t in enumerate(ORDER)}
    items = ""
    for d in brief["decisions"]:
        chips = "".join(f'<a class="chip" href="#f-{esc(anchor(c.replace(" ", "", 1)))}">{esc(rules[c.split(" ", 1)[0]]["title"].lower())}'
                        f' ({esc(c.split(" ", 1)[1].rsplit(":", 1)[-1].rsplit("/", 1)[-1])})</a>' for c in d["cites"])
        rows = [(label, esc(d[key])) for key, label in (("observed", "Seen"), ("matters", "Impact"), ("unknown", "Unknown"))
                if d.get(key)]
        rows += [("Check", command("", d["check"], True))] if d.get("check") else []
        rows += [("If", f'<b>{esc(b["if"])}:</b> {esc(b["then"])}') for b in d.get("branches", [])]
        rows += [("Done when", esc(d["verify"]))] if d.get("verify") else []
        fields = "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows)
        worst = min((tiers[c] for c in d["cites"] if c in tiers), key=rank.get, default=None)
        risk = (f'Risk accepted until {short(min(accepted[c] for c in d["cites"]), report["collected_at"][:10])} · '
                if set(d["cites"]) <= set(accepted) else "")
        items += (f'<details class="concl fold" data-finding="{esc(d["cites"][0])}">'
                  f'<summary>{dot(worst)}<h3>{esc(d["title"])}</h3><span class="preview">{esc(d["observed"])}</span>'
                  f'<span class="small">{risk}{plural(len(d["cites"]), "finding")}</span></summary><dl class="kv">{fields}</dl>'
                  f'<div class="evidence"><span class="small">Evidence:</span>{chips}<a class="small" href="#f-'
                  f'{esc(anchor(d["cites"][0].replace(" ", "", 1)))}">Decide what to do</a>'
                  f'{ask_why(d["title"] + ". " + d["observed"], d["cites"][0])}</div></details>')
    count = len(brief["decisions"])
    expand = '<button class="btn expand-all" type="button" hidden>Expand all</button>' if count > 1 else ""
    return (f'<section class="brief" aria-labelledby="brief-h"><div class="brief-head"><h2 id="brief-h">What the agent '
            f'concluded</h2><span class="small">{plural(count, "conclusion")} · written by {esc(author)} from the findings '
            f'they cite</span>{expand}</div>{items}{uncited(open_, brief["decisions"])}{owner_question(brief)}</section>')


def lower_priority(open_):
    """One line for what is not urgent, so the list above stays the only priority list."""
    counts = [(n, TIERS[t][0].lower()) for t in (4, 5, 0) for n in [sum(1 for f in open_ if f["tier"] == t)] if n]
    if not counts:
        return ""
    paid = sum(f.get("monthly") or 0 for f in open_)
    return (f'<p class="lower"><b>Lower priority:</b> {", ".join(f"{n} {label}" for n, label in counts)}'
            f'{f"; about {money(paid)} a month paid for what may be unused" if paid else ""}. '
            '<a href="#cost">Cost</a> · <a href="#findings">All findings</a></p>')


def overview(open_, report, todo, workloads):
    first = "".join(
        f'<li data-finding="{esc(items[0]["rule"] + " " + items[0]["arn"])}"><div><a href="#a-{esc(anchor(rule))}">{esc(ACTIONS.get(rule, rule))}</a>'
        f'<div class="small">{plural(len(items), "resource")}, '
        f'{esc(", ".join(sorted({f["owner"] for f in items})[:3]))}{" and others" if len({f["owner"] for f in items}) > 3 else ""}'
        f'</div></div></li>'
        for rule, items in todo[:5]) or '<li><div class="none">Nothing to do.</div></li>'
    counts = report["resources"]
    by_rule = {rule: len(items) for rule, items in todo}
    owners = report["owners"]
    owner_total = sum(owners.values()) or 1
    owner_colours = {"tag": "#2f6b4f", "stack": "#4f8a6c", "CloudTrail": "#93b59f", "AWS-created": "#c6d3cb", "unknown": "var(--t2)"}
    owner_bar = "".join(f'<i style="width:{100 * n / owner_total:.2f}%;background:{owner_colours.get(k, "#999")}" title="{esc(k)}: {n}"></i>'
                        for k, n in owners.items())
    owner_keys = "".join(f'<span><span class="sw" style="background:{owner_colours.get(k, "#999")}"></span> {esc(k)} {n}</span>'
                         for k, n in owners.items())
    live = report.get("monitoring", [])
    rated = ('<p class="small">Live resources by rating (<a href="#monitoring">what each one is missing</a>):</p>'
             + grade_bar(live)) if live else ""
    rows = [("Live and missing an alarm anyone receives",
             sum(1 for r in live if any(c[1] == "gap" and "alarm" in c[0].lower() for c in r["cells"])), len(live), "var(--t2)"),
            ("Log groups that never expire", by_rule.get("LOG_RETENTION", 0), counts.get("log_group", 0), "var(--t4)"),
            ("Buckets without lifecycle rules", by_rule.get("S3_LIFECYCLE", 0), counts.get("bucket", 0), "var(--t4)"),
            ("Functions on old runtimes", by_rule.get("LAMBDA_RUNTIME", 0), counts.get("function", 0), "var(--t4)"),
            ("Queues without a dead-letter queue", by_rule.get("SQS_DLQ", 0), counts.get("queue", 0), "var(--t4)"),
            ("Idle or empty", idle_counts(open_)[0], sum(counts.values()), "var(--t5)")]
    meters = "".join(f'<div>{esc(label)}</div><div class="meter"><i style="width:{100 * n / (m or 1):.2f}%;background:{c}"></i></div>'
                     f'<div class="ratio">{n} of {m}</div>' for label, n, m, c in rows if m)
    brief = report.get("brief")
    # One priority list: the agent's conclusions when it wrote any, else the report's own, never both
    priorities = (brief_panel(report, report["rules"], open_) if brief and brief["decisions"] else
                  f'<section class="first-actions"><h2>Do these first</h2><p class="lead">Ordered by harm: failures nobody '
                  f'hears about come before tidying.</p><ol class="first">{first}</ol>{owner_question(brief)}</section>')
    return f"""<section class="panel" id="start" role="tabpanel" aria-labelledby="tab-start">
{partial_view(report)}{priorities}{lower_priority(open_)}<div class="cols"><div><h2>Workloads at risk</h2><p class="lead">Resources that call each other, share a dead-letter queue or a stack, worst
first. <a href="#workloads">All workloads</a>.</p>{ranked(workloads, 5)}</div>
<div><h2>What this review read</h2><p class="lead">What it did not read is not a pass.</p>{not_read_html(report)}
<h2>Account hygiene</h2><p class="lead">How much of the account follows the basics.</p>
{rated}
<div class="hyg" style="margin-top:14px">{meters}</div>
<h3 style="margin-top:22px">Who owns what</h3><p class="small">Where each resource's owner came from. Unknown means
nobody tagged it, it is in no stack, and CloudTrail's 90 days do not show who made it.</p>
<div class="meter" style="height:14px">{owner_bar}</div><div class="keys">{owner_keys}</div></div></div>
</section>"""


# Fix commands that cannot be undone: never offered as one bulk copy, always labelled and explained.
IRREVERSIBLE = {"LOG_RETENTION": "Setting retention deletes every log event older than the period, within about three days "
                                 "of running it. Export what must be kept to S3 first (aws logs create-export-task), or "
                                 "choose a longer period."}


def change_label(rule):
    return "Change (irreversible)" if rule in IRREVERSIBLE else "Change"


RUN_CHECK = '<button class="btn agent run-check" type="button" hidden>Agent: run it</button>'


def command(label, text, check=False):
    """check: a read-only command, which the served page can ask the agent to run."""
    tokens = " ".join(f"<span>{esc(token)}</span>" for token in text.split(" "))  # on paper, breaks between flags only
    return (f'<div class="cmdline">{f"<span class=small>{label}</span> " if label else ""}<code>{tokens}</code> '
            f'<button class="btn cmd" type="button">Copy</button>{RUN_CHECK if check else ""}</div>')


def tier_counts(items):
    """'1 failing, nobody alerted; 9 configuration': the worst tier alone would make every resource look urgent."""
    counts = {t: sum(1 for f in items if f["tier"] == t) for t in ORDER}
    return "; ".join(f"{n} {TIERS[t][0].lower()}" for t, n in counts.items() if n)


def prevent(f):
    """Pilot: the Terraform check that stops a new one, and the practice behind it, on rules that fit one closely."""
    p = f.get("practice")
    if not p:
        return ""
    harness = (f'<p>In Terraform, the aws-iac-team-harness check <code>{esc(f["harness"])}</code> fails a change that adds '
               f'one with no alarm on it.</p>' if f["harness"] else "")
    return (f'<div class="step prevent"><h4>Prevent it next time</h4>{harness}<p>Well-Architected, {esc(p["pillar"])}: '
            f'{esc(p["title"])} (<a href="{esc(p["url"])}" rel="noreferrer">{esc(p["id"])}</a>).</p></div>')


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
        # folded: the long change commands made every row 6 to 8 lines; the read-only check stays in view
        change = (f'<div class="cmdline small">Change: in stack {esc(f["stack"])}, edit the template.</div>' if f["stack"] else
                  f'<details class="change"><summary class="small">{change_label(f["rule"])} command</summary>'
                  f'{command("", f["fix_command"])}</details>' if f["fix_command"] else "")
        return (f'<tr><td class="name">{dot(f["tier"])}<a href="#f-{esc(anchor(f["rule"] + f["arn"]))}">{esc(f["name"])}</a>'
                f'<div class="why">{esc(f["detail"])}</div>{sparkline(f.get("series"))}</td>'
                f'<td>{esc(f["workload"]) or "<span class=small>none</span>"}</td><td>{esc(f["owner"])}</td>'
                f'<td>{command("Check", f["repro"], True)}{change}</td></tr>')

    refs = ", ".join(x for x in (first["control"] and f"Security Hub {first['control']}", first["harness"]) if x)
    return f"""<details class="task fold" id="a-{esc(anchor(rule))}" data-finding="{esc(first['rule'] + ' ' + first['arn'])}"{' open' if open_ else ''}><summary>{dot(worst)}
<div><h3>{esc(ACTIONS.get(rule, first['title']))}</h3><span class="small">{esc(tier_counts(items))}</span></div>
<span class="small">{plural(len(items), 'resource')}</span></summary>
<div class="body"><p>{esc(first['title'])}. {esc(first['why'])}{' (' + esc(refs) + ')' if refs else ''}</p>
<div class="steps"><div class="step"><h4>Check (read-only)</h4><p>Confirm it on {esc(first['name'])} before changing anything.</p>
{command("", first["repro"], True)}</div>
<div class="step"><h4>Change (the owner runs it)</h4><p>{esc(first['fix'])}</p>{caution}{script}</div>{prevent(first)}</div>
<table class="fixed"><thead><tr><th style="width:28%">Resource</th><th style="width:11%">Workload</th><th style="width:11%">Likely owner</th><th style="width:50%">Commands</th></tr></thead>
<tbody{paged(PAGE['resources'], len(items))}>{"".join(row(f) for f in items)}</tbody></table></div></details>"""


def views(kinds, findings, on):
    """All findings and To do are two views of one list: each links to the other."""
    each, by = f"Each finding ({findings})", f"By kind of problem ({kinds})"
    return ('<p class="views">' + (f'<b>{each}</b> · <a href="#todo">{by}</a>' if on == "findings" else
                                    f'<a href="#findings">{each}</a> · <b>{by}</b>') + '</p>')


def todo_panel(todo, report, count):
    body = "".join(action_section(rule, items, open_=i == 0) for i, (rule, items) in enumerate(todo)) or \
        '<p class="none">Nothing to do: every finding is fixed or its risk is accepted.</p>'
    return f"""<section class="panel" id="todo" data-tab="findings" data-name="To do" aria-labelledby="todo-h">
{views(len(todo), count, "todo")}<h2 id="todo-h">To do</h2><p class="lead">One task per kind of problem, worst first. An alarm counts only when its action reaches someone: a confirmed subscriber or an on-call tool. Each starts with a read-only check, then the
change the owner makes, then the resources it covers. Decide each one in <a href="#findings">All findings</a>, so the
next review shows what is planned and what is new.</p>{body}</section>"""


TYPE_PLURALS = {"function": "Functions", "queue": "Queues (not dead-letter queues)", "service": "ECS services",
                "load_balancer": "Load balancers", "event_rule": "EventBridge rules",
                "connect_instance": "Connect instances", "state_machine": "State machines", "api": "APIs (REST and HTTP)"}
GRADES = {"at risk": ("var(--t1)", "failed, and the alarm that would have told someone is missing"),
          "can be better": ("var(--t2)", "something on the checklist is missing"),
          "can't tell": ("var(--t0)", "this caller could not read enough to judge"),
          "good": ("#55703f", "every check below passes")}  # review.GRADES, worst first


def hygiene(rows):
    """Grade counts over live resources, and per check how many pass: what is done well and what can be better."""
    grades = {g: sum(1 for r in rows if r.get("grade") == g) for g in GRADES}
    checks = []
    for kind in TYPE_PLURALS:
        mine = [r for r in rows if r["type"] == kind]
        for i, title in enumerate(c[0] for c in (mine[0]["cells"] if mine else [])):
            states = [r["cells"][i][1] for r in mine if r["cells"][i][1] != "n/a"]
            if states:
                checks.append((kind, title, states.count("ok"), states.count("gap"), states.count("unknown")))
    return grades, checks


def grade_bar(rows):
    grades, _ = hygiene(rows)
    total = sum(grades.values())
    if not total:
        return ""
    bar = "".join(f'<i style="width:{100 * n / total:.2f}%;background:{GRADES[g][0]}" title="{esc(g)}: {n}"></i>'
                  for g, n in grades.items() if n)
    keys = "".join(f'<span><span class="sw" style="background:{GRADES[g][0]}"></span> {esc(g)} {n}</span>'
                   for g, n in grades.items())
    return f'<div class="meter" style="height:14px">{bar}</div><div class="keys">{keys}</div>'


def grade_text(rows):
    grades, checks = hygiene(rows)
    done = [f"{lower(title)} on {ok} of {ok + gap + unknown} {TYPE_NAMES[kind]}s"
            for kind, title, ok, gap, unknown in checks if ok and not gap]
    better = [f"{lower(title)} missing on {gap} of {ok + gap + unknown} {TYPE_NAMES[kind]}s"
              for kind, title, ok, gap, unknown in checks if gap]
    return (", ".join(f"{n} {g}" for g, n in grades.items()), done, better)
CELL_TEXT = {"ok": "yes", "gap": "missing", "unknown": "can't tell", "n/a": "n/a"}


def lower(title):
    """Lower-case a column title for a sentence, keeping product names and acronyms such as DLQ."""
    return title if title.startswith("Container Insights") else title[:1].lower() + title[1:]


def monitoring_panel(rows):
    """What a team would want to know before it breaks: per live resource, which signal exists and which is missing."""
    if not rows:
        body = '<p class="none">No live function, queue, service, load balancer, rule or contact center in this review.</p>'
    else:
        _, done, better = grade_text(rows)
        gapped = [kind for kind, _, _, gap, _ in hygiene(rows)[1] if gap]  # grade_text's order: one per better
        body = (f'<h3>Hygiene rating</h3>{grade_bar(rows)}<p class="small">'
                + "; ".join(f"<b>{esc(g)}</b>: {esc(why)}" for g, (_, why) in GRADES.items()) + '.</p>'
                '<div class="cols"><div><h3>Done well</h3><ul class="links">'
                + ("".join(f"<li>{esc(x[:1].upper() + x[1:])}</li>" for x in done) or '<li class="none">Nothing yet.</li>')
                + '</ul></div><div><h3>Can be better</h3><div class="chips" style="margin-top:6px">'
                + ("".join(f'<a class="chip" href="#m-{kind}">{esc(x[:1].upper() + x[1:])}</a>' for kind, x in zip(gapped, better))
                   or '<p class="none">Nothing.</p>')
                + '</div></div></div>')
        for kind in TYPE_PLURALS:
            mine = sorted((r for r in rows if r["type"] == kind), key=lambda r: list(GRADES).index(r["grade"])
                          if r.get("grade") in GRADES else len(GRADES))
            if not mine:
                continue
            shown = [i for i in range(len(mine[0]["cells"])) if any(r["cells"][i][1] != "n/a" for r in mine)]
            mine = [{**r, "cells": [r["cells"][i] for i in shown]} for r in mine]
            titles = [c[0] for c in mine[0]["cells"]]
            gaps = ", ".join(f"{lower(title)} missing on {sum(1 for r in mine if r['cells'][i][1] == 'gap')}"
                             for i, title in enumerate(titles) if any(r["cells"][i][1] == "gap" for r in mine))

            def cell(c):
                text = CELL_TEXT[c[1]]
                inner = f'<a href="#f-{esc(anchor(c[2].replace(" ", "", 1)))}">{text}</a>' if c[2] else text
                return f'<td class="cell {c[1].replace("/", "")}">{inner}</td>'

            body += (f'<h3 id="m-{kind}" style="margin-top:22px">{TYPE_PLURALS[kind]} ({len(mine)})</h3>'
                     f'<p class="small">{esc(gaps[:1].upper() + gaps[1:]) + "." if gaps else "Nothing missing."}</p>'
                     '<table><thead><tr><th>Resource</th><th>Rating</th>' + "".join(f"<th>{esc(t)}</th>" for t in titles)
                     + '<th>Alert reaches someone</th></tr></thead>'
                     f'<tbody{paged(PAGE["table"], len(mine))}>'
                     + "".join(f'<tr><td class="name">{esc(r["name"])}</td><td class="cell"><span class="sw" style="background:'
                               f'{GRADES.get(r.get("grade"), ("var(--none)",))[0]}"></span> {esc(r.get("grade", ""))}</td>'
                               f'{"".join(cell(c) for c in r["cells"])}'
                               f'<td class="cell">{esc(r["route"])}</td></tr>' for r in mine)
                     + '</tbody></table>')
    return f"""<section class="panel" id="monitoring" role="tabpanel" aria-labelledby="tab-monitoring">
<h2>Monitoring coverage</h2><p class="lead">Teams test that things work, less often that they would hear when they stop.
One row per live resource: whether its logs are kept, whether an alarm watches the way it fails, and whether that alarm
reaches anyone. The rating is computed from these columns and the findings, not written by anyone. <b>Missing</b> links to the finding with the fix; <b>can't tell</b> means this caller could not read it.
"Delivered" means the alarm topic sent notifications in the window: a working route, not proof anyone read them.</p>
{body}</section>"""


def workload_section(group, rules, open_=False):
    def pills(r):
        return "".join(f'<a class="pill {tier_class(r["tiers"].get(rule, r["tier"]))}" href="#f-{esc(anchor(rule + r["arn"]))}">'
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
    aside = (f'<span class="aside"><span>{esc(lead(first))}</span><span class="small">on {esc(first["name"])}; likely owner {esc(owners)}</span>'
             f'{tally(group["by_tier"])}</span>' if first else f'<span class="aside small">Nothing to fix; likely owner {esc(owners)}</span>')
    return f"""<details class="wl fold" id="w-{esc(anchor(group['name']))}"{' open' if open_ else ''}><summary>{dot(group['worst'])}
<div><h3>{esc(group['name'])}</h3><div class="reason">{plural(len(group['resources']), 'resource')}; {esc(reason(group))}</div></div>
{aside}</summary><div class="body">
{analysis(group, rules)}{first_step(group)}{notes}{drawing}{links}
<table><thead><tr><th>Resource</th><th>Type</th><th>Likely owner</th><th>To fix</th></tr></thead>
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
          ("LAMBDA_PC_UNUSED", "function"): "Provisioned concurrency mostly unused",
          ("IDLE", "nat_gateway"): "Idle NAT gateways", ("IDLE", "vpc_endpoint"): "Idle interface endpoints",
          ("ALARM_ORPHANED", "alarm"): "Alarms on resources that are gone",
          ("APIGW_CACHE_UNUSED", "api"): "API caches nothing hits",
          ("DDB_CAPACITY_UNUSED", "table"): "Table capacity mostly unused",
          ("KINESIS_SHARDS_UNUSED", "stream"): "Stream shards mostly unused"}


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
                   f'<div><h3>{esc(label)}</h3><span class="small">{plural(len(items), "resource")}; likely owners {esc(top)}'
                   f'{" and others" if len(owners) > 3 else ""}</span></div>'
                   f'<span class="aside"><b>{money(total)}</b><span class="small">a month</span></span>'
                   f'</summary><div class="body"><table><thead><tr><th>Resource</th><th>Why</th><th>Likely owner</th>'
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
    split = "; ".join(f'{plural(n, WASTE[rule])} in <a href="#a-{esc(anchor(rule))}">{esc(ACTIONS[rule])}</a>'
                      for rule, n in by_rule.items() if n)
    return f"""<section class="panel" id="cost" role="tabpanel" aria-labelledby="tab-cost">
<h2>Spend in this region</h2>{spend_html}
<h2>Savings AWS recommends</h2>{hub_html}
<h2>Log storage</h2>{logs_html}
<h2>Paid for, maybe unused</h2>{unused_html}<p class="lead">{f'{idle} idle or empty: {split}.' if idle else "No idle resource found."}
Reviewed here: idle functions, queues, services, load balancers, NAT gateways and interface endpoints; unused provisioned
concurrency, table capacity and stream shards; API caches nothing hits; alarms on deleted resources; instances stopped for
30 days or more, unattached EBS volumes and unused Elastic IPs. Instance and database rightsizing: Cost Optimization
Hub.</p></section>"""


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
    # without a scan there is no tab: the partial-view line says so and links here
    head = ('role="tabpanel" aria-labelledby="tab-security"' if security["status"] == "ok" else
            'data-tab="start" data-name="Security" aria-labelledby="security-h"')
    return f"""<section class="panel" id="security" {head}>
{'' if security["status"] == "ok" else '<p class="views"><a href="#start">Back to Start here</a></p>'}<h2 id="security-h">Security</h2>{body}</section>"""


# The question an investigation of each failure starts from; the rest of the request is the finding's own evidence.
QUESTIONS = {
    "LAMBDA_ERRORS": "What made it fail on those days, is it still failing, and did a retry finish the work?",
    "LAMBDA_THROTTLES": "What hit the concurrency limit on those days, and were throttled events lost?",
    "SQS_MESSAGE_AGE": "Why did messages wait that long, and did the consumer fail on the same days?",
    "DLQ_HAS_MESSAGES": "What failed to put these messages here, and can they be replayed?",
    "ECS_UNSTABLE": "Why does the service run below its desired count: failing tasks, a failed deployment, or capacity?",
    "ELB_NO_HEALTHY_TARGET": "Why do the targets fail their health check, and since when?",
    "EVENTS_FAILED": "Which target refused the events on those days (permissions, throttling, a deleted target), and were "
                     "the lost events needed?",
    "CONNECT_FAILURES": "Which calls were rejected or which flow failed on those days, and did callers get through on retry?",
    "SFN_FAILED": "Which state failed in those executions and with what error, and was the work redone?",
    "APIGW_5XX": "Which routes returned the 5xx responses on those days, and was it the integration or its permission?",
    "STREAM_ITERATOR_AGE": "Is one record failing and blocking its shard, or is the function too slow for the stream?",
}


def investigation(f, account, region, day):
    """A request anyone can paste into an agent or send to the owner, built from the finding, never written by a model."""
    route = {1: "nobody is alerted", 2: "nobody is alerted", 3: "an alert route exists, delivery not verified"}.get(f["tier"], "")
    return (f"Investigate {f['name']} ({TYPE_NAMES.get(f['type'], f['type'])}) in account {account}, {region}. "
            f"From the account review of {day}: {f['title'].lower()}; {f['detail']}. "
            + (f"Alert route: {route}. " if route else "")
            + f"Question: {QUESTIONS[f['rule']]} Start with this read-only check: {f['repro']}")


def owner_note(f):
    if f["owner"] == "unknown":
        return ("Owner unknown: no owner tag, stack or CloudTrail creator"
                + (f" ({f['owner_source']})" if f["owner_source"] else "") + "; a decision records the real one.")
    return f"Likely owner from {f['owner_source']}; a decision records the real one."


def ask_why(quote, finding=None):
    """Shown only when served: asks the agent for the reasoning behind the claim it sits beside."""
    target = f"{finding['rule']} {finding['arn']}" if isinstance(finding, dict) else finding or ""
    return (f' <button class="btn agent ask-why" type="button" hidden data-quote="{esc(" ".join(quote.split())[:1000])}" '
            f'data-finding="{esc(target)}">Ask why</button>')


def agent_box(f):
    """Shown only when serve.py serves the page: adds this finding to the message for the agent."""
    buttons = "".join(f'<button class="btn ask" type="button" data-intent="{intent}">{label}</button> '
                      for intent, label in (("explain", "Explain"), ("fix", "Suggest a fix"), ("question", "Ask…")))
    return f'<p class="agent agent-acts" hidden><span class="small">Agent:</span> {buttons}</p>'


AGENT_PANEL = """<aside id="agent-panel" aria-label="Conversation with the agent" hidden>
<div class="ap-head"><span class="ap-live"></span><h2>Agent</h2><span class="small ap-state">connecting…</span>
<button class="btn" type="button" id="ap-hide">Hide</button></div>
<div class="ap-log" aria-live="polite"><p class="ap-empty">Use Explain, Suggest a fix or Ask on a finding, select any text and Annotate it,
then send. You can also tell it what you decide: it repeats the findings, owner and date before it saves. The agent answers here. It can read the account; changes stay yours to run.</p></div>
<div class="ap-compose"><div class="starters" aria-label="Suggested questions"><button class="btn" type="button">What should I fix first, and why?</button>
<button class="btn" type="button">Which of these failures would a customer notice?</button>
<button class="btn" type="button">What can't this review see that I should worry about?</button></div>
<div class="chips" aria-label="Added to this message"></div>
<textarea id="ap-text" aria-label="Message for the agent" placeholder="Write a message for the agent…"></textarea>
<div class="ap-send"><span class="small" id="ap-status" aria-live="polite">Ctrl+Enter sends</span>
<button class="btn primary" id="ap-send" type="button">Send to agent</button></div>
<details class="ap-preview"><summary class="small">What the agent gets</summary><pre></pre></details></div></aside>
<button class="btn primary" id="agent-toggle" type="button" hidden>Agent</button>
<button class="btn primary" id="annotate" type="button" hidden>Annotate</button>
<div id="ask-pop" role="dialog" aria-labelledby="ask-what" hidden><b id="ask-what"></b>
<textarea id="ask-note" aria-label="Note for the agent"></textarea>
<div class="ap-send"><span class="small" id="ask-status"></span><span><button class="btn" type="button" id="ask-cancel">Cancel</button>
<button class="btn primary" type="button" id="ask-add">Add to message</button></span></div></div>"""


def finding_row(f, today, report=None):
    decision = f.get("decision")
    owner = decision["owner"] if decision else "" if f["owner"] == "unknown" else f["owner"]
    note = decision["note"] if planned(f) else ""
    label = "Planned" if planned(f) else "Expired" if decision else ""
    pills = "".join([
        f'<span class="pill">{esc(TYPE_NAMES.get(f["type"], f["type"]))}</span>',
        f'<span class="pill recent" title="created or changed in the last 30 days">changed {esc(f["changed"])}</span>' if f["recent"] else "",
        f'<a class="pill" href="#w-{esc(anchor(f["workload"]))}">{esc(f["workload"])}</a>' if f["workload"] else "",
    ])
    refs = ", ".join(x for x in (f["control"] and f"Security Hub {f['control']}", f["harness"]) if x)
    decided = f'<p class="why"><b>{label}:</b> {esc(decision_text(f, today))}</p>' if decision else ""
    change = (f'<p class="small">Change: in stack {esc(f["stack"])}, edit the template.</p>' if f["stack"] else
              command(change_label(f["rule"]), f["fix_command"]) if f["fix_command"] else "")
    ask = ""
    if report and f["rule"] in QUESTIONS:
        ask_id = f"i-{anchor(f['rule'] + f['arn'])}"
        ask = (f'<textarea id="{esc(ask_id)}" hidden>{esc(investigation(f, report["account"], report["region"], today))}'
               f'</textarea><p><button class="btn" type="button" data-copy="{esc(ask_id)}">Copy investigation request</button> '
               '<span class="small">For an agent, or to send to the owner.</span></p>')
    short_state = f"{label}: {decision['type']} {short(decision['until'], today)}" if decision else ""
    state = "" if f["status"] == "UNVERIFIED" else (
        f'<span class="state {label.lower()}" data-text="{esc(short_state)}" data-kind="{label.lower()}">{esc(short_state)}</span>')
    decide = "<div></div>" if f["status"] == "UNVERIFIED" else f"""
<div class="decide"><b>Decision</b>
 <input class="owner" aria-label="owner of {esc(f['name'])}" placeholder="owner" value="{esc(owner)}">
 <select aria-label="decision for {esc(f['name'])}"><option value="">decide…</option><option value="fix by">fix by</option>
  <option value="accept until">accept until</option><option value="delete by">delete by</option></select>
 <input class="until" type="date" aria-label="date for {esc(f['name'])}" min="{esc(today)}">
 <input class="note" aria-label="note for {esc(f['name'])}" placeholder="why, ticket" value="{esc(note)}">
</div>"""
    return f"""<details class="row fold" id="f-{esc(anchor(f['rule'] + f['arn']))}" data-id="{esc(f['rule'])}" data-resource="{esc(f['arn'])}" data-tier="{f['tier']}" data-type="{esc(f['type'])}" data-owner="{esc(f['owner'])}" data-decision="{decision_state(f)}">
<summary>{dot(f['tier'])}<b>{esc(f['title'])}</b><span class="name">{esc(f['name'])}</span><span class="small">{last_failure(f, today)}</span><span>{esc(f['owner'])}</span>{state}</summary>
<div class="row-body"><div><p>{esc(f['detail'])}</p><p class="why">{esc(f['why'])}{' (' + esc(refs) + ')' if refs else ''}</p>{decided}
<p>{pills} <span class="small">{esc(owner_note(f))}</span></p>{command("Check", f["repro"], True)}{change}{ask}{agent_box(f)}</div>{decide}</div></details>"""


SAVE_BUTTONS = ('<button class="btn primary save-decisions when-served" type="button" hidden>Save decisions</button>'
                '<button class="btn primary download-decisions when-file" type="button">Download decisions</button> '
                '<span class="copy-status small" aria-live="polite"></span>')


def findings_panel(open_, today, report, harm="", tasks=0):
    types = sorted({f["type"] for f in open_})
    tier_options = "".join(f'<option value="{t}">{esc(TIERS[t][0])}</option>' for t in ORDER)
    type_options = "".join(f'<option value="{esc(t)}">{esc(TYPE_NAMES.get(t, t))}</option>' for t in types)
    rank = {t: i for i, t in enumerate(ORDER)}
    rows = "".join(finding_row(f, today, report) for f in sorted(open_, key=lambda f: rank[f["tier"]]))
    index = json.dumps([[f["rule"], f["arn"], f["title"]] for f in report["findings"]]).replace("</", "<\\/")

    def options(counts):  # most findings first: the big groups are the ones worth deciding together
        return "".join(f'<option value="{esc(value)}">{esc(label)} ({n})</option>'
                       for (value, label), n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][1])))
    kinds, owners = {}, {}
    for f in open_:
        label = report["rules"][f["rule"]]["title"]  # IDLE titles differ by type: one option for the rule
        kinds[f["rule"], label] = kinds.get((f["rule"], label), 0) + 1
        owners[f["owner"], f["owner"]] = owners.get((f["owner"], f["owner"]), 0) + 1
    states = {"none": "not decided", "planned": "planned", "expired": "expired", "unverified": "can't be checked"}
    split = {state: sum(decision_state(f) == state for f in open_) for state in states}
    decision_options = "".join(f'<option value="{s}">{esc(states[s].capitalize())} ({split[s]})</option>'
                               for s in ("none", "planned", "expired") if split[s])
    decided = (f'<p class="small">{esc(", ".join(f"{n} {states[s]}" for s, n in split.items() if n))}.</p>'
               if split["planned"] or split["expired"] else "")
    return f"""<section class="panel" id="findings" role="tabpanel" aria-labelledby="tab-findings">
<h2>All findings</h2><p class="lead">Every open finding, worst first. Open one for the read-only command that shows it,
the change that fixes it, and the decision: an owner, fix by, accept until or delete by, and a date. A decision stays a
draft in this page until you save it. Filter the list to decide in bulk.</p>
{harm}{views(tasks, len(open_), 'findings')}{decided}<div class="tools"><input id="q" type="search" placeholder="Search names, owners, details" aria-label="Search findings">
<select id="tier" aria-label="Filter by harm"><option value="">Any harm</option>{tier_options}</select>
<select id="type" aria-label="Filter by type"><option value="">Any type</option>{type_options}</select>
<select id="rule" aria-label="Filter by finding"><option value="">Any finding</option>{options(kinds)}</select>
<select id="owner" aria-label="Filter by owner"><option value="">Any owner</option>{options(owners)}</select>
<select id="decision" aria-label="Filter by decision"><option value="">Any decision</option>{decision_options}</select>
<span id="shown" class="small"></span> <button type="button" class="btn" id="show-all" hidden>Show all</button>
{SAVE_BUTTONS}</div>
<div class="bulk" id="bulk" hidden><b>For the <span id="bulk-n"></span> shown</b>
<input id="bulk-owner" placeholder="owner" aria-label="Owner for the findings shown">
<button class="btn" type="button" id="bulk-set-owner">Set owner where empty</button>
<span>accept until <input id="bulk-until" type="date" min="{esc(today)}" aria-label="Accept the risk until"></span>
<input id="bulk-note" placeholder="why, ticket" aria-label="Why the risk is accepted">
<button class="btn" type="button" id="bulk-accept">Accept risk</button> <span class="small" id="bulk-status" aria-live="polite"></span>
<p class="small">Fills drafts in every row the filters show, on all pages. A row that already has a decision keeps it,
and a row with no owner is skipped. Nothing is saved until you press
<span class="when-served" hidden>Save decisions</span><span class="when-file">Download decisions</span>.</p></div>
<div class="rows"><div class="rowhead" aria-hidden="true"><span></span><span></span><span>Finding</span><span>Resource</span>
<span>Last failure or cost</span><span>Likely owner</span><span>Decision</span></div>
<div id="rows"{paged(PAGE['findings'], len(open_))}>{rows}</div></div>
{'' if open_ else '<p class="none">No open findings.</p>'}
<script type="application/json" id="finding-index">{index}</script></section>"""


def access_policy(report):
    """A read-only IAM statement for every denied call, for the owner to grant if they choose."""
    actions = sorted({r["action"] for r in report["coverage"] if r.get("action")})
    if not actions:
        return ""
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "AccountReviewReads", "Effect": "Allow",
                                                               "Action": actions, "Resource": "*"}]}, indent=2)


def access_request(report):
    policy = access_policy(report)
    if not policy:
        return ""
    return (f'<p class="lead" style="margin-top:12px">To close these gaps, the account owner can grant these read-only '
            f'actions. Granting them changes the account: their decision, not this review\'s.</p>'
            f'<textarea id="policy" hidden>{esc(policy)}</textarea><pre><code>{esc(policy)}</code></pre>'
            f'<button class="btn" type="button" data-copy="policy">Copy policy</button>')


def blind_panel(report):
    rows = "".join(f"<tr><td>{esc(r['consequence'])}</td><td><code>{esc(r.get('action', r['api']))}</code></td>"
                   f"<td>{esc(r['status'])} {esc(r['code'])}, {plural(r['count'], 'call')}</td></tr>" for r in report["coverage"]) or \
        '<tr><td colspan="3" class="none">Every call this review makes was allowed.</td></tr>'
    managed = "".join(f"<li>{esc(name)}</li>" for name in report["aws_managed"]) or '<li class="none">None.</li>'
    return f"""<section class="panel" id="blind" data-tab="start" data-name="Can't see" aria-labelledby="blind-h">
<p class="views"><a href="#start">Back to Start here</a></p>
<h2 id="blind-h">What this review can't see</h2><p class="lead">Each denied call hides something. Nothing here counts as a pass where
its call was denied; ask the account owner, or for read access to that API.</p>
<table><thead><tr><th>What it hides</th><th>Access to ask for</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table>
{access_request(report)}
<h2>Not measurable with read access</h2><p class="lead">S3 reads: per-bucket request counts need S3 Storage Lens advanced
metrics or CloudTrail data events, both paid changes in the account. Bucket findings are configuration only, and a
bucket is never called idle.</p>
<h2>Created by AWS services, not reviewed ({len(report['aws_managed'])})</h2><p class="lead">The account cannot fix these.
Old <code>cf-templates-*</code> or <code>elasticbeanstalk-*</code> buckets may be leftovers worth deleting.</p>
<details><summary>Show them</summary><ul>{managed}</ul></details></section>"""


def decisions_panel(report):
    """The table is drawn in the page, from the saved decisions when served and else from the ones loaded here."""
    retired = "".join(f"<li><code>{esc(r)}</code></li>" for r in report["retired"]) or '<li class="none">None.</li>'
    unverified = report.get("unverified_decisions", [])
    unverified_html = "".join(f"<li><code>{esc(r)}</code></li>" for r in unverified) or '<li class="none">None.</li>'
    loaded = json.dumps(report.get("decisions", [])).replace("</", "<\\/")
    return f"""<section class="panel" id="decisions" role="tabpanel" aria-labelledby="tab-decisions">
<h2>Decisions</h2><p class="lead">Accept until keeps a finding out of the next report's list until its date. Fix by and
delete by keep it there, marked Planned, because the problem still exists. When a date passes, the finding is marked
Expired with the owner's name, so nothing is accepted forever by accident. Decide in <a href="#findings">All findings</a>.</p>
<p>{SAVE_BUTTONS}</p><p class="small when-file">Save the download as <code>baseline.json</code> beside this report (a browser may
name it <code>baseline (1).json</code>): the next review finds it there. Saving in place and reopening an accepted finding need
the served report: ask the agent to serve it.</p>
<table id="decision-table"><thead><tr><th><span class="small">Select</span></th><th>Finding</th><th>Decision</th><th>State</th><th>Owner</th><th>Why, ticket</th><th></th></tr></thead>
<tbody id="decision-rows"></tbody></table><p class="none" id="no-decisions">No decisions on the findings in this report.</p>
<p><button class="btn" type="button" id="reopen-selected" hidden>Reopen selected</button></p>
<h3>Decisions that matched nothing ({len(report['retired'])})</h3><p class="small">This caller could read the
resource's service, and the finding is gone: the resource is fixed or deleted. Remove these from baseline.json.</p>
<ul>{retired}</ul>
<h3>Decisions this review could not check ({len(unverified)})</h3><p class="small">This caller could not read the
resource's service (Can't see), so the finding may still be there. Keep these.</p><ul>{unverified_html}</ul>
<details><summary>Storage and export</summary><p class="when-served" hidden>Decisions are saved to <code id="store-path"></code>. The version
before the last save is beside it, ending in <code>.bak</code>. It holds names and ARNs: keep both out of repositories.</p>
<p>The next review loads <code>baseline.json</code> from the folder it writes its report to; <code>--baseline PATH</code> names another
file and <code>--no-baseline</code> loads none.</p>
<p>To move decisions by hand, copy them as JSON and save them as <code>baseline.json</code>. The copy holds the decisions this report
was loaded with and the drafts in the page. A report scoped to a tag, workload or stack copies only the drafts: add
them to the file's findings.</p><p><button class="btn copy-baseline" type="button">Copy as JSON</button></p></details>
<script type="application/json" id="loaded-decisions">{loaded}</script></section>"""


def scope_text(report):
    scope = report.get("scope")
    if not scope:
        return ""
    what = {"tag": "tag", "workload": "workload", "stack": "stack"}[scope["kind"]]
    text = (f"Scoped to {what} {scope['value']}: {plural(scope['resources'], 'resource')} reviewed, {scope['matched']} "
            f"matching it and {scope['linked']} linked to them")
    if scope["kind"] == "tag" and scope["linked"]:
        text += " but untagged"
    text += ". Can't see and Cost spend still cover the whole account and region."
    for lb in scope.get("shared", []):
        text += (f" Shared: load balancer {lb['name']} also routes to {', '.join(lb['others'][:4])}"
                 + (" and others" if len(lb["others"]) > 4 else "") + "; changing it changes them too.")
    if scope["unreviewed"]:
        text += (" Tagged but not reviewed by this skill: "
                 + ", ".join(f"{n} {kind}" for kind, n in scope["unreviewed"]) + ".")
    return text


def scope_line(report):
    text = scope_text(report)
    return f'<p class="scope">{esc(text)}</p>' if text else ""


def page(report):
    findings = report["findings"]
    today = report["collected_at"][:10]
    open_ = [f for f in findings if not f.get("baselined")]
    counts = {t: sum(1 for f in open_ if f["tier"] == t) for t in ORDER}
    todo = actions(open_)
    security = report["security"]
    live = report.get("monitoring", [])
    gaps = sum(1 for r in live if any(c[1] == "gap" for c in r["cells"]))
    idle = sum(f.get("monthly") or 0 for f in open_)
    tabs = [("start", "Start here", ""),
            ("monitoring", "Monitoring", f"{gaps} / {len(live)}" if live else 0), ("workloads", "Workloads",
             sum(1 for g in report["workloads"] if g["name"] != ALONE)), ("cost", "Cost", f"~${idle:,.0f}/mo" if idle else ""),
            *([("security", "Security", len(security["findings"]))] if security["status"] == "ok" else []),
            ("findings", "All findings", len(open_)), ("decisions", "Decisions", "")]
    nav = "".join(f'<button type="button" role="tab" id="tab-{key}" data-panel="{key}" aria-controls="{key}">{esc(label)}'
                  f'{f"<span class=c>{esc(count)}</span>" if count != "" else ""}</button>' for key, label, count in tabs)
    tools = ", ".join(f"{esc(k)} {esc(v)}" for k, v in sorted(report["tools"].items()))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Account review {esc(report['account'])} {esc(report['region'])}{esc(" " + report["scope"]["value"] if report.get("scope") else "")}</title><style>{CSS}</style></head>
<body data-root="{esc(report['root'])}" data-today="{esc(today)}" data-scoped="{'1' if report.get('scope') else '0'}">
<header><div class="wrap">
<h1>AWS account review</h1>
<p class="where">Account {esc(report['account'])} · {esc(report['region'])} · read {esc(today)} as {esc(caller_kind(report['caller']))} ·
{plural(sum(report['resources'].values()), 'resource')} · failures checked over {report['window_days']} days.
Contains account details: keep this file private.</p>{scope_line(report)}
{status_line(open_, report)}<p class="pending" id="pending" hidden><span></span>
<button class="btn" type="button" id="ask-refresh">Ask the agent to refresh</button></p></div></header>
<div class="tabbar"><div class="wrap"><nav class="tabs" role="tablist" aria-label="Report sections">{nav}</nav></div></div>
<main class="wrap"><textarea id="out" aria-label="Copied text"></textarea>
{overview(open_, report, todo, report['workloads'])}
{monitoring_panel(report.get("monitoring", []))}
{workloads_panel(report['workloads'], report['rules'])}
{cost_panel(report['cost'], report)}
{security_panel(security)}
{findings_panel(open_, today, report, summary_table(open_, report, counts) + triage_bar(counts), len(todo))}
{todo_panel(todo, report, len(open_))}
{blind_panel(report)}
{decisions_panel(report)}
<p class="small">Traffic window {report['window_days']} days. Runtime dates read {esc(report['runtimes_read'])}. {tools}.</p>
</main>{AGENT_PANEL}<script>{JS}</script></body></html>
"""


def text(fragment):
    return unescape(re.sub(r"<[^>]+>", "", fragment))


SUMMARY_TIER1 = 10  # resources listed: the summary must stay a few KB on a large account
SUMMARY_REQUESTS = 3  # with an investigation request: the reply gives the owner at most three decisions


def summary(report, html_path=""):
    """The report's first page as short Markdown, from the same functions as the HTML, for the agent to summarise
    from: the snapshot and findings JSON of a large account run to hundreds of thousands of tokens."""
    findings = report["findings"]
    open_ = [f for f in findings if not f.get("baselined")]
    head, last, earlier = verdict(open_, report)
    counts = {t: sum(1 for f in open_ if f["tier"] == t) for t in ORDER}
    todo = actions(open_)
    out = [f"# Account review {report['account']} {report['region']}, read {report['collected_at'][:10]}", ""]
    if report.get("scope"):
        out += [scope_text(report), ""]
    if report.get("brief"):
        out += ["What the agent concluded (an interpretation, in the report too): "
                + "; ".join(d["title"] for d in report["brief"]["decisions"])
                + (f". Question: {report['brief']['question']['text']}" if report["brief"]["question"] else ""), ""]
    out += [text(head) + ".", "", text(f"{last} {earlier}").strip(), "",
           "Open findings by harm: " + (", ".join(f"{TIERS[t][0].lower()} {counts[t]}" for t in ORDER if counts[t]) or "none")
           + f"; {sum(map(planned, findings))} of these planned, {len(findings) - len(open_)} more with the risk accepted.", "", "## Not read", ""]
    out += [f"- {label}: {line}" for label, line, _, _ in not_read(report)]
    tier1 = {}
    for f in sorted((f for f in open_ if f["tier"] == 1), key=lambda f: (f["name"], not f["last_seen"])):
        tier1.setdefault(f["arn"], f)  # its failure; the missing alarm is what tier 1 means
    latest = sorted(tier1.values(), key=lambda f: f["last_seen"], reverse=True)  # stable: names stay in order on a tie
    out += ["", "## Failing, nobody alerted", ""] + ([
        f"- {f['name']}: {lead(f)}. "
        + (f"Planned: {decision_text(f, report['collected_at'][:10])}. " if planned(f) else f"Likely owner {f['owner']}. ")
        + f"Check: `{f['repro']}`"
        + (f"\n  Investigation request: {investigation(f, report['account'], report['region'], report['collected_at'][:10])}"
           if f["rule"] in QUESTIONS and i < SUMMARY_REQUESTS else "")
        for i, f in enumerate(latest[:SUMMARY_TIER1])] or ["- None."])
    if len(tier1) > SUMMARY_TIER1:
        out.append(f"- {len(tier1) - SUMMARY_TIER1} more resources: the report's All findings tab, filtered to tier 1.")
    out += ["", "## Do these first", ""] + [
        f"{i}. {ACTIONS.get(rule, rule)}: {plural(len(items), 'resource')}; owners "
        + ", ".join(sorted({f['owner'] for f in items})[:3]) + (" and others" if len({f["owner"] for f in items}) > 3 else "")
        for i, (rule, items) in enumerate(todo[:5], 1)]
    at_risk = [g for g in report["workloads"] if g["name"] != ALONE and g["first"]][:5]
    out += ["", "## Workloads at risk", ""] + ([
        f"- {g['name']}: {lead(g['first'])} ({g['first']['name']}); likely owner {', '.join(g['owners']) or 'unknown'}"
        for g in at_risk] or ["- None."])
    rows = report.get("monitoring", [])
    if rows:
        grades, done, better = grade_text(rows)
        out += ["", "## Hygiene rating", "", f"- Live resources: {grades}"]
        out += [f"- Done well: {x}" for x in done] + [f"- Can be better: {x}" for x in better]
    out += ["", "## Monitoring coverage", ""]
    for kind, title in TYPE_PLURALS.items():
        mine = [r for r in rows if r["type"] == kind]
        if mine:
            gaps = [f"{lower(c[0])} missing on {sum(1 for r in mine if r['cells'][i][1] == 'gap')}"
                    for i, c in enumerate(mine[0]["cells"]) if any(r["cells"][i][1] == "gap" for r in mine)]
            routes = {}
            for r in mine:
                routes[r["route"]] = routes.get(r["route"], 0) + 1
            out.append(f"- {title}, {len(mine)} live: " + ("; ".join(gaps) if gaps else "nothing missing")
                       + "; alert reaches someone: " + ", ".join(f"{k} {n}" for k, n in sorted(routes.items())))
    if not rows:
        out.append("- No live function, queue, service, load balancer, rule or contact center.")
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
    if access_policy(report):
        out += ["", "Read-only access that would close these gaps (the owner's decision): "
                + ", ".join(sorted({r["action"] for r in report["coverage"] if r.get("action")}))]
    if html_path:
        out += ["", f"Full report: {html_path}"]
    return "\n".join(out) + "\n"


def index(key, rows, data):
    """The page a platform team hands round: one line per team, each linking to its own report."""
    lines = []
    for value, href, report in rows:
        open_ = [f for f in report["findings"] if not f.get("baselined")]
        counts = {t: sum(1 for f in open_ if f["tier"] == t) for t in ORDER}
        gaps = sum(1 for r in report["monitoring"] if any(c[1] == "gap" for c in r["cells"]))
        head = text(verdict(open_, report)[0])
        lines.append(f'<tr><td><a href="{esc(href)}"><b>{esc(value)}</b></a><div class="why">{esc(head)}</div></td>'
                     f'<td class="num">{report["scope"]["resources"]}</td>'
                     f'<td class="num">{gaps} of {len(report["monitoring"])}</td><td class="num">{tally(counts)}</td></tr>')
    first = rows[0][2]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Account review by {esc(key)}</title><style>{CSS}</style></head><body>
<header><div class="wrap">
<h1>{plural(len(rows), "team")} by tag {esc(key)}</h1><p class="sub">One report per value of the tag, each with the
resources linked to it. Resources nobody tagged are in no team's report: run the review without a scope to see them.</p>
<p class="where">Account {esc(first['account'])}, {esc(first['region'])}, read {esc(first['collected_at'][:10])}.
Contains account details: keep these files private.</p>
</div></header><main class="wrap"><table class="rank"><thead><tr><th>Team</th><th class="num">Resources</th>
<th class="num">Live resources with a monitoring gap</th><th class="num">Open</th></tr></thead><tbody>{"".join(lines)}</tbody></table>
</main></body></html>
"""
