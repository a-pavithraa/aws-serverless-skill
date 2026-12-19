#!/usr/bin/env python3
"""A conversation between the owner, reading the report, and the agent.

Usage:
    python serve.py start REPORT.html [--port N] [--hours 8] [--baseline PATH | --no-baseline]
                                                                      serve the report on 127.0.0.1; prints the URL to open
    python serve.py poll REPORT.html [--timeout SECONDS]              wait for the owner's next message; print it as JSON
    python serve.py reply REPORT.html (--text TEXT | --file F) [--to N]   answer in the report's Agent panel
    python serve.py decide REPORT.html --file CHANGES.json [--baseline PATH]   save decisions the owner confirmed

Served this way, the report saves the owner's decisions and has an Agent panel.

Decisions go to baseline.json beside the report, or to --baseline; review.py loads the same file. The page and decide
share one operation: {changes: [{was, now}]}, each a baseline entry or null. was is the entry the sender last saw, so
a change made meanwhile is never overwritten unseen; now null reopens the finding. All changes are saved, or none.
Only findings of the served report can be read or changed: two teams' reports share an account and region.

The owner queues findings (Explain, Suggest a fix, Ask), writes a message, and sends; the panel shows each message as sent, seen by the agent, then answered.
Everything lives in REPORT.conversation.jsonl, one entry a line: {seq, from: owner|agent, at, text, items, to}.
poll prints the owner's messages it has not printed before and exits, so run it as a background command: it wakes
the agent when the owner sends. Items: {kind: finding, finding: "RULE ARN", title, intent: explain|fix|question,
note} and {kind: annotation, quote, where, finding, note} (text the owner selected, the tab it is on, the finding it is
in or ""). Only findings in the served report are accepted.

Local only: it listens on 127.0.0.1, the page URL carries a random token every request must repeat, and a send must
come from the page itself (Host and Origin checked). Nothing here calls AWS.
"""

import argparse
import contextlib
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
from datetime import date, datetime, timezone
from html import unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 256 * 1024
MAX_CHANGES = 1000
MAX_CHANGES_BODY = 4 * 1024 * 1024  # MAX_CHANGES entries, before and after
MAX_TEXT = 4000
MAX_ITEMS = 50
# what the owner asks about a finding: explain it, propose the probable fix, or a question in their own words
INTENTS = ("explain", "fix", "question")
BEAT_SECONDS = 15
STALE_SECONDS = 60  # a server that has not beaten this long is gone
LISTEN_SECONDS = 10  # a poll touches its file every second; older than this, no poll is waiting
ENTRY_FIELDS = {"id", "root", "resource", "owner", "reason", "expires"}
DECISION = re.compile(r"(fix by|accept until|delete by)(: .*)?", re.DOTALL)


def files(report):
    report = Path(report).resolve()
    return report.with_suffix(".conversation.jsonl"), report.with_suffix(".conversation.read"), report.with_suffix(".serve.json")


def listener(report):
    """Touched by a waiting poll, so the page can say whether the agent will see a message now or only later."""
    return Path(report).resolve().with_suffix(".conversation.poll")


def listening(report):
    try:
        return time.time() - listener(report).stat().st_mtime < LISTEN_SECONDS
    except OSError:
        return False


def findings_in(page):
    """{(rule, ARN): title} of every finding in the report, accepted ones too, from the index render.py writes."""
    index = re.search(r'<script type="application/json" id="finding-index">(.*?)</script>', page, re.DOTALL)
    if not index:
        raise ValueError("this report has no finding index: render it again with this release's review.py")
    return {(rule, arn): title for rule, arn, title in json.loads(index.group(1))}


@contextlib.contextmanager
def locked(lock):
    """Hold a lock file: it spans processes, because decide and reply run apart from the server."""
    for _ in range(200):
        try:
            lock.touch(exist_ok=False)
            break
        except (FileExistsError, PermissionError) as error:  # Windows: PermissionError while the last unlink finishes
            refused = error
            time.sleep(0.025)
    else:
        if not lock.exists():  # a folder nobody may write to, not a lock
            raise refused
        raise TimeoutError(f"{lock} stays locked: delete it if no serve.py is writing")
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


def patiently(action, *args, **kwargs):
    """Windows refuses to replace a file anything has open, and to open one being replaced: try for two seconds."""
    for _ in range(80):
        with contextlib.suppress(PermissionError):
            return action(*args, **kwargs)
        time.sleep(0.025)
    return action(*args, **kwargs)


class Conflict(ValueError):
    """Someone changed a decision after the sender last saw it. entries: the report's decisions now."""

    def __init__(self, message, entries):
        super().__init__(message)
        self.entries = entries


def identity(entry):
    return entry["id"], entry["root"], entry["resource"]


def read_baseline(path):
    """The whole document, so a save keeps what it does not know. No file yet is an empty one; a broken one is refused."""
    try:
        document = json.loads(patiently(path.read_text, encoding="utf-8"))
    except FileNotFoundError:
        return {"findings": []}
    except ValueError as error:
        raise ValueError(f"{path.name} is not JSON ({error})") from error
    entries = document.get("findings") if isinstance(document, dict) else None
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ENTRY_FIELDS) for e in entries):
        raise ValueError(f'{path.name} is not a baseline file: it needs a "findings" list of complete entries')
    return document


class Decisions:
    """The baseline file, as far as one report may see and change it."""

    def __init__(self, report, path=None):
        self.report = Path(report).resolve()
        self.path = Path(path).resolve() if path else self.report.with_name("baseline.json")

    def findings(self):
        page = self.report.read_text(encoding="utf-8")
        root = re.search(r'<body data-root="([^"]*)"', page)
        if not root:
            raise ValueError("this report names no account and region: render it again with this release's review.py")
        return {(rule, unescape(root.group(1)), arn) for rule, arn in findings_in(page)}

    def entries(self):
        known = self.findings()
        return [e for e in read_baseline(self.path)["findings"] if identity(e) in known]

    def save(self, changes):
        """Apply every change or none; return how many were saved and reopened, and the report's decisions now."""
        known = self.findings()
        wanted = {}
        if not isinstance(changes, list) or not 0 < len(changes) <= MAX_CHANGES:
            raise ValueError(f"send 1 to {MAX_CHANGES} changes")
        for change in changes:
            key = check_change(change, known)
            if key in wanted:
                raise ValueError(f"two changes for {key[0]} {key[2][:200]}")
            wanted[key] = change
        with locked(self.path.with_name(self.path.name + ".lock")):
            document = read_baseline(self.path)
            current = {identity(e): e for e in document["findings"]}
            stale = [key for key, change in wanted.items() if current.get(key) not in (change["was"], change["now"])]
            if stale:
                names = ", ".join(f"{rule} {arn.rsplit(':', 1)[-1]}" for rule, _, arn in stale[:5])
                raise Conflict(f"changed since you last saw {'it' if len(stale) == 1 else 'them'}: {names}"
                               + (f" and {len(stale) - 5} more" if len(stale) > 5 else ""),
                               [e for e in document["findings"] if identity(e) in known])
            document["findings"] = sorted(
                [e for e in document["findings"] if identity(e) not in wanted]
                + [change["now"] for change in wanted.values() if change["now"]], key=identity)
            self.write(document)
        saved = sum(1 for change in wanted.values() if change["now"])
        return saved, len(wanted) - saved, [e for e in document["findings"] if identity(e) in known]

    def write(self, document):
        fresh = self.path.with_name(self.path.name + ".tmp")
        try:
            fresh.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
            if self.path.exists():
                shutil.copyfile(self.path, self.path.with_name(self.path.name + ".bak"))
            patiently(os.replace, fresh, self.path)
        finally:
            fresh.unlink(missing_ok=True)


def check_change(change, known):
    """The finding a change is about, or ValueError."""
    if not isinstance(change, dict) or set(change) != {"was", "now"} or not (change["was"] or change["now"]):
        raise ValueError("a change has was and now, each a baseline entry or null, and not both null")
    for entry in (change["was"], change["now"]):
        if entry is not None and (not isinstance(entry, dict) or not ENTRY_FIELDS <= set(entry)
                                  or not all(isinstance(entry[k], str) for k in ENTRY_FIELDS)):
            raise ValueError(f"each decision has {sorted(ENTRY_FIELDS)}")
    [key, *other] = {identity(entry) for entry in (change["was"], change["now"]) if entry}
    if other:
        raise ValueError("was and now must be about the same finding")
    if key not in known:
        raise ValueError(f"no such finding in this report: {key[0]} {key[1][:50]} {key[2][:200]}")
    entry = change["now"]
    if entry:
        if set(entry) != ENTRY_FIELDS:
            raise ValueError(f"each decision has exactly {sorted(ENTRY_FIELDS)}")
        if not entry["owner"].strip() or len(entry["owner"]) > 200:
            raise ValueError("a decision needs an owner, at most 200 characters")
        if not DECISION.fullmatch(entry["reason"]) or len(entry["reason"]) > 1000:
            raise ValueError('a reason is "fix by", "accept until" or "delete by", then optionally ": why", at most 1000 characters')
        date.fromisoformat(entry["expires"])
    return key


def check_item(item, known):
    if not isinstance(item, dict) or item.get("kind") not in ("finding", "annotation"):
        raise ValueError("an item is a finding or an annotation")
    if item["kind"] == "annotation":
        fields = {"kind", "quote", "where", "finding", "note"}
        if set(item) != fields or not all(isinstance(item[k], str) for k in fields):
            raise ValueError(f"an annotation has exactly {sorted(fields)}")
        quote, note = " ".join(item["quote"].split()), item["note"].strip()
        if not quote or len(quote) > 1000 or not note or len(note) > MAX_TEXT or len(item["where"]) > 100:
            raise ValueError(f"an annotation needs a quote of at most 1000 characters and a note of at most {MAX_TEXT}")
        rule, _, arn = item["finding"].partition(" ")
        if item["finding"] and (rule, arn) not in known:
            raise ValueError(f"no such finding in this report: {item['finding'][:200]}")
        return {"kind": "annotation", "quote": quote, "where": item["where"], "finding": item["finding"], "note": note}
    finding, intent, note = item.get("finding"), item.get("intent"), item.get("note")
    if set(item) != {"kind", "finding", "intent", "note"} or not isinstance(finding, str) or not isinstance(note, str):
        raise ValueError("a finding item has finding, intent and note")
    if intent not in INTENTS:
        raise ValueError(f"intent must be one of {', '.join(INTENTS)}")
    rule, _, arn = finding.partition(" ")
    if (rule, arn) not in known:
        raise ValueError(f"no such finding in this report: {finding[:200]}")
    if len(note) > MAX_TEXT or (intent == "question" and not note.strip()):
        raise ValueError(f"note: at most {MAX_TEXT} characters, and a question needs one")
    return {"kind": "finding", "finding": finding, "title": known[(rule, arn)], "intent": intent, "note": note.strip()}


def check(message, known):
    """The owner's message as stored, or ValueError. The page is local, but whatever reaches the agent is checked here."""
    if not isinstance(message, dict) or set(message) != {"text", "items"}:
        raise ValueError("a message has text and items")
    text, items = message["text"], message["items"]
    if not isinstance(text, str) or len(text) > MAX_TEXT or not isinstance(items, list) or len(items) > MAX_ITEMS:
        raise ValueError(f"text of at most {MAX_TEXT} characters and at most {MAX_ITEMS} items")
    if not text.strip() and not items:
        raise ValueError("nothing to send")
    return {"text": text.strip(), "items": [check_item(item, known) for item in items]}


class Conversation:
    def __init__(self, report):
        self.report = Path(report).resolve()
        self.path, self.read, self.beat = files(report)
        self.lock = threading.Lock()

    def entries(self):
        if not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def add(self, author, message, to=None):
        try:
            with self.lock, locked(self.path.with_suffix(".lock")):
                seq = max((e["seq"] for e in self.entries()), default=0) + 1
                entry = {"seq": seq, "from": author, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         **message, **({"to": to} if to else {})}
                with self.path.open("a", encoding="utf-8", newline="\n") as out:
                    out.write(json.dumps(entry, sort_keys=True) + "\n")
                return entry
        except TimeoutError as error:
            raise SystemExit(str(error)) from error

    def seen(self):
        try:
            return int(self.read.read_text(encoding="utf-8") or 0)
        except (OSError, ValueError):
            return 0


def handler(talk, token, port, decisions=None):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, status, body, kind="application/json"):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")  # the token is in the URL
            self.end_headers()
            self.wfile.write(data)

        def refuse(self, status, why):
            self.reply(status, json.dumps({"error": why}))

        def allowed(self):
            # Host: another site cannot reach this server through a DNS name it controls (DNS rebinding)
            return self.headers.get("Host") in hosts

        def do_GET(self):
            url = urlsplit(self.path)
            if not self.allowed():
                return self.refuse(403, "open the URL serve.py printed")
            if url.path == "/conversation":
                if not secrets.compare_digest(self.headers.get("X-Review-Token", ""), token):
                    return self.refuse(403, "only the served page may read the conversation")
                return self.reply(200, json.dumps({"entries": talk.entries(), "seen": talk.seen(),
                                                   "listening": listening(talk.report)}))
            if url.path != "/" or parse_qs(url.query).get("t") != [token]:
                return self.refuse(403, "open the URL serve.py printed")
            page = talk.report.read_text(encoding="utf-8")  # read each time: a new render shows on reload
            served = {"token": token}
            if decisions:
                served["decisions"] = {"file": decisions.path.name, "path": str(decisions.path), "entries": []}
                try:
                    served["decisions"]["entries"] = decisions.entries()
                except (OSError, ValueError) as error:
                    served["decisions"]["error"] = str(error)
            # a reason is free text: no "<" may reach the script element
            data = json.dumps(served).replace("<", "\\u003c")
            agent = f"<script>window.REVIEW_AGENT = {data};</script>"
            self.reply(200, page.replace("<head>", "<head>" + agent, 1), "text/html")

        def do_POST(self):
            path, size = urlsplit(self.path).path, int(self.headers.get("Content-Length") or 0)
            limit = MAX_CHANGES_BODY if path == "/decisions" else MAX_BODY
            body = self.rfile.read(size) if 0 < size <= limit else b""  # read before refusing: the client is still sending
            if (not self.allowed() or path not in ("/send", "/decisions")
                    or self.headers.get("Origin") not in {f"http://{h}" for h in hosts}
                    or not secrets.compare_digest(self.headers.get("X-Review-Token", ""), token)):
                return self.refuse(403, "only the served page may send")
            if not self.headers.get("Content-Type", "").startswith("application/json") or not body:
                return self.refuse(400, f"send JSON of at most {limit // 1024} KB")
            if path == "/decisions":
                return self.decide(body)
            try:
                message = check(json.loads(body), findings_in(talk.report.read_text(encoding="utf-8")))
            except ValueError as error:
                return self.refuse(400, str(error))
            self.reply(200, json.dumps(talk.add("owner", message)))

        def decide(self, body):
            if not decisions:
                return self.refuse(400, "this report is served with --no-baseline: nothing can be saved")
            try:
                sent = json.loads(body)
                if not isinstance(sent, dict) or set(sent) != {"changes"}:
                    raise ValueError("send changes")
                saved, reopened, entries = decisions.save(sent["changes"])
                self.reply(200, json.dumps({"saved": saved, "reopened": reopened, "decisions": entries}))
            except Conflict as error:
                self.reply(409, json.dumps({"error": str(error), "decisions": error.entries}))
            except ValueError as error:
                self.refuse(400, str(error))
            except OSError as error:
                self.refuse(500, f"{decisions.path.name} could not be written: {error}")

    return Handler


def start(report, port=0, hours=8.0, ready=None, baseline=None, saving=True):
    talk = Conversation(report)
    decisions = Decisions(report, baseline) if saving else None
    if not talk.report.is_file():
        raise SystemExit(f"no report at {talk.report}")
    token = secrets.token_urlsafe(24)
    server = ThreadingHTTPServer(("127.0.0.1", port), None)
    server.RequestHandlerClass = handler(talk, token, server.server_address[1], decisions)
    url = f"http://127.0.0.1:{server.server_address[1]}/?t={token}"
    stop = threading.Event()

    def beat():
        until = time.time() + hours * 3600
        while not stop.is_set() and time.time() < until:
            talk.beat.write_text(json.dumps({"url": url, "beat": time.time(),
                                             "baseline": str(decisions.path) if decisions else None}), encoding="utf-8")
            stop.wait(BEAT_SECONDS)
        server.shutdown()

    threading.Thread(target=beat, daemon=True).start()
    print(f"Open {url}\nDecisions are saved to {decisions.path}" if decisions else f"Open {url}\nDecisions are not saved")
    print(f"The conversation is kept in {talk.path}; stop with Ctrl+C. Stops by itself after {hours:g} h.", flush=True)
    if ready:
        ready(url, server, stop)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        talk.beat.unlink(missing_ok=True)
    return 0


def serving(beat):
    try:
        return time.time() - json.loads(beat.read_text(encoding="utf-8"))["beat"] < STALE_SECONDS
    except (OSError, ValueError, KeyError):  # absent, or caught while the server rewrites it
        return beat.is_file()


def poll(report, timeout=0.0, every=1.0):
    """Wait for the owner's messages; print them and mark them seen, which the page shows. Exit 0 with messages, 3 when
    the server stopped or the timeout passed with none."""
    talk = Conversation(report)
    deadline = time.time() + timeout if timeout else None
    try:
        return wait(talk, deadline, every)
    finally:
        listener(report).unlink(missing_ok=True)


def wait(talk, deadline, every):
    while True:
        listener(talk.report).touch()
        seen = talk.seen()
        messages = [e for e in talk.entries() if e["from"] == "owner" and e["seq"] > seen]
        if messages:
            print(json.dumps({"report": str(talk.report), "messages": messages,
                              "reply": f'python "{Path(__file__).resolve()}" reply "{talk.report}" '
                                       f'--to {messages[-1]["seq"]} --file ANSWER.md'},
                             indent=1, sort_keys=True))
            talk.read.write_text(str(messages[-1]["seq"]), encoding="utf-8")
            return 0
        alive = serving(talk.beat)
        if not alive or (deadline and time.time() > deadline):
            print(json.dumps({"report": str(talk.report), "messages": [],
                              "why": "timeout" if alive else "the report is not being served: run serve.py start"}))
            return 3
        time.sleep(every)


def reply(report, text, to=None):
    talk = Conversation(report)
    if not text.strip() or len(text) > 64 * 1024:
        raise SystemExit("a reply needs text, at most 64 KB")
    if to and not any(e["seq"] == to and e["from"] == "owner" for e in talk.entries()):
        raise SystemExit(f"no message {to} from the owner")
    entry = talk.add("agent", {"text": text.strip(), "items": []}, to)
    print(f"Reply {entry['seq']} is in the report's Agent panel" + ("" if serving(talk.beat) else
          "; the report is not being served, so the owner sees it once it is"))
    return 0


def decide(report, changes, baseline=None):
    """Save decisions the owner confirmed, to the file the served page uses."""
    if not baseline:
        try:
            served = json.loads(files(report)[2].read_text(encoding="utf-8"))
        except (OSError, ValueError):
            served = {}
        if served.get("baseline", "") is None:
            raise SystemExit("nothing saved: this report is served with --no-baseline; pass --baseline PATH to save anyway")
        baseline = served.get("baseline")
    decisions = Decisions(report, baseline)
    try:
        sent = json.loads(Path(changes).read_text(encoding="utf-8"))
        saved, reopened, _ = decisions.save(sent.get("changes") if isinstance(sent, dict) else None)
    except Conflict as error:
        raise SystemExit(f"nothing saved: {error}. Read {decisions.path} and ask the owner which to keep") from error
    except (OSError, ValueError) as error:
        raise SystemExit(f"nothing saved: {error}") from error
    print(f"{saved} decision(s) saved and {reopened} finding(s) reopened in {decisions.path}. "
          "The report's counts change when review.py renders it again with the same options")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("start", help="serve the report with its Agent panel")
    serve.add_argument("report", type=Path)
    serve.add_argument("--port", type=int, default=0, help="default: any free port")
    serve.add_argument("--hours", type=float, default=8.0, help="stop after this long (default 8)")
    file = serve.add_mutually_exclusive_group()
    file.add_argument("--baseline", type=Path, help="where decisions are saved; default: baseline.json beside the report")
    file.add_argument("--no-baseline", action="store_true", help="save no decisions")
    wait = commands.add_parser("poll", help="wait for the owner's next message, print it as JSON")
    wait.add_argument("report", type=Path)
    wait.add_argument("--timeout", type=float, default=0.0, help="seconds; default: until something arrives")
    answer = commands.add_parser("reply", help="answer in the report's Agent panel")
    answer.add_argument("report", type=Path)
    source = answer.add_mutually_exclusive_group(required=True)
    source.add_argument("--text")
    source.add_argument("--file", type=Path)
    answer.add_argument("--to", type=int, help="the seq of the owner's message this answers")
    record = commands.add_parser("decide", help="save decisions the owner confirmed")
    record.add_argument("report", type=Path)
    record.add_argument("--file", type=Path, required=True, help="JSON: {changes: [{was, now}]}")
    record.add_argument("--baseline", type=Path, help="default: the file the served report uses, else baseline.json beside it")
    args = parser.parse_args(argv)
    if args.command == "start":
        return start(args.report, args.port, args.hours, baseline=args.baseline, saving=not args.no_baseline)
    if args.command == "decide":
        return decide(args.report, args.file, args.baseline)
    if args.command == "poll":
        return poll(args.report, args.timeout)
    return reply(args.report, args.text if args.text is not None else args.file.read_text(encoding="utf-8"), args.to)


if __name__ == "__main__":
    sys.exit(main())
