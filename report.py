"""Turn a Cowrie JSON log into a Markdown triage report."""
import argparse
from collections import Counter
from pathlib import Path

from anonymise import Anonymiser
from parse import parse_file

LOGIN_OK = "cowrie.login.success"
LOGIN_FAILED = "cowrie.login.failed"
DOWNLOADS = ("cowrie.session.file_download", "cowrie.session.file_download.failed")
# Only these names are printed. The log is input, so any other value becomes "other".
KNOWN_EVENTS = {
    "cowrie.client.fingerprint", "cowrie.client.kex", "cowrie.client.size", "cowrie.client.var",
    "cowrie.client.version", "cowrie.command.failed", "cowrie.command.input", "cowrie.command.success",
    "cowrie.direct-tcpip.data", "cowrie.direct-tcpip.request", "cowrie.log.closed", LOGIN_OK,
    LOGIN_FAILED, "cowrie.session.closed", "cowrie.session.connect", "cowrie.session.file_upload",
    "cowrie.session.params", *DOWNLOADS,
}


def event_name(eventid):
    return eventid if eventid in KNOWN_EVENTS else "other"


def summarise(events, anon):
    """Count the events and group them by session."""
    counts = Counter(event_name(e["eventid"]) for e in events)
    users = Counter()
    sessions = {}
    logins = []
    downloads = []
    for e in events:
        name = e["eventid"]
        session_id = str(e.get("session", "(none)"))
        session = sessions.setdefault(session_id, {"source": "unknown", "start": "", "commands": []})
        if "src_ip" in e:
            session["source"] = anon.ip(e["src_ip"])
        if not session["start"]:
            session["start"] = str(e.get("timestamp", ""))[:19]  # to the second
        if name in (LOGIN_OK, LOGIN_FAILED):
            user = anon.user(str(e.get("username", "")))
            users[user] += 1
            logins.append((session_id, name == LOGIN_OK, user, len(str(e.get("password", "")))))
        elif name == "cowrie.command.input":
            session["commands"].append(str(e.get("input", "")))
        elif name in DOWNLOADS:
            downloads.append((session_id, name.endswith(".failed"), e))
    return {"counts": counts, "users": users, "sessions": sessions, "logins": logins, "downloads": downloads}


def build_report(events, rejected, source_label, anon=None):
    anon = anon or Anonymiser()
    data = summarise(events, anon)

    def code(value):
        """Show attacker text as inline code, so it cannot become a link or HTML."""
        return "`" + (anon.clean(value) or "(empty)") + "`"

    successes = sum(1 for login in data["logins"] if login[1])
    out = [
        "# Cowrie triage report",
        "",
        f"**Data: {source_label}**",
        "",
        "## Totals",
        "",
        f"- Events parsed: {len(events)}",
        f"- Rejected lines: {len(rejected)}",
        f"- Sessions: {len(data['sessions'])}",
        f"- Login failures: {len(data['logins']) - successes}",
        f"- Login successes: {successes}",
        f"- Commands: {data['counts']['cowrie.command.input']}",
        f"- Download events: {len(data['downloads'])}",
        "",
        "## Event counts",
        "",
    ]
    out += [f"- `{name}`: {n}" for name, n in sorted(data["counts"].items())]
    out += ["", "## Top usernames", ""]
    out += [f"- {code(user)}: {n}" for user, n in data["users"].most_common(10)] or ["None."]
    out += ["", "## Login attempts", "", "Login passwords are not shown, only their length.", ""]
    out += [
        f"- {code(sid)}: {'SUCCESS' if ok else 'failed'}, user {code(user)}, password length {length}"
        for sid, ok, user, length in data["logins"]
    ] or ["None."]
    out += ["", "## Sessions and commands", ""]
    for session_id, session in data["sessions"].items():
        out += [f"### Session {code(session_id)}", ""]
        out += [f"Source {code(session['source'])}, first event {code(session['start'])}", ""]
        out += [f"{i}. {code(c)}" for i, c in enumerate(session["commands"], start=1)] or ["No commands."]
        out += [""]
    out += ["## Download attempts", ""]
    for session_id, failed, event in data["downloads"]:
        line = f"- {code(session_id)}: {'failed' if failed else 'saved'}"
        if "url" in event:
            line += f", URL {code(event['url'])}"
        if "destfile" in event:  # a shell redirect such as: echo x > file
            line += f", file {code(event['destfile'])}"
        if "shasum" in event:
            line += f", SHA-256 {code(event['shasum'])}"
        out.append(line)
    if not data["downloads"]:
        out.append("No download events.")
    out += ["", "## Rejected lines", ""]
    out += [f"- line {number}: {reason}" for number, reason in rejected] or ["None."]
    return "\n".join(out) + "\n"


def write_report(log_path, out_path, source_label):
    events, rejected = parse_file(log_path)
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(build_report(events, rejected, source_label), encoding="utf-8")


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("log", help="path to cowrie.json")
    args.add_argument("-o", "--out", default="out/report.md")
    args.add_argument("--label", default="source not stated", help="where the data came from")
    options = args.parse_args()
    write_report(options.log, options.out, options.label)
    print(f"Wrote {options.out}")
