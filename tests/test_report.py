"""Tests on the SYNTHETIC fixture.

Claude wrote the expected numbers together with the code. An independent hand check is PENDING.
"""
import re
from pathlib import Path

from anonymise import Anonymiser
from parse import parse_file, parse_lines
from report import build_report, summarise

FIXTURE = Path(__file__).parent.parent / "fixtures" / "sample.json"


def make_report():
    events, rejected = parse_file(FIXTURE)
    return build_report(events, rejected, "SYNTHETIC")


def test_parse_counts_good_and_bad_lines():
    events, rejected = parse_file(FIXTURE)
    assert len(events) == 10
    assert rejected == [(10, "not valid JSON"), (11, "no eventid")]


def test_odd_json_is_rejected_not_crashed():
    events, rejected = parse_lines(["[1]", '"text"', '{"eventid": 5}', "", "[" * 100000])
    assert events == []
    assert [number for number, _ in rejected] == [1, 2, 3, 5]


def test_summary_counts():
    events, _ = parse_file(FIXTURE)
    data = summarise(events, Anonymiser())
    assert len(data["sessions"]) == 2
    assert len(data["logins"]) == 3
    assert data["counts"]["cowrie.login.failed"] == 2
    assert data["counts"]["cowrie.login.success"] == 1
    assert data["counts"]["cowrie.command.input"] == 2
    assert len(data["downloads"]) == 2


def test_report_totals():
    report = make_report()
    for line in ["Events parsed: 10", "Rejected lines: 2", "Sessions: 2", "Login failures: 2",
                 "Login successes: 1", "Commands: 2", "Download events: 2"]:
        assert f"- {line}\n" in report


def test_no_raw_ip_live_url_password_or_private_username():
    report = make_report()
    for leaked in ["203.0.113", "198.51.100", "2001:db8", "http://", "https://", "ftp://",
                   "www.", "example.com", "example.org", "jane", "fixture-pass"]:
        assert leaked not in report
    assert not re.search(r"\d{1,3}(\.\d{1,3}){3}", report)
    assert "hxxp[://]ip-" in report
    assert "hxxps[://]www[.]example[.]com/b" in report


def test_attacker_text_cannot_leave_its_code_span():
    anon = Anonymiser()
    assert "`" not in anon.clean("a `<b>` c")
    assert "\n" not in anon.clean("line one\n# fake heading")
    assert anon.clean("x" * 500) == "x" * 200 + "..."


def test_ipv6_forms_are_hidden_but_times_are_kept():
    anon = Anonymiser()
    for address in ["2001:db8::1", "fe80::1", "::ffff:192.0.2.1", "2001:db8:0:0:0:0:0:1"]:
        assert anon.clean(address) == anon.ip(address)
    assert anon.clean("at 12:34:56") == "at 12:34:56"


def test_hashes_match_within_a_report_and_differ_between_reports():
    first, second = Anonymiser(), Anonymiser()
    assert first.ip("192.0.2.1") == first.ip("192.0.2.1")
    assert first.ip("192.0.2.1") != second.ip("192.0.2.1")


def test_passwords_in_urls_are_redacted():
    anon = Anonymiser()
    for command in ["curl http://u:secretpw@host.example/x", "ssh://u:secretpw@host.example",
                    "curl u:secretpw@host.example", "git clone https://secretpw@host.example/r",
                    "wget ftp://u:p@ss/secretpw@host.example", "curl http\uff1a//u:secretpw\uff20host.example"]:
        cleaned = anon.clean(command)
        assert "secretpw" not in cleaned, command
        assert "[redacted]@host[.]example" in cleaned, command


def test_every_scheme_is_broken():
    anon = Anonymiser()
    for url in ["ssh://host", "tcp://host", "file:///etc/passwd", "HTTP://host", "gopher[://]host"]:
        cleaned = anon.clean(url)
        assert cleaned.count("[://]") == 1, url
        assert "://" not in cleaned.replace("[://]", ""), url


def test_look_alike_spellings_are_still_hidden():
    anon = Anonymiser()
    full_width = "".join(chr(ord(c) + 0xFEE0) for c in "192.0.2.1")
    for text in [full_width, "192\u30020\u30022\u30021", "192[.]0[.]2[.]1", "192\uff610.2.1"]:
        assert anon.clean(text) == anon.ip("192.0.2.1"), text
    assert anon.clean("evil\u3002example") == "evil[.]example"


def test_full_stop_after_ipv6_does_not_change_its_hash():
    anon = Anonymiser()
    assert anon.clean("ping 2001:db8::1.") == "ping " + anon.ip("2001:db8::1") + "."


def test_unknown_event_names_are_not_printed():
    events, rejected = parse_lines(['{"eventid": "cowrie.evil.example"}'])
    report = build_report(events, rejected, "SYNTHETIC")
    assert "evil" not in report
    assert "- `other`: 1" in report
