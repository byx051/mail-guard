from mail_guard import cli

EML = b"""Received: from mx.example.org (mx.example.org [203.0.113.9]) by inbound.mail.test; Wed, 2 Dec 2026 10:00:05 +0000
Received: from sender.evil.test (unknown [198.51.100.7]) by mx.example.org; Wed, 2 Dec 2026 10:00:00 +0000
Authentication-Results: inbound.mail.test; spf=fail smtp.mailfrom=evil.test; dkim=none; dmarc=fail header.from=bank.test
From: Bank <support@bank.test>
Reply-To: help@evil.test
Return-Path: <bounce@evil.test>
Subject: verify your account

hi
"""


def test_header_trace_finds_route_and_red_flags(tmp_path):
    f = tmp_path / "msg.eml"
    f.write_bytes(EML)
    t = cli.trace_headers(f)
    assert [h["ip"] for h in t["hops"]] == ["198.51.100.7", "203.0.113.9"]
    assert t["hops"][1]["delay"] == 5
    assert t["auth"]["spf"] == "fail" and t["auth"]["dmarc"] == "fail"
    assert any("reply-to" in x for x in t["flags"])
    assert any("return-path" in x for x in t["flags"])


def test_spf_lookup_count(monkeypatch):
    records = {"_spf.a.test": ["v=spf1 include:_spf.b.test ip4:1.2.3.4 -all"], "_spf.b.test": ["v=spf1 a mx -all"]}
    monkeypatch.setattr(cli, "txt_starting", lambda name, prefix: records.get(name, []))
    assert cli.spf_lookups("v=spf1 include:_spf.a.test mx -all") == 5


def test_spf_softfail_is_a_warning(monkeypatch):
    monkeypatch.setattr(cli, "txt_starting", lambda name, prefix: ["v=spf1 ip4:1.2.3.4 ~all"])
    assert cli.check_spf("example.test")["status"] == cli.WARN
