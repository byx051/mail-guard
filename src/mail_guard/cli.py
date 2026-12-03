import argparse
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path

from . import __version__

UA = {"User-Agent": f"mail-guard/{__version__}"}
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp", "mxvault", "zoho", "protonmail", "fm1"]
C = {"dim": "\033[2m", "b": "\033[1m", "g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "x": "\033[0m"}
OK, WARN, BAD = "ok", "warn", "bad"


def doh(name, rtype="TXT"):
    url = f"https://cloudflare-dns.com/dns-query?name={name}&type={rtype}"
    req = urllib.request.Request(url, headers={**UA, "Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
    except Exception:
        return []
    out = []
    for a in data.get("Answer", []):
        if rtype == "TXT" and a.get("type") == 16:
            out.append("".join(re.findall(r'"([^"]*)"', a["data"])) or a["data"].strip('"'))
        elif rtype != "TXT" and a.get("type") != 5:
            out.append(a["data"])
    return out


def txt_starting(name, prefix):
    return [t for t in doh(name) if t.lower().startswith(prefix)]


def spf_lookups(record, depth=0, seen=None):
    seen = seen or set()
    count = 0
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            target = t.split(":", 1)[-1].split("=", 1)[-1]
            count += 1
            if depth < 4 and target not in seen:
                seen.add(target)
                sub = txt_starting(target, "v=spf1")
                if sub:
                    count += spf_lookups(sub[0], depth + 1, seen)
        elif t in ("a", "mx", "ptr") or t.startswith(("a:", "mx:", "ptr:", "exists:")):
            count += 1
    return count


def check_spf(domain):
    recs = txt_starting(domain, "v=spf1")
    if not recs:
        return {"status": BAD, "note": "no spf record, anyone can claim to send as this domain"}
    if len(recs) > 1:
        return {"status": BAD, "note": "multiple spf records, receivers treat this as broken", "record": recs}
    rec = recs[0]
    all_q = re.search(r"([+\-~?]?)all\b", rec)
    q = all_q.group(1) if all_q else None
    lookups = spf_lookups(rec)
    status, notes = OK, []
    if q in (None, "+", "?"):
        status = BAD
        notes.append("ends without a strict all, spoofed mail is not rejected")
    elif q == "~":
        status = WARN
        notes.append("softfail (~all), spoofed mail is only marked, not rejected")
    if lookups > 10:
        status = BAD
        notes.append(f"{lookups} dns lookups, over the limit of 10")
    return {"status": status, "record": rec, "lookups": lookups, "note": "; ".join(notes) or "strict policy"}


def check_dmarc(domain):
    recs = txt_starting(f"_dmarc.{domain}", "v=dmarc1")
    if not recs:
        return {"status": BAD, "note": "no dmarc record"}
    tags = dict(kv.strip().split("=", 1) for kv in recs[0].split(";") if "=" in kv)
    p = tags.get("p", "none").lower()
    pct = int(tags.get("pct", "100") or 100)
    status = OK if p == "reject" and pct == 100 else WARN if p in ("quarantine", "reject") else BAD
    note = {"reject": "spoofed mail is rejected", "quarantine": "spoofed mail goes to spam", "none": "monitoring only, nothing is blocked"}.get(p, "unknown policy")
    if pct < 100:
        note += f", but only for {pct}% of mail"
    return {"status": status, "policy": p, "pct": pct, "rua": tags.get("rua", ""), "note": note}


def check_dkim(domain):
    def probe(sel):
        recs = [t for t in doh(f"{sel}._domainkey.{domain}") if "p=" in t]
        return sel if recs else None
    with ThreadPoolExecutor(8) as pool:
        found = [s for s in pool.map(probe, DKIM_SELECTORS) if s]
    if found:
        return {"status": OK, "selectors": found, "note": f"found {len(found)} key(s)"}
    return {"status": WARN, "selectors": [], "note": "no keys on common selectors (custom selectors cannot be listed)"}


def check_mta_sts(domain):
    rec = txt_starting(f"_mta-sts.{domain}", "v=stsv1")
    if not rec:
        return {"status": WARN, "note": "not set, mail between servers can be downgraded to plaintext"}
    try:
        req = urllib.request.Request(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", headers=UA)
        with urllib.request.urlopen(req, timeout=8) as r:
            pol = r.read(4096).decode("utf-8", "replace")
        mode = re.search(r"mode:\s*(\w+)", pol)
        mode = mode.group(1) if mode else "unknown"
    except Exception:
        return {"status": BAD, "note": "record exists but the policy file is unreachable"}
    return {"status": OK if mode == "enforce" else WARN, "mode": mode, "note": f"mode {mode}"}


def check_simple(name, prefix, label):
    rec = txt_starting(name, prefix)
    return {"status": OK if rec else WARN, "note": "present" if rec else f"no {label} record"}


def audit(domain):
    jobs = {
        "mx": lambda: doh(domain, "MX"),
        "spf": lambda: check_spf(domain),
        "dmarc": lambda: check_dmarc(domain),
        "dkim": lambda: check_dkim(domain),
        "mta-sts": lambda: check_mta_sts(domain),
        "tls-rpt": lambda: check_simple(f"_smtp._tls.{domain}", "v=tlsrptv1", "tls reporting"),
        "bimi": lambda: check_simple(f"default._bimi.{domain}", "v=bimi1", "bimi"),
    }
    with ThreadPoolExecutor(len(jobs)) as pool:
        futs = {k: pool.submit(f) for k, f in jobs.items()}
        res = {k: f.result() for k, f in futs.items()}
    weights = {"spf": 30, "dmarc": 35, "dkim": 15, "mta-sts": 10, "tls-rpt": 5, "bimi": 5}
    score = sum(w if res[k]["status"] == OK else w // 2 if res[k]["status"] == WARN else 0 for k, w in weights.items())
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"domain": domain, "score": score, "grade": grade, **res}


def trace_headers(path):
    msg = BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
    hops = []
    for h in reversed(msg.get_all("Received", [])):
        h = " ".join(str(h).split())
        frm = re.search(r"from\s+(\S+)", h)
        by = re.search(r"by\s+(\S+)", h)
        ip = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\]", h, re.I)
        when = None
        if ";" in h:
            try:
                when = parsedate_to_datetime(h.rsplit(";", 1)[1].strip())
            except Exception:
                when = None
        hops.append({"from": frm.group(1) if frm else "", "by": by.group(1) if by else "", "ip": ip.group(1) if ip else "", "time": when})
    for i, hop in enumerate(hops):
        prev = hops[i - 1]["time"] if i else None
        hop["delay"] = (hop["time"] - prev).total_seconds() if hop["time"] and prev else None
    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    verdicts = {k: (re.search(rf"\b{k}=(\w+)", auth, re.I).group(1).lower() if re.search(rf"\b{k}=(\w+)", auth, re.I) else "missing") for k in ("spf", "dkim", "dmarc")}
    from_dom = parseaddr(str(msg.get("From", "")))[1].rpartition("@")[2].lower()
    flags = []
    for hdr in ("Return-Path", "Reply-To"):
        addr = parseaddr(str(msg.get(hdr, "")))[1]
        dom = addr.rpartition("@")[2].lower()
        if addr and dom and from_dom and dom != from_dom and not dom.endswith("." + from_dom):
            flags.append(f"{hdr.lower()} domain ({dom}) differs from sender ({from_dom})")
    for k, v in verdicts.items():
        if v not in ("pass", "missing"):
            flags.append(f"{k} {v}")
    return {"from": str(msg.get("From", "")), "subject": str(msg.get("Subject", "")), "hops": hops, "auth": verdicts, "flags": flags}


def mark(status):
    return {OK: f"{C['g']}pass{C['x']}", WARN: f"{C['y']}warn{C['x']}", BAD: f"{C['r']}fail{C['x']}"}[status]


def print_audit(r):
    col = {"A": C["g"], "B": C["g"], "C": C["y"]}.get(r["grade"], C["r"])
    print(f"{C['b']}mail-guard{C['x']} {C['dim']}>{C['x']} {r['domain']}   {col}{r['grade']}{C['x']} {C['dim']}({r['score']}/100){C['x']}\n")
    print(f"  {C['dim']}{'mx':<9}{C['x']} {', '.join(sorted(m.split()[-1].rstrip('.') for m in r['mx'])) or 'none'}")
    for k in ("spf", "dmarc", "dkim", "mta-sts", "tls-rpt", "bimi"):
        print(f"  {C['dim']}{k:<9}{C['x']} {mark(r[k]['status'])}  {r[k]['note']}")
    if r["spf"].get("record"):
        print(f"\n  {C['dim']}spf record{C['x']}  {r['spf']['record']}")


def print_trace(t):
    print(f"{C['b']}mail-guard headers{C['x']}\n")
    print(f"  {C['dim']}from{C['x']}     {t['from']}")
    print(f"  {C['dim']}subject{C['x']}  {t['subject']}\n")
    for i, h in enumerate(t["hops"], 1):
        d = f"+{int(h['delay'])}s" if h["delay"] is not None else ""
        print(f"  {i:>2}. {h['from'] or '?':<34} -> {h['by'] or '?':<34} {h['ip']:<16} {C['dim']}{d}{C['x']}")
    print()
    for k, v in t["auth"].items():
        col = C["g"] if v == "pass" else C["dim"] if v == "missing" else C["r"]
        print(f"  {C['dim']}{k:<6}{C['x']} {col}{v}{C['x']}")
    if t["flags"]:
        print(f"\n  {C['r']}red flags{C['x']}")
        for f in t["flags"]:
            print(f"   - {f}")
    else:
        print(f"\n  {C['g']}no red flags found{C['x']}")


def main():
    p = argparse.ArgumentParser(prog="mail-guard", description="audit a domain's email security or trace the headers of a suspicious email")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("target", help="a domain (example.com) or, with --headers, a saved .eml file")
    p.add_argument("--headers", action="store_true", help="treat target as an .eml file and trace its route")
    p.add_argument("--json", action="store_true", help="print raw json")
    a = p.parse_args()
    if a.headers:
        result = trace_headers(a.target)
        if a.json:
            json.dump(result, sys.stdout, indent=2, default=str)
            print()
        else:
            print_trace(result)
        return
    domain = a.target.lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    result = audit(domain)
    if a.json:
        json.dump(result, sys.stdout, indent=2)
        print()
    else:
        print_audit(result)


if __name__ == "__main__":
    main()
