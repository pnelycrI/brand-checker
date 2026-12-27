#!/usr/bin/env python3
"""Brand name checker: domains, social handles, app stores and US trademarks.
Read-only: it never registers, reserves or shares any searched name.

Usage: python3 brand_check.py NAME [NAME...] [--tlds com,io,ai] [--platforms github,youtube,tiktok,instagram,x,reddit]
                                   [--json out.json] [--md out.md]
"""
import argparse, datetime as dt, json, re, socket, urllib.parse, urllib.request
from difflib import SequenceMatcher

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
NOW = lambda: dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
NOT_FOUND = re.compile(r"(no match|not found|no data found|no entries found|status:\s*free|is available|domain not found|no object found)", re.I)


def http(url, method="GET", data=None, headers=None, timeout=15):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read().decode("utf-8", "ignore"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore"), url
    except Exception as e:
        return 0, str(e), url


def whois(server, q):
    s = socket.create_connection((server, 43), timeout=12)
    s.sendall((q + "\r\n").encode())
    out = b""
    while True:
        b = s.recv(4096)
        if not b:
            break
        out += b
    return out.decode("utf-8", "ignore")


_WHOIS_SRV = {}


def whois_server(tld):
    if tld not in _WHOIS_SRV:
        m = re.search(r"whois:\s*(\S+)", whois("whois.iana.org", tld))
        _WHOIS_SRV[tld] = m.group(1) if m else None
    return _WHOIS_SRV[tld]


def check_domain(name, tld):
    d = f"{name}.{tld}"
    at = NOW()
    # registry WHOIS is authoritative for ccTLDs without RDAP (.io, .ai, ...); RDAP for the rest
    st, body, _ = http(f"https://rdap.org/domain/{d}")
    if st == 200:
        return {"domain": d, "status": "taken", "source": "RDAP", "checked_at": at}
    try:
        srv = whois_server(tld)
        if srv:
            w = whois(srv, d)
            if NOT_FOUND.search(w):
                return {"domain": d, "status": "available", "source": f"WHOIS {srv}", "checked_at": at}
            if re.search(r"domain name:\s*" + re.escape(d), w, re.I) or "Registry Domain ID" in w:
                return {"domain": d, "status": "taken", "source": f"WHOIS {srv}", "checked_at": at}
    except Exception:
        pass
    if st == 404:
        return {"domain": d, "status": "available", "source": "RDAP 404", "checked_at": at}
    return {"domain": d, "status": "couldn't confirm", "source": f"RDAP {st}", "checked_at": at}


def check_handle(h, platform):
    at = NOW()
    r = {"platform": platform, "handle": h, "checked_at": at}
    if platform == "github":
        st, _, _ = http(f"https://api.github.com/users/{h}", headers={"Accept": "application/vnd.github+json"})
        r["status"] = {200: "taken", 404: "available"}.get(st, "couldn't confirm")
        r["method"] = f"GitHub users API ({st})"
    elif platform == "youtube":
        st, _, _ = http(f"https://www.youtube.com/@{h}")
        r["status"] = {200: "taken", 404: "available"}.get(st, "couldn't confirm")
        r["method"] = f"youtube.com/@handle ({st})"
    elif platform == "tiktok":
        st, body, _ = http(f"https://www.tiktok.com/@{h}")
        code = re.search(r'"statusCode":(\d+)', body)
        if re.search(r'"uniqueId":"%s"' % re.escape(h), body, re.I):
            r["status"] = "taken"
        elif code and code.group(1) == "10221":
            r["status"] = "available"
        else:
            r["status"] = "couldn't confirm"
        r["method"] = f"public profile page, statusCode={code.group(1) if code else 'n/a'}"
        r["note"] = "TikTok has no official availability API. A 'not found' can also mean the handle is banned or reserved, so confirm in the TikTok app before deciding."
    elif platform == "reddit":
        st, body, _ = http(f"https://www.reddit.com/api/username_available.json?user={h}")
        if st == 200 and body.strip() in ("true", "false"):
            r["status"] = "available" if body.strip() == "true" else "taken"
            r["method"] = "reddit username_available API"
        else:
            r["status"] = "couldn't confirm"; r["method"] = f"reddit API blocked ({st})"
    elif platform in ("instagram", "x", "twitter", "threads", "facebook"):
        url = {"instagram": f"https://www.instagram.com/{h}/", "x": f"https://x.com/{h}", "twitter": f"https://x.com/{h}",
               "threads": f"https://www.threads.net/@{h}", "facebook": f"https://www.facebook.com/{h}"}[platform]
        st, body, final = http(url)
        r["status"] = "couldn't confirm"
        r["method"] = f"{url} -> HTTP {st}{' (login wall)' if 'login' in final else ''}"
        r["note"] = (f"{platform} has no public availability check and serves a login wall to unauthenticated requests. "
                     "Not marked available. Confirm in the app's sign-up / change-username screen.")
    else:
        r["status"] = "couldn't confirm"; r["method"] = "platform not supported"
    return r


def check_apps(name):
    at = NOW()
    out = []
    st, body, _ = http("https://itunes.apple.com/search?" + urllib.parse.urlencode({"term": name, "entity": "software", "limit": 50}))
    try:
        for a in json.loads(body).get("results", []):
            t = a.get("trackName", "")
            if re.sub(r"\W", "", t.lower()).startswith(re.sub(r"\W", "", name.lower())) or name.lower() in t.lower().split():
                out.append({"store": "Apple App Store (US)", "app": t, "developer": a.get("sellerName"),
                            "exact": t.strip().lower() == name.lower(), "url": a.get("trackViewUrl"), "checked_at": at})
    except Exception:
        out.append({"store": "Apple App Store", "error": f"search failed ({st})", "checked_at": at})
    st, body, _ = http("https://play.google.com/store/search?" + urllib.parse.urlencode({"q": name, "c": "apps", "hl": "en", "gl": "US"}))
    ids = list(dict.fromkeys(re.findall(r'/store/apps/details\?id=([\w.]+)', body or "")))[:12]
    if st != 200:
        out.append({"store": "Google Play (US)", "error": f"couldn't confirm: search returned HTTP {st}", "checked_at": at})
        return out
    for pid in ids:  # the search page doesn't expose titles reliably, so read each app page's own title
        st2, page, _ = http(f"https://play.google.com/store/apps/details?id={pid}&hl=en&gl=US")
        m = re.search(r'<meta property="og:title" content="([^"]+)"', page or "") or re.search(r"<title>([^<]+)</title>", page or "")
        if not m:
            continue
        title = re.sub(r"\s*-\s*Apps on Google Play\s*$", "", html_unescape(m.group(1))).strip()
        if re.sub(r"\W", "", title.lower()).startswith(re.sub(r"\W", "", name.lower())) or name.lower() in title.lower().split():
            out.append({"store": "Google Play (US)", "app": title, "exact": title.strip().lower() == name.lower(),
                        "url": f"https://play.google.com/store/apps/details?id={pid}", "checked_at": NOW()})
    return out


def html_unescape(x):
    import html as _h
    return _h.unescape(x)


def check_uspto(name, size=50):
    at = NOW()
    q = {"query": {"bool": {"should": [
        {"match_phrase": {"WM": {"query": name, "boost": 5}}},
        {"fuzzy": {"WM": {"value": name.lower(), "fuzziness": "AUTO"}}}]}},
        "size": size}
    st, body, _ = http("https://tmsearch.uspto.gov/prod-stage-v1-0-0/tmsearch", "POST", json.dumps(q).encode(),
                       {"Content-Type": "application/json", "Origin": "https://tmsearch.uspto.gov"})
    marks = []
    try:
        for hit in json.loads(body)["hits"]["hits"]:
            s = hit["source"]
            wm = (s.get("wordmark") or "").strip()
            if not wm:
                continue
            sim = SequenceMatcher(None, re.sub(r"\W", "", wm.lower()), re.sub(r"\W", "", name.lower())).ratio()
            if sim < 0.8:
                continue
            marks.append({"mark": wm, "serial": s.get("id"), "registration": s.get("registrationId"),
                          "status": s.get("statusDescription"), "live": s.get("alive"),
                          "owner": (s.get("ownerName") or [""])[-1][:80], "classes": s.get("internationalClass"),
                          "similarity": round(sim, 2), "identical": wm.lower() == name.lower(),
                          "url": f"https://tsdr.uspto.gov/#caseNumber={s.get('id')}&caseType=SERIAL_NO&searchType=statusSearch"})
    except Exception:
        return {"database": "USPTO Trademark Search (tmsearch.uspto.gov)", "error": f"search failed ({st})", "checked_at": at, "marks": []}
    marks.sort(key=lambda m: (not m["identical"], not m["live"], -m["similarity"]))
    return {"database": "USPTO Trademark Search (tmsearch.uspto.gov)", "checked_at": at, "marks": marks}


def run(names, tlds, platforms):
    rep = []
    for n in names:
        h = re.sub(r"[^a-z0-9_.]", "", n.lower())
        rep.append({"name": n,
                    "domains": [check_domain(re.sub(r"[^a-z0-9-]", "", n.lower()), t) for t in tlds],
                    "handles": [check_handle(h, p) for p in platforms],
                    "apps": check_apps(n),
                    "trademarks": [check_uspto(n)]})
    return rep


def to_md(rep):
    L = ["# Brand name check\n", "_Trademark results are a starting point, not legal advice. Consult a trademark attorney before adopting a name. "
         "Nothing searched here was registered, reserved or shared._\n"]
    for r in rep:
        L.append(f"## {r['name']}\n\n### Domains\n| Domain | Status | Source | Checked (UTC) |\n|---|---|---|---|")
        L += [f"| {d['domain']} | **{d['status']}** | {d['source']} | {d['checked_at']} |" for d in r["domains"]]
        L.append("\n### Social handles\n| Platform | Handle | Status | Method | Checked (UTC) |\n|---|---|---|---|---|")
        L += [f"| {h['platform']} | @{h['handle']} | **{h['status']}** | {h['method']} | {h['checked_at']} |" for h in r["handles"]]
        notes = [f"- {h['platform']}: {h['note']}" for h in r["handles"] if h.get("note")]
        L += ([""] + notes) if notes else []
        L.append("\n### App stores (same or similar name)")
        apps = sorted([a for a in r["apps"] if "app" in a], key=lambda a: (not a["exact"], a["store"]))
        errs = [a for a in r["apps"] if a.get("error")]
        if apps:
            L.append("| Store | App | Exact match | Checked (UTC) |\n|---|---|---|---|")
            L += [f"| {a['store']} | [{a['app']}]({a['url']}) | {'yes' if a['exact'] else 'no'} | {a['checked_at']} |" for a in apps[:25]]
        elif not errs:
            L.append("No apps with this name found in the Apple App Store or Google Play (US).")
        L += [f"- {a['store']}: {a['error']} (checked {a['checked_at']})" for a in errs]
        for t in r["trademarks"]:
            L.append(f"\n### Trademarks: {t['database']} (checked {t['checked_at']})")
            if t.get("error"):
                L.append(f"Search failed: {t['error']}")
            elif not t["marks"]:
                L.append("No identical or very similar marks found.")
            else:
                L.append("| Mark | Serial | Reg. no. | Status | Live | Owner | Classes |\n|---|---|---|---|---|---|---|")
                L += [f"| {m['mark']} | [{m['serial']}]({m['url']}) | {m['registration'] or '-'} | {m['status']} | {'yes' if m['live'] else 'no'} | {m['owner']} | {', '.join(m['classes'] or [])} |" for m in t["marks"][:20]]
        L.append("")
    return "\n".join(L)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("names", nargs="+")
    ap.add_argument("--tlds", default="com,io,ai")
    ap.add_argument("--platforms", default="github,youtube,tiktok,instagram,x,reddit")
    ap.add_argument("--json"); ap.add_argument("--md")
    a = ap.parse_args()
    rep = run(a.names, a.tlds.split(","), a.platforms.split(","))
    if a.json:
        json.dump(rep, open(a.json, "w"), indent=1)
    md = to_md(rep)
    if a.md:
        open(a.md, "w").write(md)
    print(md)
