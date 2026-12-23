#!/usr/bin/env python3
"""Time history reads on requests the server has not seen before.

The mix: transactions by hash and by CTID, expanded ledgers, and three pages of
account_tx from random points of history. A set is built from another server
(a public Clio by default), so building it does not warm the caches of the
server under test. Use a new --seed for every fresh measurement.

  gen SET [--seed N] [--source URL]    write a request set
  run SET OUT [--url URL]              time it, then --clients for --seconds
  compare OUT1 OUT2                    are the answers of two runs the same

`run` makes one pass over the set (fresh), a second one (repeat), and a load of
parallel clients. --rtt subtracts the time of a TCP connect, for a server far
away: do that before comparing it with a local one. --no-load skips the
parallel clients: always use it on a public server. --cgroup DIR adds the CPU
time and memory of a server on this host, from its systemd unit.

Exit codes: 0 done (compare: the same), 1 compare found a difference.
"""
import argparse
import hashlib
import http.client
import json
import random
import socket
import statistics
import sys
import threading
import time
import urllib.parse

# Accounts with long histories: an exchange since 2013, an issuer, a
# stablecoin issuer and the genesis account.
ACCOUNTS = [
    "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B",
    "rhub8VRN55s94qWKDv6jmDy1pUykJzF3wq",
    "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De",
    "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
]
FIRST = 32600
# Fields that describe the server or the moment, not the history.
VOLATILE = ("ledger_current_index", "validated", "status", "warnings", "warning", "marker")


class Client:
    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        self.tls = u.scheme == "https"
        self.addr = (u.hostname, u.port or (443 if self.tls else 80))
        self.path = u.path or "/"
        self.conn = None

    def call(self, method, params):
        """The result and the seconds it took. Reconnects, and waits out a refusal."""
        body = json.dumps({"method": method, "params": [dict(params, api_version=2)]})
        for attempt in range(5):
            try:
                if self.conn is None:
                    kind = http.client.HTTPSConnection if self.tls else http.client.HTTPConnection
                    self.conn = kind(*self.addr, timeout=60)
                    self.conn.connect()
                start = time.perf_counter()
                self.conn.request("POST", self.path, body, {"Content-Type": "application/json"})
                raw = self.conn.getresponse().read()
                took = time.perf_counter() - start
                result = json.loads(raw)["result"]
                if result.get("error") not in ("slowDown", "tooBusy"):
                    return result, took
            except (OSError, http.client.HTTPException, ValueError):
                self.conn = None
            time.sleep(1 + attempt * 2)
        raise SystemExit(f"{self.addr[0]} does not answer {method}")

    def rtt(self):
        times = []
        for _ in range(7):
            start = time.perf_counter()
            socket.create_connection(self.addr, timeout=10).close()
            times.append(time.perf_counter() - start)
        return statistics.median(times)


def gen(a):
    rnd = random.Random(a.seed)
    c = Client(a.source)
    tip = int(c.call("server_info", {})[0]["info"]["validated_ledger"]["seq"]) - 2000
    out = []
    for seq in sorted(rnd.randint(FIRST, tip) for _ in range(60)):
        ledger = c.call("ledger", {"ledger_index": seq, "transactions": True, "expand": True})[0]
        txs = ledger["ledger"].get("transactions", [])
        for tx in rnd.sample(txs, min(5, len(txs))):
            out.append(("tx", {"transaction": tx["hash"], "binary": False}))
            ctid = 0xC << 60 | seq << 32 | tx["meta"]["TransactionIndex"] << 16
            out.append(("ctid", {"ctid": f"{ctid:016X}", "binary": False}))
    for seq in rnd.sample(range(FIRST, tip), 40):
        out.append(("ledger", {"ledger_index": seq, "transactions": True, "expand": True}))
    for account in ACCOUNTS:
        for _ in range(10):
            out.append(("account_tx", {"account": account, "ledger_index_min": -1,
                                       "ledger_index_max": rnd.randint(FIRST, tip), "limit": 200}))
    rnd.shuffle(out)
    with open(a.set, "w", encoding="utf-8") as f:
        json.dump({"seed": a.seed, "tip": tip, "requests": out}, f)
    print(len(out), "requests")


def digest(result):
    kept = {k: v for k, v in result.items() if k not in VOLATILE}
    return hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest()[:16]


def ask(c, kind, params, pages=3):
    """Rows of (kind, seconds, digest); account_tx follows its markers."""
    if kind != "account_tx":
        result, took = c.call("tx" if kind == "ctid" else kind, params)
        return [(kind, took, digest(result))]
    rows, params = [], dict(params)
    for page in range(pages):
        result, took = c.call(kind, params)
        rows.append(("account_tx first" if page == 0 else "account_tx next", took, digest(result)))
        if "marker" not in result:
            break
        params["marker"] = result["marker"]
    return rows


def at(sorted_values, q):
    return sorted_values[int(q * (len(sorted_values) - 1))]


def summary(rows, rtt):
    out = {}
    for kind in sorted({r[0] for r in rows}):
        ms = sorted(max(0.0, r[1] - rtt) * 1000 for r in rows if r[0] == kind)
        out[kind] = {"n": len(ms), **{f"p{int(q * 100)}_ms": round(at(ms, q), 2) for q in (0.5, 0.95, 0.99)}}
    return out


def usage(cgroup):
    """CPU seconds used so far and anonymous memory in GiB."""
    if not cgroup:
        return None
    def field(name, key):
        with open(f"{cgroup}/{name}", encoding="ascii") as f:
            return next(int(line.split()[1]) for line in f if line.startswith(key + " "))
    return field("cpu.stat", "usage_usec") / 1e6, field("memory.stat", "anon") / 2**30


def load(a, requests):
    mix = [r for r in requests if r[0] != "ledger"]
    times, lock, stop = [], threading.Lock(), time.time() + a.seconds

    def worker(n):
        c, rnd, mine = Client(a.url), random.Random(n), []
        while time.time() < stop:
            kind, params = rnd.choice(mix)
            mine += [r[1] for r in ask(c, kind, params, pages=1)]
        with lock:
            times.extend(mine)

    before, start = usage(a.cgroup), time.time()
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(a.clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    took, after = time.time() - start, usage(a.cgroup)
    times.sort()
    out = {"clients": a.clients, "requests": len(times), "per_second": round(len(times) / took, 1),
           "p50_ms": round(at(times, 0.5) * 1000, 2), "p99_ms": round(at(times, 0.99) * 1000, 2)}
    if before:
        out["cpu_ms_per_request"] = round((after[0] - before[0]) * 1000 / len(times), 2)
        out["memory_gib"] = round(after[1], 2)
    return out


def run(a):
    with open(a.set, encoding="utf-8") as f:
        requests = json.load(f)["requests"]
    c = Client(a.url)
    info = c.call("server_info", {})[0]["info"]
    rtt = c.rtt() if a.rtt else 0.0
    before = usage(a.cgroup)
    fresh = [row for kind, params in requests for row in ask(c, kind, params)]
    after = usage(a.cgroup)
    out = {"url": a.url, "version": info.get("astraea_version") or info.get("clio_version"),
           "date": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
           "rtt_ms_subtracted": round(rtt * 1000, 1), "fresh": summary(fresh, rtt)}
    if before:
        out["fresh_cpu_seconds"] = round(after[0] - before[0], 2)
    if not a.no_load:
        repeat = [row for kind, params in requests for row in ask(c, kind, params)]
        out["repeat"] = summary(repeat, rtt)
        out["load"] = load(a, requests)
    print(json.dumps(out, indent=1))
    out["digests"] = [r[2] for r in fresh]
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)


def compare(a):
    one, two = (json.load(open(p, encoding="utf-8"))["digests"] for p in (a.out1, a.out2))
    same = sum(x == y for x, y in zip(one, two))
    print(f"{same} the same of {max(len(one), len(two))}")
    sys.exit(one != two)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(required=True)
    g = sub.add_parser("gen")
    g.add_argument("set")
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--source", default="https://s2.ripple.com:51234")
    g.set_defaults(run=gen)
    r = sub.add_parser("run")
    r.add_argument("set")
    r.add_argument("out")
    r.add_argument("--url", default="http://127.0.0.1:51233")
    r.add_argument("--rtt", action="store_true")
    r.add_argument("--no-load", action="store_true")
    r.add_argument("--clients", type=int, default=8)
    r.add_argument("--seconds", type=int, default=30)
    r.add_argument("--cgroup")
    r.set_defaults(run=run)
    c = sub.add_parser("compare")
    c.add_argument("out1")
    c.add_argument("out2")
    c.set_defaults(run=compare)
    a = p.parse_args()
    a.run(a)


if __name__ == "__main__":
    main()
