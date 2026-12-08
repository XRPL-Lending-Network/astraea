"""Checks Astraea against Clio with one command: the same requests to both,
the whole answers compared.

Requests are built from live data: random ledgers in the range both servers
hold, their transactions, the accounts, objects, NFTs and MPT issuances they
touch. They cover every Clio method Astraea serves, in API versions 1 and 2,
JSON and binary, with filters, a second page through the marker Clio gave,
and a set of malformed requests whose errors must match too. State methods
are asked at ledgers where Astraea has state (found by probing).

The lending group sends what a lending dashboard backend sends, in its own
shapes: Vault, LoanBroker and Loan objects through type-filtered ledger_data
pages (with a limit above the server's cap, following the marker), each of
them by ID through ledger_entry and vault_info, ledgers with their
transactions, and feature. See docs/api.md, "Lending dashboards".

Clio can be a local one or a public one (for example https://s2.ripple.com:51234
for mainnet). A remote Clio gets a pause between requests and retries on
dropped connections.

    python3 -I scripts/astraea-clio-check.py --astraea http://127.0.0.1:51300 \\
        --clio https://s2.ripple.com:51234 --report check.json

Each answer is OK, DIFF, KNOWN (a documented difference, listed in KNOWN
below with the reason) or ERR (a server did not answer). The exit code is 0
when there is no DIFF and no ERR, 1 otherwise, 2 when the check could not
start. The report holds every request, both answers for each DIFF, and the
seed, so a run can be repeated.
"""

import argparse
import collections
import datetime
import hashlib
import json
import random
import re
import sys
import time
import urllib.error
import urllib.request

GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
UNFUNDED = "rrrrrrrrrrrrrrrrrrrrBZbvji"
LENDING = ("Vault", "LoanBroker", "Loan")

# Fields that describe the server, not the data.
NOTES = {"warnings", "warning", "status"}

def amendment_id(name):
    return hashlib.sha512(name.encode()).hexdigest()[:64].upper()


# Documented differences: (method, path pattern, reason[, pattern for Clio's
# value]). A difference whose path (and Clio's value) matches is KNOWN, not DIFF.
KNOWN = [
    ("account_mptoken_issuances", r"\.mpt_issuances\[\d+\]\.mpt_issuance_id$",
     "Clio 2.8 prints the issuance object's key here; Clio 2.9 and Astraea print the 24-byte MPTID"),
    ("feature", r"^(\.features)?\.(%s)$" % "|".join(map(amendment_id, [
         "fixBatchV1_2", "fixCleanup3_4_0", "Cosign", "SmartEscrow", "LendingProtocolV1_2",
         "fixCleanup3_5_0", "ConfidentialMPTKeyRotation"])),
     "Astraea knows the amendments of xrpld 3.5.0; Clio 2.8 was built with an older libxrpl"),
    ("feature", r"^(\.features)?\.%s\.supported$" % amendment_id("LendingProtocolV1_1"),
     "xrpld 3.5.0 supports LendingProtocolV1_1; the libxrpl of Clio 2.8 does not"),
    # Asked for one of those by name, Clio 2.8 answers badFeature and Astraea
    # answers with the amendment and the ledger.
    ("feature", r"^\.(error|error_code|error_message|ledger_hash|ledger_index|validated|type)$",
     "Clio 2.8 does not know amendments newer than its libxrpl",
     r"^(badFeature|40|Feature unknown or invalid\.|response|null)$"),
    ("feature", r"^\.error_message$", "each server names itself", r"through Clio\.$"),
    ("book_offers", r"^\.error_message$",
     "Clio 2.9 reworded these book_offers errors; Astraea keeps the messages of Clio 2.8",
     r"^(Missing field 'taker_(gets|pays)\.currency'\.|No such market\.)$"),
]

# account_objects type filters and the ledger entry types they select.
OBJECT_TYPES = {
    "AMM": "amm", "Bridge": "bridge", "Check": "check", "Credential": "credential",
    "Delegate": "delegate", "DepositPreauth": "deposit_preauth", "DID": "did",
    "Escrow": "escrow", "Loan": "loan", "LoanBroker": "loan_broker",
    "MPToken": "mptoken", "MPTokenIssuance": "mpt_issuance", "NFTokenOffer": "nft_offer",
    "NFTokenPage": "nft_page", "Offer": "offer", "Oracle": "oracle",
    "PayChannel": "payment_channel", "PermissionedDomain": "permissioned_domain",
    "RippleState": "state", "SignerList": "signer_list", "Ticket": "ticket",
    "Vault": "vault", "XChainOwnedClaimID": "xchain_owned_claim_id",
    "XChainOwnedCreateAccountClaimID": "xchain_owned_create_account_claim_id",
}


def parse_args():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--astraea", default="http://127.0.0.1:51300")
    ap.add_argument("--clio", default="https://s2.ripple.com:51234")
    ap.add_argument("--ledgers", type=int, default=8, help="random ledgers to build requests from")
    ap.add_argument("--seed", type=int, default=None, help="repeat a run (printed at the start)")
    ap.add_argument("--pace", type=float, default=None,
                    help="seconds between requests to Clio (default 0 for a local Clio, 0.4 otherwise)")
    ap.add_argument("--only", default="history,state,lending,errors",
                    help="comma-separated groups: history, state, lending, errors")
    ap.add_argument("--max-cases", type=int, default=0, help="stop after this many requests (0: all)")
    ap.add_argument("--report", help="write the JSON report here")
    ap.add_argument("--verbose", action="store_true", help="also print the requests that match")
    return ap.parse_args()


class Server:
    def __init__(self, url, pace):
        self.url, self.pace, self.last = url, pace, 0.0

    def call(self, method, params):
        wait = self.last + self.pace - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        body = json.dumps({"method": method, "params": [params]}).encode()
        error = None
        for attempt in range(5):
            if attempt:
                time.sleep(2 * attempt)
            try:
                req = urllib.request.Request(self.url, body, {
                    "Content-Type": "application/json", "User-Agent": "astraea-clio-check"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    out = json.load(r)
                self.last = time.monotonic()
                return out.get("result", out)
            except urllib.error.HTTPError as e:
                error = e
                if e.code < 500 and e.code != 429:
                    break
            except (OSError, ValueError) as e:
                error = e
        self.last = time.monotonic()
        raise ConnectionError(f"{self.url}: {error}")


def norm(x, top=True):
    if isinstance(x, dict):
        out = {k: norm(v, False) for k, v in x.items() if k not in NOTES}
        # An error answer echoes the request; the echo is the server's choice.
        if top and "error" in out:
            out.pop("request", None)
        return out
    if isinstance(x, list):
        return [norm(v, False) for v in x]
    return x


def diff(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append((f"{path}.{k}", "only Clio", None, b[k]))
            elif k not in b:
                out.append((f"{path}.{k}", "only Astraea", a[k], None))
            else:
                out += diff(a[k], b[k], f"{path}.{k}")
        return out
    if isinstance(a, list) and isinstance(b, list):
        out = [] if len(a) == len(b) else [(path, f"length {len(a)} vs {len(b)}", len(a), len(b))]
        for i, (x, y) in enumerate(zip(a, b)):
            out += diff(x, y, f"{path}[{i}]")
        return out
    return [] if a == b else [(path, "value", a, b)]


def known(method, path, clio=None):
    for m, pattern, reason, *value in KNOWN:
        if m == method and re.search(pattern, path) and (
                not value or re.search(value[0], json.dumps(clio).strip('"'))):
            return reason
    return None


def short(v, n=100):
    s = json.dumps(v)
    return s if len(s) <= n else s[:n] + "..."


def state_floor(ours, lo, hi):
    """Lowest ledger where Astraea answers a state query."""
    def has(seq):
        r = ours.call("account_info", {"account": GENESIS, "ledger_index": seq})
        return "account_data" in r
    if not has(hi):
        return None
    if has(lo):
        return lo
    a, b = lo, hi
    while b - a > 1:
        m = (a + b) // 2
        a, b = (a, m) if has(m) else (m, b)
    return b


def collect(ours, seqs):
    """Transactions, accounts, objects, NFTs and MPT issuances in the ledgers."""
    found = collections.defaultdict(list)
    for seq in seqs:
        led = ours.call("ledger", {"ledger_index": seq, "transactions": True, "expand": True,
                                   "api_version": 2})
        found["ledger_hashes"].append((seq, led["ledger_hash"]))
        for t in led["ledger"].get("transactions", []):
            tx, meta = t["tx_json"], t.get("meta", {})
            found["txs"].append((seq, t["hash"], tx["TransactionType"], tx.get("ctid")))
            for k in ("Account", "Destination", "Owner", "Issuer", "Subject", "Holder"):
                if isinstance(tx.get(k), str):
                    found["accounts"].append((seq, tx[k]))
            for k in ("Amount", "DeliverMax", "LimitAmount", "TakerPays", "TakerGets"):
                if isinstance(tx.get(k), dict) and "issuer" in tx[k]:
                    found["accounts"].append((seq, tx[k]["issuer"]))
                    if k in ("TakerPays", "TakerGets"):
                        found["currencies"].append((seq, tx[k]["currency"], tx[k]["issuer"]))
            for k in ("nftoken_id",):
                if k in meta:
                    found["nfts"].append((seq, meta[k]))
            for nft in meta.get("nftoken_ids", []):
                found["nfts"].append((seq, nft))
            if "mpt_issuance_id" in meta:
                found["mpts"].append((seq, meta["mpt_issuance_id"]))
            if isinstance(tx.get("MPTokenIssuanceID"), str):
                found["mpts"].append((seq, tx["MPTokenIssuanceID"]))
            for n in meta.get("AffectedNodes", []):
                kind, node = next(iter(n.items()))
                if kind != "DeletedNode" and "LedgerIndex" in node:
                    found["objects"].append((seq, node["LedgerIndex"], node.get("LedgerEntryType")))
    return found


def pick(rng, items, n):
    items = list(dict.fromkeys(items))
    return rng.sample(items, min(n, len(items)))


def build(rng, ours, groups, lo, hi, floor):
    cases = []
    span = hi - lo
    # Half the ledgers from recent history, where most clients ask, half from anywhere.
    seqs = sorted(set(
        [rng.randint(max(lo, hi - 200_000), hi) for _ in range((ARGS.ledgers + 1) // 2)]
        + [rng.randint(lo, hi) for _ in range(ARGS.ledgers // 2)]))
    print(f"ledgers: {seqs}", flush=True)
    f = collect(ours, seqs)

    if "history" in groups:
        for seq, h in f["ledger_hashes"]:
            for api in (1, 2):
                cases.append(("ledger", {"ledger_index": seq, "api_version": api}))
                cases.append(("ledger", {"ledger_index": seq, "transactions": True, "api_version": api}))
                cases.append(("ledger", {"ledger_index": seq, "transactions": True, "expand": True,
                                         "api_version": api}))
            cases.append(("ledger", {"ledger_index": seq, "transactions": True, "expand": True,
                                     "binary": True, "api_version": 2}))
            cases.append(("ledger", {"ledger_hash": h, "api_version": 2}))
            cases.append(("book_changes", {"ledger_index": seq}))
        # One transaction of each type seen, then random ones.
        by_type = {}
        for t in f["txs"]:
            by_type.setdefault(t[2], t)
        txs = list(by_type.values()) + pick(rng, f["txs"], 10)
        for seq, h, _, ctid in dict.fromkeys(txs):
            for api in (1, 2):
                cases.append(("tx", {"transaction": h, "api_version": api}))
            cases.append(("tx", {"transaction": h, "binary": True, "api_version": 2}))
            if ctid:
                cases.append(("tx", {"ctid": ctid, "api_version": 2}))
            for api in (1, 2):
                cases.append(("transaction_entry", {"tx_hash": h, "ledger_index": seq,
                                                    "api_version": api}))
            # Asked in another ledger, it is not found there.
            cases.append(("transaction_entry", {"tx_hash": h, "ledger_index": max(lo, seq - 1)}))
        # The last ledger closed at a ledger's close time, and a second before
        # it. Dates past the common range (and no date at all) name each
        # server's own tip, so they are not compared.
        for seq, _ in f["ledger_hashes"][:4]:
            iso = ours.call("ledger", {"ledger_index": seq}).get("ledger", {}).get("close_time_iso")
            if iso:
                cases.append(("ledger_index", {"date": iso}))
                t = datetime.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ") - datetime.timedelta(seconds=1)
                cases.append(("ledger_index", {"date": t.strftime("%Y-%m-%dT%H:%M:%SZ")}))
        types = sorted(by_type)
        for seq, a in pick(rng, f["accounts"], 12):
            base = {"account": a, "ledger_index_min": max(lo, seq - 50_000), "ledger_index_max": seq}
            cases.append(("account_tx", dict(base, limit=20, api_version=2)))
            cases.append(("account_tx", dict(base, limit=10, forward=True, api_version=1)))
            cases.append(("account_tx", dict(base, limit=5, binary=True, api_version=2)))
            cases.append(("account_tx", dict(base, limit=20, tx_type=rng.choice(types), api_version=2)))
        for seq, nft in pick(rng, f["nfts"], 4):
            cases.append(("nft_history", {"nft_id": nft, "limit": 20, "api_version": 2}))

    if "state" in groups and floor is not None:
        def at(seq):
            return seq if seq >= floor else rng.randint(max(floor, hi - 100_000), hi)
        for seq, a in pick(rng, f["accounts"], 15):
            s = at(seq)
            cases.append(("account_info", {"account": a, "ledger_index": s, "api_version": 2}))
            cases.append(("account_info", {"account": a, "ledger_index": s, "signer_lists": True,
                                           "api_version": 1}))
            cases.append(("account_info", {"account": a, "ledger_index": s, "signer_lists": True,
                                           "api_version": 2}))
            cases.append(("account_lines", {"account": a, "ledger_index": s, "limit": 50}))
            cases.append(("account_offers", {"account": a, "ledger_index": s, "limit": 50}))
            cases.append(("account_objects", {"account": a, "ledger_index": s, "limit": 50}))
            cases.append(("account_objects", {"account": a, "ledger_index": s,
                                              "deletion_blockers_only": True}))
            cases.append(("account_nfts", {"account": a, "ledger_index": s, "limit": 50}))
            cases.append(("account_mptokens", {"account": a, "ledger_index": s}))
            cases.append(("account_mptoken_issuances", {"account": a, "ledger_index": s}))
            cases.append(("ledger_entry", {"account_root": a, "ledger_index": s}))
            cases.append(("ledger_entry", {"directory": {"owner": a}, "ledger_index": s}))
            cases.append(("account_currencies", {"account": a, "ledger_index": s}))
            cases.append(("gateway_balances", {"account": a, "ledger_index": s}))
            cases.append(("account_channels", {"account": a, "ledger_index": s}))
            for role in ("user", "gateway"):
                cases.append(("noripple_check", {"account": a, "role": role, "ledger_index": s,
                                                 "transactions": True, "limit": 20}))
            peers = [x for _, x in f["accounts"] if x != a]
            if peers:
                cases.append(("deposit_authorized", {"source_account": rng.choice(peers),
                                                     "destination_account": a, "ledger_index": s}))
        types = collections.Counter()
        for seq, idx, kind in pick(rng, f["objects"], 60):
            s = at(seq)
            cases.append(("ledger_entry", {"index": idx, "ledger_index": s}))
            cases.append(("ledger_entry", {"index": idx, "ledger_index": s, "binary": True}))
            # The type filter on the owner of objects of each type seen.
            if kind in OBJECT_TYPES and types[kind] < 2:
                node = ours.call("ledger_entry", {"index": idx, "ledger_index": s}).get("node", {})
                owner = node.get("Account") or node.get("Owner") or node.get("Issuer")
                if owner:
                    types[kind] += 1
                    cases.append(("account_objects", {"account": owner, "ledger_index": s,
                                                      "type": OBJECT_TYPES[kind], "limit": 20}))
                if kind == "Vault":
                    cases.append(("vault_info", {"vault_id": idx, "ledger_index": s}))
                if kind == "PayChannel" and owner:
                    cases.append(("account_channels", {"account": owner, "ledger_index": s,
                                                       "destination_account": node.get("Destination"),
                                                       "limit": 10}))
                if kind in ("Escrow", "RippleState"):
                    issuer = owner or node.get("HighLimit", {}).get("issuer")
                    if issuer:
                        cases.append(("gateway_balances", {"account": issuer, "ledger_index": s,
                                                           "hotwallet": [GENESIS]}))
                        cases.append(("account_currencies", {"account": issuer, "ledger_index": s}))
                if kind == "DepositPreauth" and owner and node.get("Authorize"):
                    cases.append(("deposit_authorized", {"source_account": node["Authorize"],
                                                         "destination_account": owner,
                                                         "ledger_index": s}))
        # Books of offers seen, AMMs and price oracles: the methods that compute
        # amounts (funded offers, pool balances, price statistics).
        def issue(v):
            # An amount of XRP is a string; an AMM's Asset of XRP is
            # {"currency": "XRP"}, with no issuer.
            if isinstance(v, str) or "issuer" not in v:
                return {"currency": "XRP"}
            return {"currency": v["currency"], "issuer": v["issuer"]}
        by_kind = collections.defaultdict(list)
        for seq, idx, kind in f["objects"]:
            if kind in ("Offer", "AMM", "Oracle"):
                by_kind[kind].append((seq, idx))
        for seq, idx in pick(rng, by_kind["Offer"], 6):
            s = at(seq)
            node = ours.call("ledger_entry", {"index": idx, "ledger_index": s}).get("node")
            if not node or "TakerPays" not in node or "TakerGets" not in node:
                continue
            if isinstance(node["TakerPays"], dict) and "mpt_issuance_id" in node["TakerPays"]:
                continue
            if isinstance(node["TakerGets"], dict) and "mpt_issuance_id" in node["TakerGets"]:
                continue
            book = {"taker_pays": issue(node["TakerPays"]), "taker_gets": issue(node["TakerGets"])}
            cases.append(("book_offers", dict(book, ledger_index=s)))
            cases.append(("book_offers", dict(book, ledger_index=s, limit=5,
                                              taker=node["Account"])))
            cases.append(("book_offers", {"taker_pays": book["taker_gets"],
                                          "taker_gets": book["taker_pays"], "ledger_index": s}))
        oracles = []
        for seq, idx in pick(rng, by_kind["AMM"], 4) + pick(rng, by_kind["Oracle"], 6):
            s = at(seq)
            node = ours.call("ledger_entry", {"index": idx, "ledger_index": s}).get("node")
            if not node:
                continue
            if node.get("LedgerEntryType") == "Oracle":
                oracles.append((s, node))
                continue
            a, b = issue(node["Asset"]), issue(node["Asset2"])
            cases.append(("amm_info", {"amm_account": node["Account"], "ledger_index": s}))
            cases.append(("amm_info", {"asset": b, "asset2": a, "ledger_index": s}))
            holders = [v.get("VoteEntry", {}).get("Account") for v in node.get("VoteSlots", [])]
            holders.append(node.get("AuctionSlot", {}).get("Account"))
            for h in [x for x in holders if x][:2]:
                cases.append(("amm_info", {"asset": a, "asset2": b, "account": h,
                                           "ledger_index": s}))
        for s, node in oracles:
            for d in node.get("PriceDataSeries", [])[:2]:
                d = d.get("PriceData", {})
                pair = {"base_asset": d.get("BaseAsset"), "quote_asset": d.get("QuoteAsset")}
                if None in pair.values():
                    continue
                mine = [{"account": node["Owner"], "oracle_document_id": node["OracleDocumentID"]}]
                every = [{"account": n["Owner"], "oracle_document_id": n["OracleDocumentID"]}
                         for _, n in oracles]
                cases.append(("get_aggregate_price", dict(pair, oracles=mine, ledger_index=s)))
                cases.append(("get_aggregate_price", dict(pair, oracles=every, ledger_index=s,
                                                          trim=20)))
                cases.append(("get_aggregate_price", dict(pair, oracles=every, ledger_index=s,
                                                          trim=1, time_threshold=3600)))
        s = at(hi)
        cases.append(("feature", {"ledger_index": s}))
        for name in ("AMM", "fixBatchV1_2", "SingleAssetVault", "NonFungibleTokensV1"):
            cases.append(("feature", {"feature": name, "ledger_index": s}))
        cases.append(("feature", {"feature": amendment_id("PermissionedDEX"), "ledger_index": s}))
        cases.append(("ledger_data", {"ledger_index": s, "limit": 20}))
        cases.append(("ledger_data", {"ledger_index": s, "limit": 5, "binary": True}))
        cases.append(("ledger_data", {"ledger_index": s, "limit": 10, "type": "offer"}))
        cases.append(("ledger_data", {"ledger_index": s, "limit": 10, "type": "amm"}))
        for seq, nft in pick(rng, f["nfts"], 6):
            s = at(seq)
            cases.append(("nft_info", {"nft_id": nft, "ledger_index": s}))
            cases.append(("nft_buy_offers", {"nft_id": nft, "ledger_index": s}))
            cases.append(("nft_sell_offers", {"nft_id": nft, "ledger_index": s}))
            issuer = ours.call("nft_info", {"nft_id": nft, "ledger_index": s}).get("issuer")
            if issuer:
                cases.append(("nfts_by_issuer", {"issuer": issuer, "ledger_index": s, "limit": 20}))
        for seq, mpt in pick(rng, f["mpts"], 6):
            cases.append(("mpt_holders", {"mpt_issuance_id": mpt, "ledger_index": at(seq), "limit": 20}))

    if "lending" in groups and floor is not None:
        s = hi
        objects = [(seq if seq >= floor else s, idx, kind)
                   for seq, idx, kind in f["objects"] if kind in LENDING]
        # Up to five pages of each type, as a dashboard walks them; the limit
        # is above the cap, and a page holds only the matches in the slice of
        # state it walked.
        for t in ("vault", "loan_broker", "loan"):
            marker = None
            for _ in range(5):
                p = {"ledger_index": s, "type": t, "limit": 400, "binary": False}
                if marker:
                    p["marker"] = marker
                cases.append(("ledger_data", p))
                r = ours.call("ledger_data", p)
                objects += [(s, o["index"], o["LedgerEntryType"]) for o in r.get("state", [])]
                marker = r.get("marker")
                if not marker:
                    break
        for seq, idx, kind in pick(rng, objects, 20):
            cases.append(("ledger_entry", {"index": idx, "ledger_index": seq}))
            if kind == "Vault":
                cases.append(("vault_info", {"vault_id": idx, "ledger_index": seq}))
        changed = sorted({seq for seq, _, kind in f["objects"] if kind in LENDING})
        for seq in changed[:5]:
            cases.append(("ledger", {"ledger_index": seq, "transactions": True, "expand": True}))
        cases += [
            ("feature", {"ledger_index": s}),
            ("vault_info", {"vault_id": "AB" * 32, "ledger_index": s}),
            ("vault_info", {"vault_id": "xyz", "ledger_index": s}),
            ("ledger_entry", {"index": "AB" * 32, "ledger_index": s}),
        ]

    if "errors" in groups:
        cases += [
            ("tx", {"transaction": "00" * 32}),
            ("tx", {"transaction": "nothex"}),
            ("tx", {"transaction": 5}),
            ("tx", {"ctid": "C000000000000000"}),
            ("ledger", {"ledger_index": hi + 100_000}),
            ("ledger", {"ledger_index": "notanumber"}),
            ("ledger", {"ledger_hash": "00" * 32}),
            ("account_tx", {"account": "rBadAddress"}),
            ("account_tx", {"account": GENESIS, "tx_type": "NotAType"}),
            ("account_tx", {"account": GENESIS, "mpt_issuance_id": "00"}),
            ("account_tx", {"account": GENESIS, "ledger_index_min": 10, "ledger_index_max": 20}),
            ("nft_info", {"nft_id": "00" * 32}),
            ("nft_history", {"nft_id": "zz"}),
            ("mpt_holders", {"mpt_issuance_id": "00" * 24}),
            ("vault_info", {"vault_id": "00" * 32}),
            ("book_changes", {"ledger_index": hi + 100_000}),
            ("transaction_entry", {"ledger_index": hi}),
            ("transaction_entry", {"tx_hash": "zz", "ledger_index": hi}),
            ("transaction_entry", {"tx_hash": "00" * 32, "ledger_index": hi}),
            ("ledger_index", {"date": "1999-12-31T23:59:59Z"}),
            ("ledger_index", {"date": "yesterday"}),
            ("ledger_index", {"date": 5}),
            ("book_offers", {"taker_gets": {"currency": "XRP"}, "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": "XRP",
                             "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"currency": "US~"},
                             "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"issuer": GENESIS},
                             "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "USD"}, "taker_gets": {"currency": "XRP"},
                             "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP", "issuer": GENESIS},
                             "taker_gets": {"currency": "USD", "issuer": GENESIS}, "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"currency": "XRP"},
                             "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"currency": "USD", "issuer": GENESIS},
                             "taker": "rBad", "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"currency": "USD", "issuer": GENESIS},
                             "domain": "zz", "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"currency": "USD", "issuer": GENESIS},
                             "limit": 0, "ledger_index": hi}),
            ("book_offers", {"taker_pays": {"currency": "XRP"}, "taker_gets": {"currency": "USD", "issuer": GENESIS},
                             "ledger_index": hi}),
            ("amm_info", {"ledger_index": hi}),
            ("amm_info", {"asset": {"currency": "XRP"}, "ledger_index": hi}),
            ("amm_info", {"asset": {"currency": "XRP"}, "asset2": {"currency": "USD", "issuer": GENESIS}, "amm_account": GENESIS,
                          "ledger_index": hi}),
            ("amm_info", {"asset": {"currency": "XRP"}, "asset2": 5, "ledger_index": hi}),
            ("amm_info", {"asset": {"currency": "USD"}, "asset2": {"currency": "XRP"},
                          "ledger_index": hi}),
            ("amm_info", {"asset": {"currency": "XRP"}, "asset2": {"currency": "USD", "issuer": GENESIS}, "ledger_index": hi}),
            ("amm_info", {"amm_account": GENESIS, "ledger_index": hi}),
            ("amm_info", {"amm_account": "rBad", "ledger_index": hi}),
            ("amm_info", {"asset": {"currency": "XRP"}, "asset2": {"currency": "USD", "issuer": GENESIS},
                          "account": "rBad", "ledger_index": hi}),
            ("get_aggregate_price", {"quote_asset": "USD", "oracles": [], "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "US~",
                                     "oracles": [{"account": GENESIS, "oracle_document_id": 1}],
                                     "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "USD", "oracles": [],
                                     "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "USD",
                                     "oracles": [{"account": GENESIS}], "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "USD",
                                     "oracles": [{"account": "rBad", "oracle_document_id": 1}],
                                     "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "USD",
                                     "oracles": [{"account": GENESIS, "oracle_document_id": "x"}],
                                     "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "USD",
                                     "oracles": [{"account": GENESIS, "oracle_document_id": 1}],
                                     "trim": 30, "ledger_index": hi}),
            ("get_aggregate_price", {"base_asset": "XRP", "quote_asset": "USD",
                                     "oracles": [{"account": GENESIS, "oracle_document_id": 1}],
                                     "ledger_index": hi}),
        ]
        if floor is not None:
            s = hi
            cases += [
                ("account_info", {"account": "rBadAddress", "ledger_index": s}),
                ("account_info", {"account": UNFUNDED, "ledger_index": s}),
                ("account_lines", {"account": UNFUNDED, "ledger_index": s}),
                ("account_objects", {"account": GENESIS, "ledger_index": s, "type": "notatype"}),
                ("account_objects", {"account": GENESIS, "ledger_index": s, "limit": "ten"}),
                ("ledger_entry", {"index": "00" * 32, "ledger_index": s}),
                ("ledger_entry", {"index": "xyz", "ledger_index": s}),
                ("ledger_entry", {"account_root": "rBadAddress", "ledger_index": s}),
                ("ledger_entry", {"account_root": 5, "ledger_index": s}),
                ("ledger_entry", {"offer": {"account": GENESIS, "seq": 1}, "ledger_index": s}),
                ("ledger_data", {"ledger_index": s, "type": "notatype"}),
                ("feature", {"feature": "amm", "ledger_index": s}),
                ("feature", {"feature": 5, "ledger_index": s}),
                ("feature", {"vetoed": True, "ledger_index": s}),
                ("ledger_data", {"ledger_index": s, "marker": "zz"}),
                ("account_mptokens", {"account": "rBadAddress", "ledger_index": s}),
                ("account_mptoken_issuances", {"account": "rBadAddress", "ledger_index": s}),
                ("account_lines", {"account": "rBadAddress", "ledger_index": s}),
                ("account_mptoken_issuances", {"account": UNFUNDED, "ledger_index": s}),
                ("account_currencies", {"account": UNFUNDED, "ledger_index": s}),
                ("account_currencies", {"ledger_index": s}),
                ("account_currencies", {"account": 5, "ledger_index": s}),
                ("gateway_balances", {"account": GENESIS, "hotwallet": 5, "ledger_index": s}),
                ("gateway_balances", {"account": GENESIS, "hotwallet": ["rBad"], "ledger_index": s}),
                ("gateway_balances", {"account": GENESIS, "hotwallet": ["rBad"], "ledger_index": s,
                                      "api_version": 1}),
                ("noripple_check", {"account": GENESIS, "ledger_index": s}),
                ("noripple_check", {"account": GENESIS, "role": "admin", "ledger_index": s}),
                ("noripple_check", {"account": GENESIS, "role": "user", "limit": 0,
                                    "ledger_index": s}),
                ("noripple_check", {"account": GENESIS, "role": "user", "transactions": "yes",
                                    "ledger_index": s}),
                ("account_channels", {"account": GENESIS, "marker": "zz", "ledger_index": s}),
                ("account_channels", {"account": GENESIS, "destination_account": 5,
                                      "ledger_index": s}),
                ("deposit_authorized", {"source_account": UNFUNDED, "destination_account": GENESIS,
                                        "ledger_index": s}),
                ("deposit_authorized", {"source_account": GENESIS, "destination_account": UNFUNDED,
                                        "ledger_index": s}),
                ("deposit_authorized", {"source_account": GENESIS, "destination_account": GENESIS,
                                        "credentials": [], "ledger_index": s}),
                ("deposit_authorized", {"source_account": GENESIS, "destination_account": GENESIS,
                                        "credentials": ["zz"], "ledger_index": s}),
                ("deposit_authorized", {"source_account": GENESIS, "destination_account": GENESIS,
                                        "credentials": ["AB" * 32], "ledger_index": s}),
            ]
    return cases, seqs


def main():
    remote = not re.match(r"https?://(127\.0\.0\.1|localhost|\[::1\])[:/]", ARGS.clio)
    pace = ARGS.pace if ARGS.pace is not None else (0.4 if remote else 0.0)
    ours, clio = Server(ARGS.astraea, 0.0), Server(ARGS.clio, pace)
    seed = ARGS.seed if ARGS.seed is not None else random.randrange(1 << 31)
    rng = random.Random(seed)
    groups = set(ARGS.only.split(","))
    try:
        lo, top = map(int, ours.call("server_info", {})["info"]["complete_ledgers"].split("-"))
        theirs = clio.call("ledger", {"ledger_index": "validated"})
        clio_info = clio.call("server_info", {}).get("info", {})
    except (ConnectionError, KeyError, ValueError) as e:
        print(f"cannot start: {e}", file=sys.stderr)
        return 2
    clio_lo = clio_info.get("complete_ledgers", f"{lo}-0").split(",")[0].split("-")[0]
    lo = max(lo, int(clio_lo))
    hi = min(top, int(theirs["ledger_index"])) - 10
    floor = state_floor(ours, lo, hi) if groups & {"state", "lending", "errors"} else None
    clio_version = clio_info.get("clio_version", "?")
    print(f"seed {seed}; Astraea {ARGS.astraea}, Clio {ARGS.clio} ({clio_version}); "
          f"common range {lo}..{hi}; state from {floor}; pause {pace}s", flush=True)

    cases, seqs = build(rng, ours, groups, lo, hi, floor)
    # Clio and xrpld default to API version 1, Astraea to 2 (docs/api.md): a
    # request without a version names 2, so that only the data is compared.
    cases = [(m, p if "api_version" in p else dict(p, api_version=2)) for m, p in cases]
    if ARGS.max_cases:
        cases = cases[:ARGS.max_cases]
    print(f"{len(cases)} requests", flush=True)

    tally = collections.defaultdict(collections.Counter)
    records = []
    queue = collections.deque(cases)
    pages = 0
    while queue:
        method, params = queue.popleft()
        rec = {"method": method, "params": params}
        try:
            a, c = ours.call(method, params), clio.call(method, params)
        except ConnectionError as e:
            rec.update(outcome="ERR", error=str(e))
            tally[method]["ERR"] += 1
            records.append(rec)
            print(f"ERR   {method} {short(params, 140)}\n      {e}", flush=True)
            continue
        found = diff(norm(a), norm(c))
        real = [d for d in found if not known(method, d[0], d[3])]
        outcome = "DIFF" if real else "KNOWN" if found else "OK"
        rec["outcome"] = outcome
        if found:
            rec["differences"] = [{"path": p, "kind": k, "astraea": x, "clio": y,
                                   "known": known(method, p, y)} for p, k, x, y in found]
        if real:
            rec["astraea"], rec["clio"] = a, c
        tally[method][outcome] += 1
        records.append(rec)
        if outcome != "OK" or ARGS.verbose:
            print(f"{outcome:<5} {method} {short(params, 140)}", flush=True)
            for p, k, x, y in (real or found)[:6]:
                print(f"      {p or '/'}: {k}" + ("" if k.startswith("only") or k.startswith("length")
                                                  else f": Astraea {short(x)} vs Clio {short(y)}"))
            if len(real or found) > 6:
                print(f"      ... {len(real or found) - 6} more")
        # The next page, through the marker Clio gave, to both servers.
        if "marker" in c and "marker" not in params and pages < 40 and "error" not in c:
            pages += 1
            queue.appendleft((method, dict(params, marker=c["marker"])))

    total = collections.Counter()
    print(f"\n{'method':<28}{'OK':>6}{'KNOWN':>7}{'DIFF':>6}{'ERR':>6}")
    for method in sorted(tally):
        t = tally[method]
        total.update(t)
        print(f"{method:<28}{t['OK']:>6}{t['KNOWN']:>7}{t['DIFF']:>6}{t['ERR']:>6}")
    print(f"{'all':<28}{total['OK']:>6}{total['KNOWN']:>7}{total['DIFF']:>6}{total['ERR']:>6}")
    for m, _, reason, *_ in KNOWN:
        if tally[m]["KNOWN"]:
            print(f"KNOWN {m}: {reason}")
    if ARGS.report:
        with open(ARGS.report, "w", encoding="utf-8") as out:
            json.dump({"date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                       "seed": seed, "astraea": ARGS.astraea, "clio": ARGS.clio,
                       "clio_version": clio_version, "range": [lo, hi], "state_from": floor,
                       "ledgers": seqs, "totals": dict(total),
                       "by_method": {m: dict(t) for m, t in sorted(tally.items())},
                       "requests": records}, out, indent=1)
        print(f"report: {ARGS.report}")
    return 0 if not total["DIFF"] and not total["ERR"] else 1


if __name__ == "__main__":
    ARGS = parse_args()
    sys.exit(main())
