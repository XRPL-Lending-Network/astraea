"""Compares Astraea's tables with an xrpld release: the binary format
(crates/ledger-engine/definitions.json) with what a node answers for
server_definitions, and the amendment list (crates/ledger-engine/src/amendments.rs)
with the release's features.macro.

    python3 -I scripts/astraea-definitions-check.py --node http://127.0.0.1:51300 \\
        --macro features.macro

`--node` can be Astraea itself: it forwards server_definitions to its node.
`--macro` is include/xrpl/protocol/detail/features.macro of the release, a
local file. Prints what is new, removed or changed, and exits with 1 if
anything differs, 0 if the tables match, 2 if the check could not run.
"""

import argparse
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFS = ROOT / "crates/ledger-engine/definitions.json"
TABLE = ROOT / "crates/ledger-engine/src/amendments.rs"
SECTIONS = ["TYPES", "LEDGER_ENTRY_TYPES", "TRANSACTION_TYPES", "TRANSACTION_RESULTS"]


def rpc(url, method):
    body = json.dumps({"method": method, "params": [{}]}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["result"]


def fields(d):
    return {name: (i["type"], i["nth"], i.get("isSerialized"), i.get("isSigningField"), i.get("isVLEncoded"))
            for name, i in d["FIELDS"]}


def compare(what, ours, theirs):
    lines = []
    for k in sorted(set(theirs) - set(ours)):
        lines.append(f"{what}: new {k} = {theirs[k]}")
    for k in sorted(set(ours) - set(theirs)):
        lines.append(f"{what}: removed {k} (was {ours[k]})")
    for k in sorted(set(ours) & set(theirs)):
        if ours[k] != theirs[k]:
            lines.append(f"{what}: {k} changed from {ours[k]} to {theirs[k]}")
    return lines


def macro_amendments(text):
    out = {}
    for kind, args in re.findall(
            r"^(XRPL_FEATURE|XRPL_FIX|XRPL_RETIRE_FEATURE|XRPL_RETIRE_FIX)\s*\((.*?)\)", text, re.M):
        a = [x.strip() for x in args.split(",")]
        name = "fix" + a[0] if "FIX" in kind else a[0]
        out[name] = "RETIRE" in kind or a[1] == "Supported::Yes"
    return out


def table_amendments(text):
    body = text.split("// Dropped before", 1)[0]
    return {n: s == "true" for n, s in re.findall(r'\("(\w+)", (true|false)\)', body)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--node", help="JSON-RPC URL of an xrpld node, or of Astraea")
    ap.add_argument("--macro", help="features.macro of the xrpld release")
    args = ap.parse_args()
    if not args.node and not args.macro:
        ap.error("give --node, --macro or both")
    found = []
    if args.node:
        try:
            theirs = rpc(args.node, "server_definitions")
        except (OSError, ValueError, KeyError) as e:
            print(f"cannot read server_definitions: {e}", file=sys.stderr)
            return 2
        ours = json.loads(DEFS.read_text(encoding="utf-8"))
        found += compare("field", fields(ours), fields(theirs))
        for s in SECTIONS:
            found += compare(s, ours.get(s, {}), theirs.get(s, {}))
        print(f"server_definitions of {args.node}: {len(theirs['FIELDS'])} fields")
    if args.macro:
        theirs = macro_amendments(pathlib.Path(args.macro).read_text(encoding="utf-8"))
        ours = table_amendments(TABLE.read_text(encoding="utf-8"))
        found += compare("amendment (supported)", ours, theirs)
        print(f"{args.macro}: {len(theirs)} amendments, table: {len(ours)}")
    for line in found:
        print(line)
    print("tables match" if not found else f"{len(found)} differences")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
