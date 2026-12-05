//! What the market looks like at a ledger: book_offers and amm_info, as in
//! Clio 2.8. Balances, freezes, reserves and transfer rates are read the way
//! Clio's RPC helpers read them (`accountHolds`, `xrpLiquid`, `isFrozen`,
//! `transferRate`), and funded amounts are computed with xrpld's `STAmount`
//! arithmetic (`crate::number`).

use std::collections::HashMap;

use serde_json::{Map, Value, json};
use witness_core::sha512_half;

use crate::api::{
    Engine, Res, decode_account, internal, invalid_params, keylet, rpc_err, time_iso,
};
use crate::number::{Amt, Kind, Num};
use crate::owned::u32_field;
use crate::xrpl_json;

/// Currency and issuer; XRP is all zeros in both.
pub(crate) type Issue = ([u8; 20], [u8; 20]);

const XRP: Issue = ([0; 20], [0; 20]);
/// `noIssue()`: currency and account 1.
const NO_ISSUE: Issue = (one(), one());

const fn one() -> [u8; 20] {
    let mut a = [0; 20];
    a[19] = 1;
    a
}

const LSF_GLOBAL_FREEZE: u64 = 0x0040_0000;
const LSF_LOW_FREEZE: u64 = 0x0040_0000;
const LSF_HIGH_FREEZE: u64 = 0x0080_0000;
const LSF_LOW_DEEP_FREEZE: u64 = 0x0200_0000;
const LSF_HIGH_DEEP_FREEZE: u64 = 0x0400_0000;
/// `lsfAMMNode`, which Clio's `xrpLiquid` tests on the account root too.
const LSF_AMM_NODE: u64 = 0x0100_0000;
/// `QUALITY_ONE`: a transfer rate of 1.
const PARITY_RATE: u32 = 1_000_000_000;

/// book_offers' limit: default and range.
const BOOK_LIMIT_DEFAULT: u32 = 60;
const BOOK_LIMIT: (u32, u32) = (1, 100);

/// The auction slot: a day in 20 intervals (`kTotalTimeSlotSecs` and the rest).
const AUCTION_SECS: u64 = 24 * 3600;
const AUCTION_INTERVALS: u64 = 20;

/// `kIsoCharSet`: what a three-letter currency code may hold.
const ISO_CHARS: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789<>(){}[]|?!@#$%^&*";

/// `toCurrency`: empty or "XRP" is XRP, three letters an ISO code, else 40
/// hex digits.
fn to_currency(s: &str) -> Option<[u8; 20]> {
    let mut c = [0u8; 20];
    if s.is_empty() || s == "XRP" {
        return Some(c);
    }
    if s.len() == 3 {
        if !s.chars().all(|ch| ISO_CHARS.contains(ch)) {
            return None;
        }
        c[12..15].copy_from_slice(s.as_bytes());
        return Some(c);
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// `toIssuer`: 40 hex digits or an address.
fn to_issuer(s: &str) -> Option<[u8; 20]> {
    if s.len() == 40
        && let Some(a) = hex::decode(s)
            .ok()
            .and_then(|b| <[u8; 20]>::try_from(b).ok())
    {
        return Some(a);
    }
    decode_account(s)
}

/// Issues ordered as xrpld orders them: currency, then issuer.
fn issue_order(a: &Issue, b: &Issue) -> std::cmp::Ordering {
    a.0.cmp(&b.0).then(a.1.cmp(&b.1))
}

/// `keylet::amm(issue1, issue2)`.
fn amm_key(a: &Issue, b: &Issue) -> [u8; 32] {
    let (lo, hi) = if issue_order(a, b).is_gt() {
        (b, a)
    } else {
        (a, b)
    };
    keylet(b'A', &[&lo.1, &lo.0, &hi.1, &hi.0])
}

/// `ammLPTCurrency`: 0x03 and the first 19 bytes of the hash of the two
/// currencies, the lesser first.
fn lp_currency(a: &Issue, b: &Issue) -> [u8; 20] {
    let (lo, hi) = if issue_order(a, b).is_gt() {
        (b, a)
    } else {
        (a, b)
    };
    let mut both = lo.0.to_vec();
    both.extend_from_slice(&hi.0);
    let h = sha512_half(&both);
    let mut c = [0u8; 20];
    c[0] = 3;
    c[1..].copy_from_slice(&h[..19]);
    c
}

fn line_key(a: &[u8; 20], b: &[u8; 20], currency: &[u8; 20]) -> [u8; 32] {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    keylet(b'r', &[lo, hi, currency])
}

/// An amount as `STAmount::getJson` writes it, in this issue.
pub(crate) fn amount_json(a: &Amt, issue: &Issue) -> Value {
    match a {
        Amt::Drops(d) => json!(d.to_string()),
        Amt::Iou { .. } => json!({
            "currency": xrpl_json::currency(&issue.0),
            "issuer": xrpl_json::account(&issue.1),
            "value": a.text(),
        }),
    }
}

/// An amount field of a ledger object: drops as a string, or an issued
/// amount object.
fn read_amount(v: Option<&Value>) -> Option<(Amt, Issue)> {
    match v? {
        Value::String(s) => Some((Amt::Drops(s.parse().ok()?), XRP)),
        Value::Object(o) => {
            let currency = to_currency(o.get("currency")?.as_str()?)?;
            let issuer = decode_account(o.get("issuer")?.as_str()?)?;
            let value = Amt::parse_iou(o.get("value")?.as_str()?)?;
            Some((value, (currency, issuer)))
        }
        _ => None,
    }
}

/// An issue as a ledger object holds it: `{"currency": "XRP"}` or with an issuer.
fn read_issue(v: Option<&Value>) -> Option<Issue> {
    let o = v?.as_object()?;
    let currency = to_currency(o.get("currency")?.as_str()?)?;
    if currency == [0; 20] {
        return Some(XRP);
    }
    Some((currency, decode_account(o.get("issuer")?.as_str()?)?))
}

/// The ledger, its fees and amendments, as the helpers below need them.
struct View<'a> {
    engine: &'a Engine,
    seq: u32,
    /// Account reserve and owner reserve, in drops.
    reserve: (u64, u64),
    /// `fixFrozenLPTokenTransfer`.
    lp_freeze_fix: bool,
}

impl View<'_> {
    fn entry(&self, key: &[u8; 32]) -> Res<Option<Map<String, Value>>> {
        match self.engine.fetch(key, self.seq)? {
            Some(d) => Ok(Some(xrpl_json::ledger_entry(key, &d).map_err(internal)?)),
            None => Ok(None),
        }
    }

    fn account(&self, a: &[u8; 20]) -> Res<Option<Map<String, Value>>> {
        self.entry(&keylet(b'a', &[a]))
    }

    fn has_flag(&self, key: &[u8; 32], flags: u64) -> Res<bool> {
        Ok(self
            .entry(key)?
            .is_some_and(|o| u32_field(&o, "Flags") & flags != 0))
    }

    /// `isGlobalFrozen`.
    fn global_frozen(&self, issuer: &[u8; 20]) -> Res<bool> {
        if *issuer == [0; 20] {
            return Ok(false);
        }
        self.has_flag(&keylet(b'a', &[issuer]), LSF_GLOBAL_FREEZE)
    }

    /// `isFrozen`: the issuer froze everything, or this line.
    fn frozen(&self, account: &[u8; 20], issue: &Issue) -> Res<bool> {
        if issue.0 == [0; 20] {
            return Ok(false);
        }
        if self.has_flag(&keylet(b'a', &[&issue.1]), LSF_GLOBAL_FREEZE)? {
            return Ok(true);
        }
        let flag = if issue.1 > *account {
            LSF_HIGH_FREEZE
        } else {
            LSF_LOW_FREEZE
        };
        Ok(issue.1 != *account && self.has_flag(&line_key(account, &issue.1, &issue.0), flag)?)
    }

    /// `isDeepFrozen`.
    fn deep_frozen(&self, account: &[u8; 20], issue: &Issue) -> Res<bool> {
        if issue.0 == [0; 20] || issue.1 == *account {
            return Ok(false);
        }
        self.has_flag(
            &line_key(account, &issue.1, &issue.0),
            LSF_LOW_DEEP_FREEZE | LSF_HIGH_DEEP_FREEZE,
        )
    }

    /// `xrpLiquid`: the balance above the reserve; an AMM keeps none.
    fn xrp_liquid(&self, a: &[u8; 20]) -> Res<i64> {
        let Some(root) = self.account(a)? else {
            return Ok(0);
        };
        let balance: i64 = root
            .get("Balance")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if u32_field(&root, "Flags") & LSF_AMM_NODE != 0 {
            return Ok(balance);
        }
        let owners = u32_field(&root, "OwnerCount");
        let accounts =
            u64::from(!root.contains_key("Sponsor")) + u32_field(&root, "SponsoringAccountCount");
        let reserve = self.reserve.0 * accounts + self.reserve.1 * owners;
        let reserve = i64::try_from(reserve).unwrap_or(i64::MAX);
        Ok(if balance < reserve {
            0
        } else {
            balance - reserve
        })
    }

    /// The balance of a trust line in `account`'s terms.
    fn line_balance(
        &self,
        line: &Map<String, Value>,
        account: &[u8; 20],
        issuer: &[u8; 20],
    ) -> Amt {
        let b = read_amount(line.get("Balance")).map_or(Amt::zero(Kind::Iou), |(b, _)| b);
        if account > issuer { b.neg() } else { b }
    }

    /// `accountHolds`.
    fn holds(&self, account: &[u8; 20], issue: &Issue, zero_if_frozen: bool) -> Res<Amt> {
        if issue.0 == [0; 20] {
            return Ok(Amt::Drops(self.xrp_liquid(account)?));
        }
        let Some(line) = self.entry(&line_key(account, &issue.1, &issue.0))? else {
            return Ok(Amt::zero(Kind::Iou));
        };
        let allowed = if !zero_if_frozen {
            true
        } else if self.frozen(account, issue)? {
            false
        } else if self.lp_freeze_fix {
            match self.account(&issue.1)? {
                None => false,
                // An AMM's own token is frozen when either pool asset is.
                Some(root) => match root.get("AMMID").and_then(Value::as_str) {
                    None => true,
                    Some(id) => {
                        let key = crate::api::hash256(&json!(id), "AMMID")?;
                        match self.entry(&key)? {
                            None => false,
                            Some(amm) => {
                                let a = read_issue(amm.get("Asset")).unwrap_or(XRP);
                                let b = read_issue(amm.get("Asset2")).unwrap_or(XRP);
                                !(self.frozen(account, &a)? || self.frozen(account, &b)?)
                            }
                        }
                    }
                },
            }
        } else {
            true
        };
        Ok(if allowed {
            self.line_balance(&line, account, &issue.1)
        } else {
            Amt::zero(Kind::Iou)
        })
    }

    /// `ammAccountHolds` for an LP token: zero when frozen or deep frozen.
    fn lp_holds(&self, account: &[u8; 20], issue: &Issue) -> Res<Amt> {
        let Some(line) = self.entry(&line_key(account, &issue.1, &issue.0))? else {
            return Ok(Amt::zero(Kind::Iou));
        };
        if self.frozen(account, issue)? || self.deep_frozen(account, issue)? {
            return Ok(Amt::zero(Kind::Iou));
        }
        Ok(self.line_balance(&line, account, &issue.1))
    }

    /// `transferRate`.
    fn transfer_rate(&self, issuer: &[u8; 20]) -> Res<u32> {
        Ok(self
            .account(issuer)?
            .and_then(|r| r.get("TransferRate").and_then(Value::as_u64))
            .map_or(PARITY_RATE, |r| r as u32))
    }
}

/// A rate as an amount: `detail::asAmount`.
fn rate_amount(rate: u32) -> Num<Amt> {
    Amt::new(Kind::Iou, false, u128::from(rate), -9)
}

/// `amountFromQuality(getQuality(dir))`.
fn quality_amount(dir: &[u8; 32]) -> Num<Amt> {
    let q = u64::from_be_bytes(dir[24..].try_into().unwrap_or_default());
    if q == 0 {
        return Ok(Amt::zero(Kind::Iou));
    }
    let m = q & ((1 << 56) - 1);
    let e = (q >> 56) as i32 - 100;
    Amt::new(Kind::Iou, false, u128::from(m), e)
}

fn kind_of(issue: &Issue) -> Kind {
    if issue.0 == [0; 20] {
        Kind::Xrp
    } else {
        Kind::Iou
    }
}

/// The book: what the taker pays (`in`) and gets (`out`), and its domain.
struct Book {
    pays: Issue,
    gets: Issue,
    domain: Option<[u8; 32]>,
}

/// `parseBook` with the checks of BookOffersHandler's spec before it, in
/// the same order and with the same errors.
fn parse_book(p: &Map<String, Value>) -> Res<Book> {
    // The spec's own checks: a failed currency or issuer check carries the
    // error the spec names for it, with that error's usual message.
    let mut parsed = Vec::new();
    for (name, cur_err, isr_err) in [
        (
            "taker_gets",
            rpc_err(
                "dstAmtMalformed",
                51,
                "Destination amount/currency/issuer is malformed.",
            ),
            rpc_err("dstIsrMalformed", 53, "Destination issuer is malformed."),
        ),
        (
            "taker_pays",
            rpc_err("srcCurMalformed", 69, "Source currency is malformed."),
            rpc_err("srcIsrMalformed", 70, "Source issuer is malformed."),
        ),
    ] {
        let o = match p.get(name) {
            None => return Err(invalid_params(&format!("Required field '{name}' missing"))),
            Some(Value::Object(o)) => o,
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        let currency = match o.get("currency") {
            None => return Err(invalid_params("Required field 'currency' missing")),
            Some(v) => v
                .as_str()
                .filter(|s| !s.is_empty())
                .and_then(to_currency)
                .ok_or(cur_err)?,
        };
        let issuer = match o.get("issuer") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(to_issuer)
                    .filter(|a| *a != one())
                    .ok_or(isr_err)?,
            ),
        };
        parsed.push((currency, issuer));
    }
    let (gets_cur, gets_isr) = parsed[0];
    let (pays_cur, pays_isr) = parsed[1];
    if let Some(t) = p.get("taker") {
        let ok = t.as_str().and_then(decode_account).is_some();
        if !ok {
            return Err(invalid_params("Invalid field 'taker'."));
        }
    }
    let domain = match p.get("domain") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .and_then(|s| hex::decode(s).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| rpc_err("domainMalformed", 97, "Unable to parse domain."))?,
        ),
    };
    // `parseBook(currencies, issuers, domain)`.
    let pays = (pays_cur, pays_isr.unwrap_or([0; 20]));
    let gets = (gets_cur, gets_isr.unwrap_or([0; 20]));
    let xrp = |c: &[u8; 20]| *c == [0; 20];
    if xrp(&pays.0) && !xrp(&pays.1) {
        return Err(rpc_err(
            "srcIsrMalformed",
            70,
            "Unneeded field 'taker_pays.issuer' for XRP currency specification.",
        ));
    }
    if !xrp(&pays.0) && xrp(&pays.1) {
        return Err(rpc_err(
            "srcIsrMalformed",
            70,
            "Invalid field 'taker_pays.issuer', expected non-XRP issuer.",
        ));
    }
    if xrp(&gets.0) && !xrp(&gets.1) {
        return Err(rpc_err(
            "dstIsrMalformed",
            53,
            "Unneeded field 'taker_gets.issuer' for XRP currency specification.",
        ));
    }
    if !xrp(&gets.0) && xrp(&gets.1) {
        return Err(rpc_err(
            "dstIsrMalformed",
            53,
            "Invalid field 'taker_gets.issuer', expected non-XRP issuer.",
        ));
    }
    if pays == gets {
        return Err(rpc_err("badMarket", 42, "badMarket"));
    }
    Ok(Book { pays, gets, domain })
}

/// `getBookBase`: the book's first quality directory key.
fn book_base(b: &Book) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = vec![&b.pays.0, &b.gets.0, &b.pays.1, &b.gets.1];
    if let Some(d) = &b.domain {
        parts.push(d);
    }
    let mut k = keylet(b'B', &parts);
    k[24..].fill(0);
    k
}

/// An issue given to amm_info: an object with currency (and issuer), as
/// `issueFromJson` reads it; anything else is `issueMalformed`.
fn amm_issue(p: &Map<String, Value>, name: &str) -> Res<Issue> {
    let malformed = || rpc_err("issueMalformed", 93, "Issue is malformed.");
    let Some(v) = p.get(name) else {
        return Ok(NO_ISSUE);
    };
    let o = match v {
        Value::Object(o) => o,
        // Clio validates a string issue, then fails to read it as an object.
        Value::String(_) => return Err(rpc_err("internal", 73, "Internal error.")),
        _ => return Err(malformed()),
    };
    if o.contains_key("mpt_issuance_id") {
        return Err(malformed());
    }
    let currency = o
        .get("currency")
        .and_then(Value::as_str)
        .and_then(to_currency)
        .filter(|c| *c != one() && c[12..15] != *b"XRP")
        .ok_or_else(malformed)?;
    let issuer = o.get("issuer").and_then(Value::as_str);
    if currency == [0; 20] {
        return match issuer {
            None => Ok(XRP),
            Some(_) => Err(malformed()),
        };
    }
    let issuer = issuer
        .and_then(decode_account)
        .filter(|a| *a != one() && *a != [0; 20])
        .ok_or_else(malformed)?;
    Ok((currency, issuer))
}

/// An account given to amm_info: any failure is `actMalformed`.
fn amm_account_field(p: &Map<String, Value>, name: &str) -> Res<Option<[u8; 20]>> {
    match p.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(decode_account)
            .map(Some)
            .ok_or_else(|| rpc_err("actMalformed", 35, "Account malformed.")),
    }
}

impl Engine {
    fn view(&self, seq: u32) -> Res<View<'_>> {
        let (_, reserve, inc) = self.fee_drops(seq)?.unwrap_or((10, 10_000_000, 2_000_000));
        let fix = hex::encode_upper(sha512_half(b"fixFrozenLPTokenTransfer"));
        let lp_freeze_fix = self.enabled_amendments(seq)?.contains(&fix);
        Ok(View {
            engine: self,
            seq,
            reserve: (reserve, inc),
            lp_freeze_fix,
        })
    }

    /// book_offers: the first offers of a book, funded as their owners' balances
    /// allow (Clio's `postProcessOrderBook`).
    pub(crate) fn book_offers(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let book = parse_book(p)?;
        let limit = match p.get("limit") {
            None => BOOK_LIMIT_DEFAULT,
            Some(v) => {
                let n = v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| invalid_params("Invalid parameters."))?;
                n.clamp(BOOK_LIMIT.0, BOOK_LIMIT.1)
            }
        };
        let taker = p
            .get("taker")
            .and_then(Value::as_str)
            .and_then(decode_account)
            .unwrap_or([0; 20]);
        // The walk over book directories reads the hot state, as ledger_data does.
        let seq = self.resolve_state(p)?;
        let (_, h) = self.header(seq)?;

        // `fetchBookOffers`: quality directories in key order, each with its pages.
        let base = book_base(&book);
        let mut end = base;
        end[23] = end[23].wrapping_add(1);
        let mut carry = end[23] == 0;
        for b in end[..23].iter_mut().rev() {
            if !carry {
                break;
            }
            *b = b.wrapping_add(1);
            carry = *b == 0;
        }
        let mut keys: Vec<[u8; 32]> = Vec::new();
        let mut tip = base;
        while keys.len() < limit as usize {
            crate::limits::check_rpc()?;
            let Some(item) = self.state.objects_page(seq, Some(&tip)).next() else {
                break;
            };
            let (root, data) = item.map_err(internal)?;
            if root >= end {
                break;
            }
            tip = root;
            let mut page = (root, data);
            while keys.len() < limit as usize {
                let dir = xrpl_json::ledger_entry(&page.0, &page.1).map_err(internal)?;
                for k in dir
                    .get("Indexes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    keys.push(crate::api::hash256(k, "Indexes")?);
                }
                let next = dir
                    .get("IndexNext")
                    .and_then(Value::as_str)
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                    .unwrap_or(0);
                if next == 0 {
                    break;
                }
                let key = keylet(b'd', &[&root, &next.to_be_bytes()]);
                let data = self
                    .fetch(&key, seq)?
                    .ok_or_else(|| internal("book directory page missing".into()))?;
                page = (key, data);
            }
        }
        keys.truncate(limit as usize);

        let view = self.view(seq)?;
        let gets_kind = kind_of(&book.gets);
        let pays_kind = kind_of(&book.pays);
        let global_freeze =
            view.global_frozen(&book.gets.1)? || view.global_frozen(&book.pays.1)?;
        let rate = view.transfer_rate(&book.gets.1)?;
        let mut balances: HashMap<[u8; 20], Amt> = HashMap::new();
        let mut offers = Vec::new();
        for key in keys {
            let Some(mut offer) = view.entry(&key)? else {
                return Err(internal("book offer missing".into()));
            };
            let r: Num<()> = (|| {
                let dir = offer
                    .get("BookDirectory")
                    .and_then(Value::as_str)
                    .and_then(|s| hex::decode(s).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or("offer without BookDirectory")?;
                let owner = offer
                    .get("Account")
                    .and_then(Value::as_str)
                    .and_then(decode_account)
                    .ok_or("offer without Account")?;
                let (gets, _) = read_amount(offer.get("TakerGets")).ok_or("bad TakerGets")?;
                let (pays, _) = read_amount(offer.get("TakerPays")).ok_or("bad TakerPays")?;
                let mut first = true;
                let funds = if book.gets.1 == owner {
                    gets
                } else if global_freeze {
                    Amt::zero(gets_kind)
                } else if let Some(b) = balances.get(&owner) {
                    first = false;
                    *b
                } else {
                    let f = view
                        .holds(&owner, &book.gets, true)
                        .map_err(|_| "balance not readable")?;
                    if f.is_negative() {
                        Amt::zero(gets_kind)
                    } else {
                        f
                    }
                };
                let dir_rate = quality_amount(&dir)?;
                let mut offer_rate = PARITY_RATE;
                let mut limit = funds;
                if rate != PARITY_RATE && taker != book.gets.1 && book.gets.1 != owner {
                    offer_rate = rate;
                    limit = funds.divide(rate_amount(rate)?, funds.kind())?;
                }
                let funded = if !limit.less(&gets) {
                    gets
                } else {
                    offer.insert("taker_gets_funded".into(), amount_json(&limit, &book.gets));
                    let pays_funded = pays.min(limit.multiply(dir_rate, pays_kind)?);
                    offer.insert(
                        "taker_pays_funded".into(),
                        amount_json(&pays_funded, &book.pays),
                    );
                    limit
                };
                let owner_pays = if offer_rate == PARITY_RATE {
                    funded
                } else {
                    funds.min(funded.multiply(rate_amount(offer_rate)?, funded.kind())?)
                };
                balances.insert(owner, funds.sub(owner_pays)?);
                if first {
                    offer.insert("owner_funds".into(), json!(funds.text()));
                }
                offer.insert("quality".into(), json!(dir_rate.text()));
                Ok(())
            })();
            // As in Clio, an offer that cannot be computed is left out.
            if r.is_ok() {
                offers.push(Value::Object(offer));
            }
        }
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        // Clio leaves `validated` out of this answer.
        m.insert("offers".into(), Value::Array(offers));
        Ok(m)
    }

    /// amm_info: an AMM's pool, LP tokens, auction and vote slots, by its
    /// assets or its account.
    pub(crate) fn amm_info(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let issue1 = amm_issue(p, "asset")?;
        let issue2 = amm_issue(p, "asset2")?;
        let amm_account = amm_account_field(p, "amm_account")?;
        let account = amm_account_field(p, "account")?;
        let invalid = if amm_account.is_some() {
            issue1 != NO_ISSUE || issue2 != NO_ISSUE
        } else {
            issue1 == NO_ISSUE || issue2 == NO_ISSUE
        };
        if invalid {
            return Err(invalid_params("Invalid parameters."));
        }
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        let view = self.view(seq)?;
        let not_found = || rpc_err("actNotFound", 19, "Account not found.");
        if let Some(a) = &account
            && view.account(a)?.is_none()
        {
            return Err(not_found());
        }
        let amm_key = match &amm_account {
            Some(a) => {
                let root = view
                    .account(a)?
                    .ok_or_else(|| rpc_err("actMalformed", 35, "Account malformed."))?;
                let id = root.get("AMMID").ok_or_else(not_found)?;
                crate::api::hash256(id, "AMMID")?
            }
            None => amm_key(&issue1, &issue2),
        };
        let amm = view.entry(&amm_key)?.ok_or_else(not_found)?;
        let pool = amm
            .get("Account")
            .and_then(Value::as_str)
            .and_then(decode_account)
            .ok_or_else(|| internal("AMM without Account".into()))?;
        if view.account(&pool)?.is_none() {
            return Err(not_found());
        }
        let asset = read_issue(amm.get("Asset")).ok_or_else(|| internal("AMM Asset".into()))?;
        let asset2 = read_issue(amm.get("Asset2")).ok_or_else(|| internal("AMM Asset2".into()))?;
        let (issue1, issue2) = if issue1 == NO_ISSUE && issue2 == NO_ISSUE {
            (asset, asset2)
        } else {
            (issue1, issue2)
        };
        let amount1 = view.holds(&pool, &issue1, false)?;
        let amount2 = view.holds(&pool, &issue2, false)?;
        let lp_token = match &account {
            Some(a) => {
                let issue = (lp_currency(&asset, &asset2), pool);
                amount_json(&view.lp_holds(a, &issue)?, &issue)
            }
            None => amm.get("LPTokenBalance").cloned().unwrap_or(Value::Null),
        };
        let mut o = Map::new();
        o.insert("lp_token".into(), lp_token);
        o.insert("amount".into(), amount_json(&amount1, &issue1));
        o.insert("amount2".into(), amount_json(&amount2, &issue2));
        o.insert("account".into(), json!(xrpl_json::account(&pool)));
        o.insert("trading_fee".into(), json!(u32_field(&amm, "TradingFee")));
        if let Some(slot) = amm.get("AuctionSlot").and_then(Value::as_object)
            && let Some(holder) = slot.get("Account")
        {
            let expiration = u32_field(slot, "Expiration");
            let now = u64::from(h.parent_close_time);
            let interval = expiration
                .checked_sub(AUCTION_SECS)
                .filter(|start| now >= *start && now - start < AUCTION_SECS)
                .map_or(AUCTION_INTERVALS, |start| {
                    (now - start) / (AUCTION_SECS / AUCTION_INTERVALS)
                });
            let mut a = Map::new();
            a.insert("time_interval".into(), json!(interval));
            a.insert(
                "price".into(),
                slot.get("Price").cloned().unwrap_or(Value::Null),
            );
            a.insert(
                "discounted_fee".into(),
                json!(u32_field(slot, "DiscountedFee")),
            );
            a.insert("account".into(), holder.clone());
            let iso = time_iso(expiration as u32);
            a.insert(
                "expiration".into(),
                json!(format!("{}+0000", iso.trim_end_matches('Z'))),
            );
            if let Some(auth) = slot.get("AuthAccounts").and_then(Value::as_array) {
                let list: Vec<Value> = auth
                    .iter()
                    .filter_map(|e| e.get("AuthAccount")?.get("Account").cloned())
                    .map(|a| json!({"account": a}))
                    .collect();
                a.insert("auth_accounts".into(), Value::Array(list));
            }
            o.insert("auction_slot".into(), Value::Object(a));
        }
        let votes: Vec<Value> = amm
            .get("VoteSlots")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| e.get("VoteEntry")?.as_object())
            .map(|v| {
                json!({
                    "account": v.get("Account").cloned().unwrap_or(Value::Null),
                    "trading_fee": u32_field(v, "TradingFee"),
                    "vote_weight": u32_field(v, "VoteWeight"),
                })
            })
            .collect();
        if !votes.is_empty() {
            o.insert("vote_slots".into(), Value::Array(votes));
        }
        // As in Clio: the flag follows the AMM's own asset order, the amount
        // the order asked for.
        if amount1.kind() == Kind::Iou {
            o.insert("asset_frozen".into(), json!(view.frozen(&pool, &asset)?));
        }
        if amount2.kind() == Kind::Iou {
            o.insert("asset2_frozen".into(), json!(view.frozen(&pool, &asset2)?));
        }
        let mut m = Map::new();
        m.insert("amm".into(), Value::Object(o));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("validated".into(), json!(true));
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn currencies_read_like_xrpld() {
        assert_eq!(to_currency(""), Some([0; 20]));
        assert_eq!(to_currency("XRP"), Some([0; 20]));
        assert_eq!(to_currency("US~"), None);
        let usd = to_currency("USD").unwrap();
        assert_eq!(&usd[12..15], b"USD");
        assert_eq!(to_currency("0158415500000000C1F76FF6ECB0BAC600000000"), {
            let mut c = [0u8; 20];
            hex::decode_to_slice("0158415500000000C1F76FF6ECB0BAC600000000", &mut c).unwrap();
            Some(c)
        });
        assert_eq!(to_currency("USDX"), None);
    }

    #[test]
    fn lp_token_currency_matches_the_ledger() {
        // Devnet AMM rQ3FuVHKTYUx5j2eDG5qXGzZNDrURshzHe: XRP and USD.
        let usd = (
            to_currency("USD").unwrap(),
            decode_account("r3geHzbQbRzKecvjp4PwoUpgHiJBxvoYZc").unwrap(),
        );
        assert_eq!(
            hex::encode_upper(lp_currency(&usd, &XRP)),
            "03930D02208264E2E40EC1B0C09E4DB96EE197B1"
        );
    }

    #[test]
    fn qualities_read_as_amounts() {
        let mut dir = [0u8; 32];
        // 1.5: mantissa 15e14, exponent -15 (stored + 100).
        let q: u64 = (85u64 << 56) | 1_500_000_000_000_000;
        dir[24..].copy_from_slice(&q.to_be_bytes());
        assert_eq!(quality_amount(&dir).unwrap().text(), "1.5");
        assert_eq!(rate_amount(1_002_000_000).unwrap().text(), "1.002");
    }
}
