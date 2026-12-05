//! xrpld's `Number` and the `STAmount` arithmetic built on it, digit for
//! digit, for the answers that compute amounts: book_offers (funded amounts)
//! and get_aggregate_price (means, medians, deviations).
//!
//! This follows libxrpl 3.3.0, the one Clio 2.8 is built with, as an RPC
//! server runs it: the large mantissa range (`Large330`: 19 digits, an i64
//! for the external view) and rounding to nearest. `Guard` keeps the dropped
//! digits that decide the rounding, as xrpld's does; `cusp` tells the
//! `Large330` rules (exact results, the `[kMaxRep, kMaxRepUp)` band) from the
//! legacy ones that `normalizeToRange` uses when it brings a value back to the
//! 16 digits of an issued amount.

/// Numbers here fail only by overflow, as xrpld throws.
pub(crate) type Num<T> = Result<T, &'static str>;

const MIN_M: u128 = 1_000_000_000_000_000_000;
const MAX_M: u128 = 9_999_999_999_999_999_999;
const MAX_REP: u128 = i64::MAX as u128;
const MAX_REP_UP: u128 = 9_223_372_036_854_775_810;
const MIN_EXP: i32 = -32768;
const MAX_EXP: i32 = 32768;
const UPPER: u128 = MIN_M * 1000;

/// Issued amounts: 16 digits, exponents -96..=80 (`STAmount::kMinValue` and the rest).
const IOU_MIN: u128 = 1_000_000_000_000_000;
const IOU_MAX: u128 = 9_999_999_999_999_999;
const IOU_MIN_EXP: i32 = -96;
const IOU_MAX_EXP: i32 = 80;
/// `STAmount::kMaxNativeN`: 10^17 drops.
const MAX_DROPS: u64 = 100_000_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Round {
    Exact,
    Down,
    Even,
    Up,
}

/// `Number::Guard` for rounding to nearest.
struct Guard {
    digits: u64,
    xbit: bool,
    min: u128,
    max: u128,
    cusp: bool,
}

impl Guard {
    fn new(min: u128, max: u128, cusp: bool) -> Guard {
        Guard {
            digits: 0,
            xbit: false,
            min,
            max,
            cusp,
        }
    }

    fn large() -> Guard {
        Guard::new(MIN_M, MAX_M, true)
    }

    fn push(&mut self, d: u128) {
        self.xbit = self.xbit || (self.digits & 0xF) != 0;
        self.digits >>= 4;
        self.digits |= ((d as u64) & 0xF) << 60;
    }

    fn pop(&mut self) -> u128 {
        let d = (self.digits >> 60) as u128;
        self.digits <<= 4;
        d
    }

    fn empty(&self) -> bool {
        self.digits == 0 && !self.xbit
    }

    fn drop_digit(&mut self, m: &mut u128, e: &mut i32) {
        self.push(*m % 10);
        *m /= 10;
        *e += 1;
    }

    fn round(&self) -> Round {
        if self.cusp && self.empty() {
            return Round::Exact;
        }
        const HALF: u64 = 0x5000_0000_0000_0000;
        if self.digits > HALF {
            Round::Up
        } else if self.digits < HALF {
            Round::Down
        } else if self.xbit {
            Round::Up
        } else {
            Round::Even
        }
    }

    /// `pushOverflow`: a mantissa in `[kMaxRep, kMaxRepUp)` rounds in two steps.
    fn push_overflow(&mut self, mut m: u128) {
        if self.cusp && (MAX_REP..MAX_REP_UP).contains(&m) {
            if m % 10 < 9 {
                let r = self.round();
                if r == Round::Up || (r == Round::Even && m == MAX_REP + 1) {
                    m += 1;
                }
            }
            let digit = (m - MAX_REP) * 10 / (MAX_REP_UP - MAX_REP);
            self.push(digit);
        }
    }

    fn bring_into_range(&self, neg: &mut bool, m: &mut u128, e: &mut i32) {
        if *m < self.min && (!self.cusp || *m != 0) {
            *m *= 10;
            *e -= 1;
        }
        if *e < MIN_EXP || (self.cusp && *m == 0) {
            (*neg, *m, *e) = (false, 0, i32::MIN);
        }
    }

    fn round_up(&mut self, neg: &mut bool, m: &mut u128, e: &mut i32) -> Num<()> {
        self.push_overflow(*m);
        let r = self.round();
        if r == Round::Up || (r == Round::Even && *m % 2 == 1) {
            if self.cusp {
                if *m < self.max && *m < MAX_REP {
                    *m += 1;
                } else if *m > MAX_REP && *m < MAX_REP_UP {
                    *m = MAX_REP_UP;
                } else {
                    self.drop_digit(m, e);
                    return self.round_up(neg, m, e);
                }
            } else {
                *m += 1;
                if *m > self.max || *m > MAX_REP {
                    *m /= 10;
                    *e += 1;
                }
            }
        } else if self.cusp && *m > MAX_REP && *m < MAX_REP_UP {
            *m = MAX_REP;
        }
        self.bring_into_range(neg, m, e);
        if *e > MAX_EXP {
            return Err("Number overflow");
        }
        Ok(())
    }

    fn round_down(&self, neg: &mut bool, m: &mut u128, e: &mut i32) {
        let r = self.round();
        if self.cusp {
            if r != Round::Exact {
                *m = m.wrapping_sub(1);
            }
        } else if r == Round::Up || (r == Round::Even && *m % 2 == 1) {
            *m -= 1;
            if *m < self.min {
                *m *= 10;
                *e -= 1;
            }
        }
        self.bring_into_range(neg, m, e);
    }
}

/// `doNormalize`.
fn normalize(
    neg: bool,
    m: u128,
    e: i32,
    min: u128,
    max: u128,
    cusp: bool,
    dropped: bool,
) -> Num<(bool, u128, i32)> {
    if m == 0 {
        return Ok((false, 0, i32::MIN));
    }
    let (mut neg, mut m, mut e) = (neg, m, e);
    while m < min && e > MIN_EXP {
        m *= 10;
        e -= 1;
    }
    let mut g = Guard::new(min, max, cusp);
    g.xbit = dropped;
    while m > max {
        if e >= MAX_EXP {
            return Err("Number overflow");
        }
        g.drop_digit(&mut m, &mut e);
    }
    if e < MIN_EXP || m < min {
        return Ok((false, 0, i32::MIN));
    }
    let limit = if cusp { MAX_REP_UP } else { MAX_REP };
    if m > limit {
        if e >= MAX_EXP {
            return Err("Number overflow");
        }
        g.drop_digit(&mut m, &mut e);
    }
    g.round_up(&mut neg, &mut m, &mut e)?;
    Ok((neg, m, e))
}

/// xrpld's `Number`: sign, mantissa in `[10^18, 10^19)` (a mantissa above
/// i64::MAX is held times ten), exponent. Zero has the lowest exponent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Number {
    neg: bool,
    m: u128,
    e: i32,
}

pub(crate) const ZERO: Number = Number {
    neg: false,
    m: 0,
    e: i32::MIN,
};

impl Number {
    /// `Number{mantissa, exponent}`: normalized.
    pub(crate) fn new(neg: bool, m: u128, e: i32) -> Num<Number> {
        let (neg, m, e) = normalize(neg, m, e, MIN_M, MAX_M, true, false)?;
        Ok(Number { neg, m, e })
    }

    pub(crate) fn int(v: i64) -> Number {
        Number::new(v < 0, u128::from(v.unsigned_abs()), 0).unwrap_or(ZERO)
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.m == 0
    }

    fn neg(self) -> Number {
        if self.m == 0 {
            return ZERO;
        }
        Number {
            neg: !self.neg,
            ..self
        }
    }

    /// The external view: `mantissa()` and `exponent()`.
    fn external(&self) -> (u128, i32) {
        if self.m > MAX_REP {
            (self.m / 10, self.e + 1)
        } else {
            (self.m, self.e)
        }
    }

    pub(crate) fn add(self, y: Number) -> Num<Number> {
        if y.is_zero() {
            return Ok(self);
        }
        if self.is_zero() {
            return Ok(y);
        }
        if self == y.neg() {
            return Ok(ZERO);
        }
        let (mut xn, mut xm, mut xe) = (self.neg, self.m, self.e);
        let (yn, mut ym, mut ye) = (y.neg, y.m, y.e);
        let mut g = Guard::large();
        let mut negative_guard = false;
        let adjust = |g: &mut Guard, em: &mut u128, ee: &mut i32, sm: &mut u128, se: &mut i32| {
            while *se < *ee && (*sm).is_multiple_of(10) {
                g.drop_digit(sm, se);
            }
            while *se < *ee && *ee > MIN_EXP && *em < UPPER {
                *em *= 10;
                *ee -= 1;
            }
            while *se < *ee {
                g.drop_digit(sm, se);
            }
        };
        if xe < ye {
            negative_guard = xn;
            adjust(&mut g, &mut ym, &mut ye, &mut xm, &mut xe);
        } else if xe > ye {
            negative_guard = yn;
            adjust(&mut g, &mut xm, &mut xe, &mut ym, &mut ye);
        } else if (xm < ym && xn) || (ym < xm && yn) {
            negative_guard = true;
        }
        // The guard's sign only matters to directed rounding; kept for clarity.
        let _ = negative_guard;
        if xn == yn {
            xm += ym;
        } else {
            if xm > ym {
                xm -= ym;
            } else {
                xm = ym.wrapping_sub(xm);
                xe = ye;
                xn = yn;
            }
            while xm < UPPER && !g.empty() {
                xm = xm.wrapping_mul(10).wrapping_sub(g.pop());
                xe -= 1;
            }
            g.round_down(&mut xn, &mut xm, &mut xe);
        }
        let (neg, m, e) = normalize(xn, xm, xe, MIN_M, MAX_M, true, !g.empty())?;
        Ok(Number { neg, m, e })
    }

    #[cfg(test)]
    pub(crate) fn sub(self, y: Number) -> Num<Number> {
        self.add(y.neg())
    }

    pub(crate) fn mul(self, y: Number) -> Num<Number> {
        if self.is_zero() {
            return Ok(self);
        }
        if y.is_zero() {
            return Ok(y);
        }
        let mut zm = self.m * y.m;
        let mut ze = self.e + y.e;
        let mut zn = self.neg != y.neg;
        let mut g = Guard::large();
        while zm > MAX_M || zm > MAX_REP_UP {
            g.drop_digit(&mut zm, &mut ze);
        }
        g.round_up(&mut zn, &mut zm, &mut ze)?;
        let (neg, m, e) = normalize(zn, zm, ze, MIN_M, MAX_M, true, false)?;
        Ok(Number { neg, m, e })
    }

    pub(crate) fn div(self, y: Number) -> Num<Number> {
        if y.is_zero() {
            return Err("Number: divide by 0");
        }
        if self.is_zero() {
            return Ok(self);
        }
        const F: u128 = 100_000_000_000_000_000;
        const CORRECTION: u128 = 100_000;
        let numerator = self.m * F;
        let mut zm = numerator / y.m;
        let mut ze = self.e - y.e - 17;
        let mut dropped = false;
        let remainder = numerator % y.m;
        if remainder != 0 {
            let partial = remainder * CORRECTION;
            let correction = partial / y.m;
            if correction != 0 {
                zm = zm * CORRECTION + correction;
                ze -= 5;
            }
            dropped = !partial.is_multiple_of(y.m);
        }
        let (neg, m, e) = normalize(self.neg != y.neg, zm, ze, MIN_M, MAX_M, true, dropped)?;
        Ok(Number { neg, m, e })
    }

    /// `operator rep()`: the nearest integer, ties to even.
    pub(crate) fn to_i64(self) -> Num<i64> {
        let (m, mut e) = self.external();
        if m == 0 {
            return Ok(0);
        }
        let mut g = Guard::large();
        let mut drops = m;
        while e < 0 {
            g.drop_digit(&mut drops, &mut e);
        }
        while e > 0 {
            if drops > MAX_REP / 10 {
                return Err("Number::operator rep() overflow");
            }
            drops *= 10;
            e -= 1;
        }
        let r = g.round();
        if r == Round::Up || (r == Round::Even && drops % 2 == 1) {
            if drops >= MAX_REP {
                return Err("Number::operator rep() rounding overflow");
            }
            drops += 1;
        }
        let v = drops as i64;
        Ok(if self.neg { -v } else { v })
    }

    /// `normalizeToRange` into 16 digits, the legacy rounding.
    fn to_16(self) -> Num<(bool, u128, i32)> {
        normalize(self.neg, self.m, self.e, IOU_MIN, IOU_MAX, false, false)
    }

    /// Copy with the exponent moved (`shiftExponent`).
    fn shift(self, delta: i32) -> Num<Number> {
        let e = self.e + delta;
        if e >= MAX_EXP {
            return Err("Number::shiftExponent");
        }
        if e < MIN_EXP {
            return Ok(ZERO);
        }
        Ok(Number { e, ..self })
    }

    /// `root2`: the square root by Newton-Raphson from xrpld's starting guess.
    pub(crate) fn sqrt(self) -> Num<Number> {
        let one = Number {
            neg: false,
            m: MIN_M,
            e: -18,
        };
        if self == one || self.is_zero() {
            return Ok(self);
        }
        if self.neg {
            return Err("Number::root nan");
        }
        let mut e = self.e + 18 + 1;
        if e % 2 != 0 {
            e += 1;
        }
        let f = self.shift(-e)?;
        let mut r = Number::int(-60)
            .mul(f)?
            .add(Number::int(144))?
            .mul(f)?
            .add(Number::int(18))?
            .div(Number::int(105))?;
        let (mut rm1, mut rm2);
        rm1 = ZERO;
        loop {
            rm2 = rm1;
            rm1 = r;
            r = r.add(f.div(r)?)?.div(Number::int(2))?;
            if r == rm1 || r == rm2 {
                break;
            }
        }
        r.shift(e / 2)
    }

    /// `to_string(Number)`.
    pub(crate) fn text(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        crate::xrpl_json::number_text(self.neg, self.m, self.e, 18)
    }
}

/// An amount as `STAmount` holds it: drops, or an issued amount (16 digits).
/// The currency and issuer go alongside where they matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Amt {
    Drops(i64),
    Iou { neg: bool, m: u64, e: i32 },
}

pub(crate) const IOU_ZERO: Amt = Amt::Iou {
    neg: false,
    m: 0,
    e: -100,
};

/// The two kinds of asset an amount can be in, for results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Xrp,
    Iou,
}

impl Amt {
    pub(crate) fn kind(&self) -> Kind {
        match self {
            Amt::Drops(_) => Kind::Xrp,
            Amt::Iou { .. } => Kind::Iou,
        }
    }

    pub(crate) fn zero(kind: Kind) -> Amt {
        match kind {
            Kind::Xrp => Amt::Drops(0),
            Kind::Iou => IOU_ZERO,
        }
    }

    /// `STAmount(asset, mantissa, exponent, negative)`: canonicalized.
    pub(crate) fn new(kind: Kind, neg: bool, m: u128, e: i32) -> Num<Amt> {
        match kind {
            Kind::Xrp => {
                if m == 0 || e <= -20 {
                    return Ok(Amt::Drops(0));
                }
                if e > 17 {
                    return Err("Native currency amount out of range");
                }
                let v = Number { neg, m, e }.to_i64()?;
                if v.unsigned_abs() > MAX_DROPS {
                    return Err("Native currency amount out of range");
                }
                Ok(Amt::Drops(v))
            }
            // `iou()`: an IOUAmount through `Number`. Mantissas here stay
            // below 2^63, so the cast to i64 in xrpld changes nothing.
            Kind::Iou => Amt::from_number(Kind::Iou, Number::new(neg, m, e)?),
        }
    }

    /// `STAmount{asset, Number}` (`fromNumber`).
    pub(crate) fn from_number(kind: Kind, n: Number) -> Num<Amt> {
        match kind {
            Kind::Xrp => {
                let v = Number { neg: false, ..n }.to_i64()?;
                Amt::new(Kind::Xrp, n.neg, u128::from(v.unsigned_abs()), 0)
            }
            Kind::Iou => {
                let (neg, m, e) = n.to_16()?;
                if m == 0 {
                    return Ok(IOU_ZERO);
                }
                if e > IOU_MAX_EXP {
                    return Err("value overflow");
                }
                if e < IOU_MIN_EXP {
                    return Ok(IOU_ZERO);
                }
                Ok(Amt::Iou {
                    neg,
                    m: m as u64,
                    e,
                })
            }
        }
    }

    pub(crate) fn number(&self) -> Num<Number> {
        match *self {
            Amt::Drops(d) => Ok(Number::int(d)),
            Amt::Iou { neg, m, e } => Number::new(neg, u128::from(m), e),
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        match *self {
            Amt::Drops(d) => d == 0,
            Amt::Iou { m, .. } => m == 0,
        }
    }

    pub(crate) fn is_negative(&self) -> bool {
        match *self {
            Amt::Drops(d) => d < 0,
            Amt::Iou { neg, m, .. } => neg && m != 0,
        }
    }

    pub(crate) fn neg(self) -> Amt {
        match self {
            Amt::Drops(d) => Amt::Drops(-d),
            Amt::Iou { neg, m, e } if m != 0 => Amt::Iou { neg: !neg, m, e },
            z => z,
        }
    }

    /// Mantissa, exponent and sign as `STAmount` reports them.
    fn parts(&self) -> (u64, i32, bool) {
        match *self {
            Amt::Drops(d) => (d.unsigned_abs(), 0, d < 0),
            Amt::Iou { neg, m, e } => (m, e, neg && m != 0),
        }
    }

    /// `operator+`.
    pub(crate) fn add(self, o: Amt) -> Num<Amt> {
        if o.is_zero() {
            return Ok(self);
        }
        if self.is_zero() {
            return match self.kind() {
                Kind::Xrp => Ok(o),
                Kind::Iou => {
                    let (m, e, neg) = o.parts();
                    Amt::new(Kind::Iou, neg, u128::from(m), e)
                }
            };
        }
        match (self, o) {
            (Amt::Drops(a), Amt::Drops(b)) => a
                .checked_add(b)
                .map(Amt::Drops)
                .ok_or("Native currency amount out of range"),
            (Amt::Iou { .. }, Amt::Iou { .. }) => {
                Amt::from_number(Kind::Iou, self.number()?.add(o.number()?)?)
            }
            _ => Err("Can't add amounts that are't comparable!"),
        }
    }

    pub(crate) fn sub(self, o: Amt) -> Num<Amt> {
        self.add(o.neg())
    }

    /// `operator<`.
    pub(crate) fn less(&self, o: &Amt) -> bool {
        let (lm, le, ln) = self.parts();
        let (rm, re, rn) = o.parts();
        if ln != rn {
            return ln;
        }
        if lm == 0 {
            return !rn && rm != 0;
        }
        if rm == 0 {
            return false;
        }
        if le != re {
            return (le < re) != ln;
        }
        if lm != rm {
            return (lm < rm) != ln;
        }
        false
    }

    pub(crate) fn min(self, o: Amt) -> Amt {
        if o.less(&self) { o } else { self }
    }

    /// `divide(num, den, asset)`: the legacy quotient, 17 digits and a rounding 5.
    pub(crate) fn divide(self, den: Amt, kind: Kind) -> Num<Amt> {
        if den.is_zero() {
            return Err("division by zero");
        }
        if self.is_zero() {
            return Ok(Amt::zero(kind));
        }
        let (mut nv, mut ne, nneg) = self.parts();
        let (mut dv, mut de, dneg) = den.parts();
        if let Amt::Drops(_) = self {
            while u128::from(nv) < IOU_MIN {
                nv *= 10;
                ne -= 1;
            }
        }
        if let Amt::Drops(_) = den {
            while u128::from(dv) < IOU_MIN {
                dv *= 10;
                de -= 1;
            }
        }
        let q = u128::from(nv) * 100_000_000_000_000_000 / u128::from(dv);
        if q > u128::from(u64::MAX) {
            return Err("overflow in divide");
        }
        Amt::new(kind, nneg != dneg, q + 5, ne - de - 17)
    }

    /// `multiply(v1, v2, asset)`.
    pub(crate) fn multiply(self, o: Amt, kind: Kind) -> Num<Amt> {
        if self.is_zero() || o.is_zero() {
            return Ok(Amt::zero(kind));
        }
        if let (Amt::Drops(a), Amt::Drops(b), Kind::Xrp) = (self, o, kind) {
            let (lo, hi) = (
                a.unsigned_abs().min(b.unsigned_abs()),
                a.unsigned_abs().max(b.unsigned_abs()),
            );
            if lo > 3_000_000_000 || (hi >> 32) * lo > 2_095_475_792 {
                return Err("Native value overflow");
            }
            return Ok(Amt::Drops((lo * hi) as i64));
        }
        Amt::from_number(kind, self.number()?.mul(o.number()?)?)
    }

    /// `getText()`.
    pub(crate) fn text(&self) -> String {
        match *self {
            Amt::Drops(d) => d.to_string(),
            Amt::Iou { neg, m, e } => crate::xrpl_json::iou_text(neg && m != 0, m, e),
        }
    }

    /// An issued amount from its text, as `STAmount::getText` wrote it.
    pub(crate) fn parse_iou(s: &str) -> Option<Amt> {
        let x = crate::bookchanges::parse_iou(s)?;
        Some(if x.m == 0 {
            IOU_ZERO
        } else {
            Amt::Iou {
                neg: x.neg,
                m: x.m,
                e: x.e,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(m: i64, e: i32) -> Number {
        Number::new(m < 0, u128::from(m.unsigned_abs()), e).unwrap()
    }

    fn iou(s: &str) -> Amt {
        Amt::parse_iou(s).unwrap()
    }

    /// Answers the lines of `NUMBER_VECTORS` the way the xrpld 3.3.0 oracle
    /// does (one operation per line) and writes them to `NUMBER_ANSWERS`.
    #[test]
    #[ignore]
    fn answers_number_vectors() {
        let (Ok(input), Ok(output)) = (
            std::env::var("NUMBER_VECTORS"),
            std::env::var("NUMBER_ANSWERS"),
        ) else {
            return;
        };
        let num = |m: &str, e: &str| -> Num<Number> {
            let m: i64 = m.parse().unwrap();
            Number::new(m < 0, u128::from(m.unsigned_abs()), e.parse().unwrap())
        };
        let mut out = String::new();
        for line in std::fs::read_to_string(input).unwrap().lines() {
            let w: Vec<&str> = line.split_whitespace().collect();
            let r: Num<String> = num(w[1], w[2]).and_then(|x| match w[0] {
                "new" => Ok(x.text()),
                "sqrt" => x.sqrt().map(|z| z.text()),
                "i64" => x.to_i64().map(|v| v.to_string()),
                "r16" => x.to_16().map(|(neg, m, e)| {
                    if m == 0 {
                        "0".into()
                    } else {
                        format!("{}{m} {e}", if neg { "-" } else { "" })
                    }
                }),
                op => {
                    let y = num(w[3], w[4])?;
                    let z = match op {
                        "add" => x.add(y),
                        "sub" => x.sub(y),
                        "mul" => x.mul(y),
                        _ => x.div(y),
                    }?;
                    Ok(z.text())
                }
            });
            out.push_str(&r.unwrap_or_else(|_| "!throw".into()));
            out.push('\n');
        }
        std::fs::write(output, out).unwrap();
    }

    #[test]
    fn numbers_print_like_xrpld() {
        assert_eq!(n(1, 0).text(), "1");
        assert_eq!(n(-25, -1).text(), "-2.5");
        assert_eq!(n(i64::MAX, 0).text(), "9223372036854775807");
        assert_eq!(n(1, -30).text(), "1e-30");
        assert_eq!(ZERO.text(), "0");
    }

    #[test]
    fn arithmetic_rounds_to_nearest() {
        assert_eq!(
            n(1, 0).div(n(3, 0)).unwrap().text(),
            "0.3333333333333333333"
        );
        assert_eq!(
            n(2, 0).div(n(3, 0)).unwrap().text(),
            "0.6666666666666666667"
        );
        assert_eq!(n(1, 0).add(n(-1, 0)).unwrap(), ZERO);
        assert_eq!(
            n(2, 0).sub(n(1, -18)).unwrap().text(),
            "1.999999999999999999"
        );
        // Above i64::MAX a mantissa keeps 18 digits only.
        assert_eq!(n(10, 0).sub(n(1, -18)).unwrap().text(), "10");
        assert_eq!(n(3, 0).mul(n(7, -1)).unwrap().text(), "2.1");
        assert_eq!(n(4, 0).sqrt().unwrap().text(), "2");
        assert_eq!(n(2, 0).sqrt().unwrap().text(), "1.414213562373095049");
    }

    #[test]
    fn integers_round_half_to_even() {
        assert_eq!(n(25, -1).to_i64().unwrap(), 2);
        assert_eq!(n(35, -1).to_i64().unwrap(), 4);
        assert_eq!(n(-26, -1).to_i64().unwrap(), -3);
    }

    #[test]
    fn issued_amounts_keep_sixteen_digits() {
        let a = iou("1").add(iou("0.0000000000000001")).unwrap();
        assert_eq!(a.text(), "1");
        // The 17-digit quotient plus 5 rounds to nearest on the way to 16.
        let a = iou("1").divide(iou("3"), Kind::Iou).unwrap();
        assert_eq!(a.text(), "0.3333333333333334");
        // From xrpld 3.4.1 book_changes on mainnet ledger 107998249.
        let a = Amt::Drops(-100)
            .divide(iou("-0.044229388832"), Kind::Iou)
            .unwrap();
        assert_eq!(a.text(), "2260.940126933202");
        let a = Amt::Drops(-712_300_000)
            .divide(iou("-892.44067"), Kind::Iou)
            .unwrap();
        assert_eq!(a.text(), "798148.2959533882");
        let a = iou("2").divide(Amt::Drops(3), Kind::Iou).unwrap();
        assert_eq!(a.text(), "0.6666666666666667");
        assert!(iou("-1").less(&IOU_ZERO) && IOU_ZERO.less(&iou("0.5")));
        assert_eq!(
            iou("2").multiply(iou("1.5"), Kind::Xrp).unwrap(),
            Amt::Drops(3)
        );
        assert_eq!(
            iou("2.5").multiply(iou("1"), Kind::Xrp).unwrap(),
            Amt::Drops(2)
        );
    }
}
