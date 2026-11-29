//! Checks `ledger_entry` (and `proof_entry`) params the way Clio 2.8 does
//! before it builds a key: its `RpcSpec` for the handler, field by field in
//! a fixed order, each with its chain of validators, and the first failure
//! is the answer. A field that is absent passes every check except
//! `Required`. The selector code (crate::selector) runs after this and only
//! has to handle what the spec cannot see.
//!
//! Source: `src/rpc/handlers/LedgerEntry.hpp` and `src/rpc/common/Validators.*`
//! of Clio 2.8.0.

use serde_json::{Map, Value};

use crate::api::{RpcError, currency_code, decode_account, invalid_params, rpc_err};

/// Longest `credential_type`, in bytes, and most credentials in a list.
const MAX_CREDENTIAL_TYPE: usize = 64;
const MAX_CREDENTIALS: usize = 8;

#[derive(Clone, Copy)]
enum Ty {
    Str,
    Obj,
    U32,
}

fn is(t: Ty, v: &Value) -> bool {
    match t {
        Ty::Str => v.is_string(),
        Ty::Obj => v.is_object(),
        // Any non-negative integer; Clio clamps a larger one to u32::MAX.
        Ty::U32 => v.is_u64(),
    }
}

/// What a custom error replaces a failure with.
#[derive(Clone, Copy)]
enum Code {
    Request,
    Owner,
    Address,
    DocumentId,
}

fn code_error(c: Code) -> RpcError {
    match c {
        Code::Request => rpc_err("malformedRequest", 5001, "Malformed request."),
        Code::Owner => rpc_err("malformedOwner", 5002, "Malformed owner."),
        Code::Address => rpc_err("malformedAddress", 5003, "Malformed address."),
        Code::DocumentId => rpc_err("malformedDocumentID", 5007, "Malformed oracle_document_id."),
    }
}

enum Check {
    Required,
    Type(&'static [Ty]),
    Account,
    Hex(usize),
    Currency,
    Issue,
    CredentialType,
    Credentials,
    TrustLineAccounts,
    /// A u32, or a string holding one (`oracle_document_id`).
    NumberOrNumeric,
    Custom(Box<Check>, Code),
    IfType(Ty, Vec<Check>),
    Section(Vec<(&'static str, Vec<Check>)>),
}

use Check::*;

fn custom(c: Check, code: Code) -> Check {
    Custom(Box::new(c), code)
}

fn verify(c: &Check, o: &Map<String, Value>, key: &str) -> Result<(), RpcError> {
    let Some(v) = o.get(key) else {
        return match c {
            Required => Err(invalid_params(&format!("Required field '{key}' missing"))),
            Custom(inner, code) => verify(inner, o, key).map_err(|_| code_error(*code)),
            _ => Ok(()),
        };
    };
    match c {
        Required => Ok(()),
        Type(tys) => {
            if tys.iter().any(|t| is(*t, v)) {
                Ok(())
            } else {
                Err(invalid_params("Invalid parameters."))
            }
        }
        Account => account(v, key),
        Hex(n) => {
            let s = v
                .as_str()
                .ok_or_else(|| invalid_params(&format!("{key}NotString")))?;
            if s.len() == 2 * n && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(invalid_params(&format!("{key}Malformed")))
            }
        }
        Currency => {
            let s = v
                .as_str()
                .ok_or_else(|| invalid_params(&format!("{key}NotString")))?;
            if s.is_empty() {
                return Err(invalid_params(&format!("{key}IsEmpty")));
            }
            currency_code(s)
                .map(|_| ())
                .ok_or_else(|| rpc_err("malformedCurrency", 5000, "malformedCurrency"))
        }
        Issue => {
            let i = v
                .as_object()
                .ok_or_else(|| invalid_params(&format!("{key}NotObject")))?;
            if crate::selector::issue_ok(i) {
                Ok(())
            } else {
                Err(code_error(Code::Request))
            }
        }
        CredentialType => credential_type(v, key),
        Credentials => credentials(v, key),
        TrustLineAccounts => {
            let a = v.as_array().filter(|a| a.len() == 2);
            let (x, y) = match a.map(|a| (&a[0], &a[1])) {
                Some((Value::String(x), Value::String(y))) if x != y => (x, y),
                _ => return Err(invalid_params("malformedAccounts")),
            };
            if decode_account(x).is_none() || decode_account(y).is_none() {
                return Err(rpc_err("malformedAddress", 5003, "malformedAddresses"));
            }
            Ok(())
        }
        NumberOrNumeric => match v {
            Value::String(s) if leading_u32(s).is_some() => Ok(()),
            v if v.is_u64() => Ok(()),
            _ => Err(code_error(Code::DocumentId)),
        },
        Custom(inner, code) => verify(inner, o, key).map_err(|_| code_error(*code)),
        IfType(t, checks) => {
            if is(*t, v) {
                checks.iter().try_for_each(|c| verify(c, o, key))
            } else {
                Ok(())
            }
        }
        Section(fields) => match v.as_object() {
            Some(inner) => run(fields, inner),
            None => Ok(()),
        },
    }
}

/// The number at the start of a string, as C++ `std::from_chars` reads it:
/// "12x" is 12, "x" and a number past u32 are nothing.
pub(crate) fn leading_u32(s: &str) -> Option<u32> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    s[..digits].parse().ok()
}

fn account(v: &Value, key: &str) -> Result<(), RpcError> {
    let s = v
        .as_str()
        .ok_or_else(|| invalid_params(&format!("{key}NotString")))?;
    match decode_account(s) {
        Some(a) if a != [0; 20] => Ok(()),
        _ => Err(code_error(Code::Address)),
    }
}

fn credential_type(v: &Value, key: &str) -> Result<(), RpcError> {
    let bad = |m: String| rpc_err("malformedAuthorizedCredentials", 5008, m);
    let s = v.as_str().ok_or_else(|| bad(format!("{key} NotString")))?;
    let b = hex::decode(s).map_err(|_| bad(format!("{key} NotHexString")))?;
    if b.is_empty() {
        return Err(bad(format!("{key} is empty")));
    }
    if b.len() > MAX_CREDENTIAL_TYPE {
        return Err(bad(format!("{key} greater than max length")));
    }
    Ok(())
}

fn credentials(v: &Value, key: &str) -> Result<(), RpcError> {
    let bad = |m: &str| rpc_err("malformedAuthorizedCredentials", 5008, m);
    let list = v
        .as_array()
        .ok_or_else(|| rpc_err("malformedRequest", 5001, format!("{key} not array")))?;
    if list.is_empty() {
        return Err(bad(
            "Requires at least one element in authorized_credentials array.",
        ));
    }
    if list.len() > MAX_CREDENTIALS {
        return Err(bad(&format!(
            "Max {MAX_CREDENTIALS} number of credentials in authorized_credentials array"
        )));
    }
    for c in list {
        let o = c
            .as_object()
            .ok_or_else(|| bad("authorized_credentials elements in array are not objects."))?;
        let issuer = o
            .get("issuer")
            .ok_or_else(|| bad("Field 'Issuer' is required but missing."))?;
        account(issuer, "issuer").map_err(|_| bad("issuer NotString"))?;
        let t = o
            .get("credential_type")
            .ok_or_else(|| bad("Field 'CredentialType' is required but missing."))?;
        credential_type(t, "credential_type")?;
    }
    Ok(())
}

fn run(fields: &[(&'static str, Vec<Check>)], o: &Map<String, Value>) -> Result<(), RpcError> {
    for (key, checks) in fields {
        for c in checks {
            verify(c, o, key)?;
        }
    }
    Ok(())
}

const STR_OR_OBJ: &[Ty] = &[Ty::Str, Ty::Obj];

fn hex256_request() -> Check {
    custom(Hex(32), Code::Request)
}

fn u32_request() -> Check {
    custom(Type(&[Ty::U32]), Code::Request)
}

/// A selector that is a key, or an object with an owner field and a number.
fn keyed(owner: &'static str, owner_code: Code, num: &'static str) -> Vec<Check> {
    vec![
        custom(Type(STR_OR_OBJ), Code::Request),
        IfType(Ty::Str, vec![hex256_request()]),
        IfType(
            Ty::Obj,
            vec![Section(vec![
                (num, vec![custom(Required, Code::Request), u32_request()]),
                (
                    owner,
                    vec![custom(Required, Code::Request), custom(Account, owner_code)],
                ),
            ])],
        ),
    ]
}

fn bridge_fields() -> Check {
    custom(
        IfType(
            Ty::Obj,
            vec![Section(vec![
                ("LockingChainDoor", vec![Required, Account]),
                ("IssuingChainDoor", vec![Required, Account]),
                ("LockingChainIssue", vec![Required, Issue]),
                ("IssuingChainIssue", vec![Required, Issue]),
            ])],
        ),
        Code::Request,
    )
}

fn claim_id(name: &'static str) -> Vec<Check> {
    vec![
        custom(Type(STR_OR_OBJ), Code::Request),
        IfType(Ty::Str, vec![hex256_request()]),
        bridge_fields(),
        custom(
            IfType(
                Ty::Obj,
                vec![Section(vec![(name, vec![Required, Type(&[Ty::U32])])])],
            ),
            Code::Request,
        ),
    ]
}

fn spec() -> Vec<(&'static str, Vec<Check>)> {
    let simple = |owner: &'static str, num: &'static str| -> Vec<Check> {
        vec![
            Type(STR_OR_OBJ),
            IfType(Ty::Str, vec![hex256_request()]),
            IfType(
                Ty::Obj,
                vec![Section(vec![
                    (owner, vec![Required, Account]),
                    (num, vec![Required, u32_request()]),
                ])],
            ),
        ]
    };
    vec![
        ("index", vec![hex256_request()]),
        ("account_root", vec![Account]),
        ("did", vec![Account]),
        ("check", vec![hex256_request()]),
        (
            "deposit_preauth",
            vec![
                Type(STR_OR_OBJ),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        ("owner", vec![Required, custom(Account, Code::Owner)]),
                        ("authorized", vec![Account]),
                        ("authorized_credentials", vec![Credentials]),
                    ])],
                ),
            ],
        ),
        (
            "directory",
            vec![
                Type(STR_OR_OBJ),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        ("owner", vec![Account]),
                        ("dir_root", vec![Hex(32)]),
                        ("sub_index", vec![u32_request()]),
                    ])],
                ),
            ],
        ),
        (
            "escrow",
            vec![
                Type(STR_OR_OBJ),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        ("owner", vec![Required, custom(Account, Code::Owner)]),
                        ("seq", vec![Required, u32_request()]),
                    ])],
                ),
            ],
        ),
        ("offer", simple("account", "seq")),
        ("payment_channel", vec![hex256_request()]),
        (
            "ripple_state",
            vec![
                Type(&[Ty::Obj]),
                Section(vec![
                    ("accounts", vec![Required, TrustLineAccounts]),
                    ("currency", vec![Required, Currency]),
                ]),
            ],
        ),
        ("ticket", simple("account", "ticket_seq")),
        ("nft_page", vec![hex256_request()]),
        (
            "amm",
            vec![
                Type(STR_OR_OBJ),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(
                        ["asset", "asset2"]
                            .map(|k| {
                                (
                                    k,
                                    vec![
                                        custom(Required, Code::Request),
                                        custom(Type(&[Ty::Obj]), Code::Request),
                                        Issue,
                                    ],
                                )
                            })
                            .into(),
                    )],
                ),
            ],
        ),
        (
            "bridge",
            vec![custom(Type(&[Ty::Obj]), Code::Request), bridge_fields()],
        ),
        ("bridge_account", vec![custom(Account, Code::Request)]),
        ("xchain_owned_claim_id", claim_id("xchain_owned_claim_id")),
        (
            "xchain_owned_create_account_claim_id",
            claim_id("xchain_owned_create_account_claim_id"),
        ),
        (
            "oracle",
            vec![
                custom(Type(STR_OR_OBJ), Code::Request),
                IfType(Ty::Str, vec![custom(hex256_request(), Code::Address)]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        (
                            "account",
                            vec![
                                custom(Required, Code::Request),
                                custom(Account, Code::Address),
                            ],
                        ),
                        (
                            "oracle_document_id",
                            vec![custom(Required, Code::Request), NumberOrNumeric],
                        ),
                    ])],
                ),
            ],
        ),
        (
            "credential",
            vec![
                custom(Type(STR_OR_OBJ), Code::Request),
                IfType(Ty::Str, vec![custom(hex256_request(), Code::Address)]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        (
                            "subject",
                            vec![
                                custom(Required, Code::Request),
                                custom(Account, Code::Address),
                            ],
                        ),
                        (
                            "issuer",
                            vec![
                                custom(Required, Code::Request),
                                custom(Account, Code::Address),
                            ],
                        ),
                        (
                            "credential_type",
                            vec![
                                custom(Required, Code::Request),
                                custom(Type(&[Ty::Str]), Code::Request),
                                CredentialType,
                            ],
                        ),
                    ])],
                ),
            ],
        ),
        ("mpt_issuance", vec![custom(Hex(24), Code::Request)]),
        (
            "mptoken",
            vec![
                custom(Type(STR_OR_OBJ), Code::Request),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        (
                            "account",
                            vec![
                                custom(Required, Code::Request),
                                custom(Account, Code::Address),
                            ],
                        ),
                        (
                            "mpt_issuance_id",
                            vec![
                                custom(Required, Code::Request),
                                custom(Hex(24), Code::Request),
                            ],
                        ),
                    ])],
                ),
            ],
        ),
        (
            "permissioned_domain",
            keyed("account", Code::Address, "seq"),
        ),
        ("vault", keyed("owner", Code::Owner, "seq")),
        ("loan_broker", keyed("owner", Code::Owner, "seq")),
        (
            "loan",
            vec![
                custom(Type(STR_OR_OBJ), Code::Request),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(vec![
                        (
                            "loan_seq",
                            vec![custom(Required, Code::Request), u32_request()],
                        ),
                        (
                            "loan_broker_id",
                            vec![
                                custom(Required, Code::Request),
                                custom(Hex(32), Code::Request),
                            ],
                        ),
                    ])],
                ),
            ],
        ),
        (
            "delegate",
            vec![
                custom(Type(STR_OR_OBJ), Code::Request),
                IfType(Ty::Str, vec![hex256_request()]),
                IfType(
                    Ty::Obj,
                    vec![Section(
                        ["account", "authorize"]
                            .map(|k| {
                                (
                                    k,
                                    vec![
                                        custom(Required, Code::Request),
                                        custom(Account, Code::Address),
                                    ],
                                )
                            })
                            .into(),
                    )],
                ),
            ],
        ),
        ("amendments", vec![hex256_request()]),
        ("fee", vec![hex256_request()]),
        ("hashes", vec![hex256_request()]),
        ("nft_offer", vec![hex256_request()]),
        ("nunl", vec![hex256_request()]),
        ("signer_list", vec![hex256_request()]),
    ]
}

/// The first error Clio's spec gives for these params, if any.
pub(crate) fn check(p: &Map<String, Value>) -> Result<(), RpcError> {
    run(&spec(), p)
}
