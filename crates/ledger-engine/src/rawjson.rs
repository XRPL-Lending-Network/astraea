//! JSON text written straight into an answer.
//!
//! An answer is a `serde_json::Value` tree, and for a ledger with expanded
//! transactions building that tree, writing it out and dropping it cost more
//! than everything else. A handler that knows it is answering a network
//! client (see `with`) can instead put finished JSON text into the tree with
//! `raw`; `write` copies that text into the answer as it is.
//!
//! The text sits in a one-key object whose key holds a token drawn when the
//! process starts, so a client cannot build such an object in a request and
//! have it echoed unescaped. Code that reads answers as values (tests, or
//! anything outside the server) never sees one: `with` is off by default, and
//! `materialize` turns them back into ordinary values.

use std::cell::Cell;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

use serde_json::{Map, Value};

thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(false) };
}

fn key() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| {
        // RandomState is seeded from the operating system for each instance.
        let draw = || {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(0);
            h.finish()
        };
        format!("\u{1}astraea-raw-{:016x}{:016x}", draw(), draw())
    })
}

/// Runs `f` with raw text allowed in answers on this thread.
pub fn with<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            ENABLED.with(|e| e.set(self.0));
        }
    }
    let _reset = Reset(ENABLED.with(|e| e.replace(true)));
    f()
}

/// Whether a handler may put raw text into its answer.
pub fn enabled() -> bool {
    ENABLED.with(Cell::get)
}

/// A value that `write` replaces by `text`, which must be valid JSON.
pub fn raw(text: Vec<u8>) -> Value {
    // Only our own writers produce the text, and they write UTF-8.
    let text = String::from_utf8(text).unwrap_or_default();
    let mut m = Map::new();
    m.insert(key().to_owned(), Value::String(text));
    Value::Object(m)
}

fn as_raw(m: &Map<String, Value>) -> Option<&str> {
    if m.len() != 1 {
        return None;
    }
    match m.get(key()) {
        Some(Value::String(t)) => Some(t),
        _ => None,
    }
}

/// Release each completed element as soon as it has been written. Building
/// a full ledger as a tree would keep every map and spare buffer alive
/// until the transport serialized the response.
#[derive(Debug)]
pub(crate) enum Array {
    Values(Vec<Value>),
    Text(Vec<u8>),
}

impl Array {
    pub(crate) fn new(count: usize) -> Self {
        if enabled() {
            Self::Text(vec![b'['])
        } else {
            Self::Values(Vec::with_capacity(count))
        }
    }

    /// Start one element when the caller has a direct JSON writer.
    pub(crate) fn next_text(&mut self) -> Option<&mut Vec<u8>> {
        let Self::Text(out) = self else { return None };
        if out.len() > 1 {
            out.push(b',');
        }
        Some(out)
    }

    pub(crate) fn push(&mut self, value: Value) {
        if let Some(out) = self.next_text() {
            write(&value, out);
        } else if let Self::Values(values) = self {
            values.push(value);
        }
    }

    pub(crate) fn finish(self) -> Value {
        match self {
            Self::Values(values) => Value::Array(values),
            Self::Text(mut out) => {
                out.push(b']');
                raw(out)
            }
        }
    }
}

/// Compact JSON, as `serde_json::to_writer` writes it, with raw text copied in.
pub fn write(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(m) => {
            if let Some(t) = as_raw(m) {
                // Leave room for the enclosing response after a large
                // array. Otherwise a single closing brace can double it.
                if t.len() > out.capacity() {
                    out.reserve(t.len() + 1024);
                }
                out.extend_from_slice(t.as_bytes());
                return;
            }
            out.push(b'{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let _ = serde_json::to_writer(&mut *out, k);
                out.push(b':');
                write(v, out);
            }
            out.push(b'}');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(v, out);
            }
            out.push(b']');
        }
        v => {
            let _ = serde_json::to_writer(&mut *out, v);
        }
    }
}

/// `write` into a string.
pub fn to_string(v: &Value) -> String {
    let mut out = Vec::with_capacity(4096);
    write(v, &mut out);
    // `write` produces UTF-8 only.
    String::from_utf8(out).unwrap_or_default()
}

/// The same answer with every raw text parsed back into values.
pub fn materialize(v: Value) -> Value {
    match v {
        Value::Object(m) => {
            if let Some(t) = as_raw(&m) {
                return serde_json::from_str(t).unwrap_or(Value::Null);
            }
            Value::Object(m.into_iter().map(|(k, v)| (k, materialize(v))).collect())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(materialize).collect()),
        v => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plain_values_are_written_as_serde_writes_them() {
        let v = json!({"b": [1, -2, 3.5, "x\"\n\u{1}"], "a": {"c": null, "d": true}, "é": "ü"});
        assert_eq!(to_string(&v), serde_json::to_string(&v).unwrap());
    }

    #[test]
    fn raw_text_is_copied_and_materialized() {
        let v = json!({"x": raw(br#"{"k":[1,2]}"#.to_vec()), "y": 1});
        assert_eq!(to_string(&v), r#"{"x":{"k":[1,2]},"y":1}"#);
        assert_eq!(materialize(v), json!({"x": {"k": [1, 2]}, "y": 1}));
    }

    #[test]
    fn arrays_keep_order_and_escaping_in_both_modes() {
        let expected = json!([{"key":"a\"b\n"}, [true, null], 3]);
        for empty in [true, false] {
            let build = || {
                let mut a = Array::new(3);
                if !empty {
                    a.push(expected[0].clone());
                    if let Some(out) = a.next_text() {
                        out.extend_from_slice(b"[true,null]");
                    } else {
                        a.push(expected[1].clone());
                    }
                    a.push(json!(3));
                }
                a.finish()
            };
            let plain = build();
            let wire = with(build);
            assert_eq!(plain, if empty { json!([]) } else { expected.clone() });
            assert_eq!(to_string(&wire), serde_json::to_string(&plain).unwrap());
            assert_eq!(materialize(wire), plain);
        }
    }

    #[test]
    fn a_client_cannot_forge_raw_text() {
        // Without the process token, a one-key object is just an object.
        let v = json!({"\u{1}astraea-raw-0": "\"unescaped"});
        assert_eq!(to_string(&v), serde_json::to_string(&v).unwrap());
    }

    #[test]
    fn with_is_scoped_to_the_call() {
        assert!(!enabled());
        assert!(with(enabled));
        assert!(!enabled());
        let _ = std::panic::catch_unwind(|| with(|| panic!("inside")));
        assert!(!enabled());
    }
}
