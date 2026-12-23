//! Time limit for one request.
//!
//! Handlers run on blocking threads, and a blocking thread cannot be stopped
//! from outside: a request that runs away would hold its slot (one of
//! `MAX_INFLIGHT`) for as long as it likes. So a request stops itself. The
//! server sets a deadline for the thread before calling the handler, and the
//! loops whose length the client controls (owner directory pages, cold index
//! partitions, the transactions of a page or a ledger) call `check`. Past the
//! deadline the request ends with `tooBusy` and its slot goes to the next one.
//! Threads that read for a request (`cold::Cold::ledgers`) take its deadline
//! with them (`current`, `start_at`).

use std::cell::Cell;
use std::time::{Duration, Instant};

use crate::api::{RpcError, rpc_err};

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static STARTED: Cell<Option<Instant>> = const { Cell::new(None) };
    static NO_OLD_STATE: Cell<bool> = const { Cell::new(false) };
}

/// A single budget for the extra readers of state and cold history.
/// The calling thread always participates. On contention it continues
/// on its own, without queueing behind another request.
pub(crate) fn read_helpers(max: usize) -> Option<tokio::sync::SemaphorePermit<'static>> {
    static HELPERS: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        tokio::sync::Semaphore::new(cores.saturating_sub(1))
    });
    if max == 0 {
        return None;
    }
    let n = HELPERS.available_permits().min(max);
    if n == 0 {
        return None;
    }
    HELPERS.try_acquire_many(n as u32).ok()
}

/// The error text that carries an exceeded limit through modules whose errors
/// are strings; `api::internal` turns it back into `tooBusy`.
pub const EXCEEDED: &str = "request time limit exceeded";

/// The deadline of the current thread's request; cleared when dropped, so a
/// pooled thread does not carry it into the next task.
#[derive(Debug)]
pub struct Deadline(());

impl Drop for Deadline {
    fn drop(&mut self) {
        DEADLINE.with(|d| d.set(None));
        STARTED.with(|d| d.set(None));
        NO_OLD_STATE.with(|d| d.set(false));
    }
}

/// Starts the limit for the request about to run on this thread.
pub fn start(limit: Duration) -> Deadline {
    let now = Instant::now();
    DEADLINE.with(|d| d.set(Some(now + limit)));
    STARTED.with(|d| d.set(Some(now)));
    Deadline(())
}

/// `start` for a request from a public listener. Unless `old_state` is set
/// (`--public-old-state`), such a request does not read state before the
/// snapshot: a read there decompresses cold blocks.
pub fn start_public(limit: Duration, old_state: bool) -> Deadline {
    let d = start(limit);
    NO_OLD_STATE.with(|o| o.set(!old_state));
    d
}

/// Whether the current request may read state before the snapshot. Requests
/// outside the server (tools, tests) may.
pub fn old_state_allowed() -> bool {
    !NO_OLD_STATE.with(Cell::get)
}

/// The deadline of the current thread's request, to hand to threads that
/// read for it.
pub fn current() -> Option<Instant> {
    DEADLINE.with(Cell::get)
}

/// Runs this thread under a deadline taken from another (`current`); `None`
/// sets none.
pub fn start_at(at: Option<Instant>) -> Deadline {
    DEADLINE.with(|d| d.set(at));
    STARTED.with(|d| d.set(None));
    Deadline(())
}

/// Whether half of the current request's time is spent. A handler that can
/// answer with part of the result (a `ledger_data` page with a marker) stops
/// here, long before `check` would end the request with `tooBusy`. False
/// without a deadline, and on threads that only read for a request (`start_at`).
pub fn half_spent() -> bool {
    match (STARTED.with(Cell::get), DEADLINE.with(Cell::get)) {
        (Some(s), Some(d)) => Instant::now() >= s + d.saturating_duration_since(s) / 2,
        _ => false,
    }
}

/// `Err(EXCEEDED)` once the current request is past its deadline. Without a
/// deadline (loading, tools, tests) there is no limit.
pub fn check() -> Result<(), String> {
    match DEADLINE.with(Cell::get) {
        Some(at) if Instant::now() >= at => Err(EXCEEDED.into()),
        _ => Ok(()),
    }
}

/// `check` for handlers.
pub(crate) fn check_rpc() -> Result<(), RpcError> {
    check().map_err(|_| exceeded())
}

pub(crate) fn exceeded() -> RpcError {
    rpc_err(
        "tooBusy",
        9,
        "The request took too long. Ask for less: a smaller limit or a narrower ledger range.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_stops_only_its_own_request() {
        assert!(check().is_ok());
        {
            let _d = start(Duration::ZERO);
            assert_eq!(check(), Err(EXCEEDED.to_string()));
            assert_eq!(check_rpc().unwrap_err().error, "tooBusy");
            assert_eq!(crate::api::internal(EXCEEDED.into()).error, "tooBusy");
        }
        assert!(check().is_ok());
        let _d = start(Duration::from_secs(60));
        assert!(check().is_ok());
    }

    #[test]
    fn half_spent_follows_the_request() {
        assert!(!half_spent());
        {
            let _d = start(Duration::from_secs(60));
            assert!(!half_spent());
        }
        {
            let _d = start(Duration::ZERO);
            assert!(half_spent());
        }
        assert!(!half_spent());
        // A reading thread has the deadline but no start: it never stops early.
        let at = Some(Instant::now());
        std::thread::spawn(move || {
            let _d = start_at(at);
            assert!(!half_spent());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_deadline_carries_to_another_thread() {
        let _d = start(Duration::ZERO);
        let at = current();
        assert!(at.is_some());
        std::thread::spawn(move || {
            assert!(check().is_ok());
            {
                let _d = start_at(at);
                assert_eq!(check(), Err(EXCEEDED.to_string()));
            }
            assert!(check().is_ok());
        })
        .join()
        .unwrap();
    }
}
