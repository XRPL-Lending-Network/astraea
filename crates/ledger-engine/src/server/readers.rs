//! Synchronous API reads share the request semaphore with their caller.
//! There is no second queue. A reader advertises itself only after the
//! handler has finished, before the next request can take its permit.
use std::sync::{Arc, Mutex, MutexGuard, Weak, mpsc};
use std::thread::{self, ThreadId};
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use super::{MAX_INFLIGHT, RpcError, internal};

type Answer = Result<Map<String, Value>, RpcError>;
type Idle = (ThreadId, mpsc::Sender<Job>);

const KEEP_ALIVE: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(super) struct Readers {
    free: Mutex<Vec<Idle>>,
    threads: Arc<Semaphore>,
}

impl Default for Readers {
    fn default() -> Self {
        Self {
            free: Mutex::default(),
            threads: Arc::new(Semaphore::new(MAX_INFLIGHT)),
        }
    }
}

/// Keep the existing blocking pool for proofs and for any additional
/// concurrent public requests above the dedicated thread limit.
pub(super) async fn blocking(
    permit: OwnedSemaphorePermit,
    work: impl FnOnce() -> Answer + Send + 'static,
) -> Answer {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .unwrap_or_else(|e| Err(internal(e)))
}

struct Job {
    work: Box<dyn FnOnce() -> Answer + Send>,
    reply: oneshot::Sender<Answer>,
    permit: OwnedSemaphorePermit,
    back: mpsc::Sender<Self>,
}

impl Readers {
    fn idle(&self) -> MutexGuard<'_, Vec<Idle>> {
        self.free.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn start(
        self: &Arc<Self>,
        thread_slot: OwnedSemaphorePermit,
    ) -> Result<mpsc::Sender<Job>, RpcError> {
        let (send, recv) = mpsc::channel::<Job>();
        let weak = Arc::downgrade(self);
        let runtime = tokio::runtime::Handle::current();
        thread::Builder::new()
            .name("rpc-reader".into())
            .spawn(move || {
                let _slot = thread_slot;
                let _runtime = runtime.enter();
                let id = thread::current().id();
                while let Some(job) = receive(&weak, id, &recv, KEEP_ALIVE) {
                    let result = (job.work)();
                    if let Some(pool) = weak.upgrade() {
                        pool.idle().push((id, job.back));
                    }
                    // A cancelled client still pays for the full request.
                    drop(job.permit);
                    let _ = job.reply.send(result);
                }
            })
            .map_err(internal)?;
        Ok(send)
    }

    pub(super) async fn run(
        self: &Arc<Self>,
        permit: OwnedSemaphorePermit,
        work: impl FnOnce() -> Answer + Send + 'static,
    ) -> Answer {
        let idle = self.idle().pop();
        let send = match idle {
            Some((_, send)) => send,
            None => match self.threads.clone().try_acquire_owned() {
                Ok(slot) => self.start(slot)?,
                Err(_) => return blocking(permit, work).await,
            },
        };
        let (reply, answer) = oneshot::channel();
        let job = Job {
            work: Box::new(work),
            reply,
            permit,
            back: send.clone(),
        };
        send.send(job)
            .map_err(|_| internal("RPC reader unavailable"))?;
        drop(send);
        answer.await.map_err(|_| internal("RPC reader stopped"))?
    }
}

fn receive(
    pool: &Weak<Readers>,
    id: ThreadId,
    recv: &mpsc::Receiver<Job>,
    timeout: Duration,
) -> Option<Job> {
    match recv.recv_timeout(timeout) {
        Ok(job) => Some(job),
        Err(mpsc::RecvTimeoutError::Disconnected) => None,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            if let Some(pool) = pool.upgrade() {
                let mut idle = pool.idle();
                if let Some(i) = idle.iter().position(|(reader, _)| *reader == id) {
                    idle.swap_remove(i);
                    return None;
                }
            }
            // A caller may have claimed the channel before retirement.
            // It will either send the admitted request or drop the sender.
            recv.recv().ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn sequential_calls_reuse_a_reader_and_clear_request_state() {
        let pool = Arc::new(Readers::default());
        let slots = Arc::new(Semaphore::new(1));
        for _ in 0..16 {
            let slot = slots.clone().try_acquire_owned().unwrap();
            pool.run(slot, || {
                assert!(crate::limits::old_state_allowed());
                assert!(crate::limits::current().is_none());
                assert!(!crate::rawjson::enabled());
                let _deadline = crate::limits::start_public(Duration::ZERO, false);
                assert!(!crate::limits::old_state_allowed());
                crate::rawjson::with(|| assert!(crate::rawjson::enabled()));
                Ok(Map::new())
            })
            .await
            .unwrap();
            assert_eq!(pool.idle().len(), 1);
        }
        assert_eq!(slots.available_permits(), 1);
        let idle = pool.idle().pop().unwrap();
        let id = idle.0;
        pool.idle().push(idle);
        pool.run(slots.clone().try_acquire_owned().unwrap(), move || {
            assert_eq!(thread::current().id(), id);
            Ok(Map::new())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_dropped_caller_keeps_its_slot_until_completion() {
        let pool = Arc::new(Readers::default());
        let slots = Arc::new(Semaphore::new(2));
        let (started, ready) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let permit = slots.clone().try_acquire_owned().unwrap();
        let task = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.run(permit, move || {
                    started.send(thread::current().id()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(Map::new())
                })
                .await
            }
        });
        let first = timeout(Duration::from_secs(5), ready)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(slots.available_permits(), 1);
        assert!(pool.idle().is_empty());
        let permit = slots.clone().try_acquire_owned().unwrap();
        pool.run(permit, move || {
            assert_ne!(thread::current().id(), first);
            Ok(Map::new())
        })
        .await
        .unwrap();
        release.send(()).unwrap();
        let _both = timeout(Duration::from_secs(5), slots.acquire_many(2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pool.idle().len(), 2);
    }

    #[tokio::test]
    async fn additional_slots_use_the_shared_blocking_pool() {
        let pool = Arc::new(Readers::default());
        let _all = pool
            .threads
            .clone()
            .try_acquire_many_owned(MAX_INFLIGHT as u32)
            .unwrap();
        let slots = Arc::new(Semaphore::new(1));
        pool.run(
            slots.clone().try_acquire_owned().unwrap(),
            || Ok(Map::new()),
        )
        .await
        .unwrap();
        assert!(pool.idle().is_empty());
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn only_an_unclaimed_reader_can_retire() {
        let pool = Arc::new(Readers::default());
        let weak = Arc::downgrade(&pool);
        let id = thread::current().id();
        let (send, recv) = mpsc::channel();
        pool.idle().push((id, send));
        assert!(receive(&weak, id, &recv, Duration::ZERO).is_none());
        assert!(pool.idle().is_empty());

        let (send, recv) = mpsc::channel();
        let (reply, answer) = oneshot::channel();
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let job = Job {
            work: Box::new(|| Ok(Map::new())),
            reply,
            permit,
            back: send.clone(),
        };
        let handle = thread::spawn(move || {
            let job = receive(&weak, id, &recv, Duration::ZERO).unwrap();
            job.reply.send((job.work)()).unwrap();
        });
        send.send(job).unwrap();
        assert!(answer.await.unwrap().is_ok());
        handle.join().unwrap();
    }
}
