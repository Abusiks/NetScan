//! Minimal non-overlapping periodic task runner.
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;
pub struct JobGate {
    running: AtomicBool,
}
impl Default for JobGate {
    fn default() -> Self {
        Self {
            running: AtomicBool::new(false),
        }
    }
}
impl JobGate {
    pub async fn run<F: Future>(&self, job: F) -> Option<F::Output> {
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release)
            }
        }
        let _reset = Reset(&self.running);
        let value = job.await;
        Some(value)
    }
    pub fn interval(seconds: u64) -> Duration {
        Duration::from_secs(seconds.clamp(5, 86400))
    }
}

/// Runs a job on a fixed interval; a slow job is never overlapped by its next run.
pub async fn run_periodic<F, Fut>(
    gate: Arc<JobGate>,
    seconds: u64,
    mut stop: watch::Receiver<bool>,
    mut job: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let interval = JobGate::interval(seconds);
    loop {
        tokio::select! {_ = tokio::time::sleep(interval)=>{let _=gate.run(job()).await;},changed=stop.changed()=>{if changed.is_err()||*stop.borrow(){break}}}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn overlapping_job_is_skipped() {
        let g = Arc::new(JobGate::default());
        let first = g.clone();
        let task = tokio::spawn(async move {
            first
                .run(async {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    7
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert!(g.run(async { 3 }).await.is_none());
        assert_eq!(task.await.unwrap(), Some(7));
        assert_eq!(g.run(async { 5 }).await, Some(5));
    }
}
