//! In-process alert de-duplication primitives.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
#[derive(Default)]
pub struct Deduplicator {
    last: HashMap<String, Instant>,
}
impl Deduplicator {
    pub fn should_emit(&mut self, key: &str, cooldown: Duration) -> bool {
        let now = Instant::now();
        if self
            .last
            .get(key)
            .is_some_and(|t| now.duration_since(*t) < cooldown)
        {
            false
        } else {
            self.last.insert(key.into(), now);
            true
        }
    }
}
