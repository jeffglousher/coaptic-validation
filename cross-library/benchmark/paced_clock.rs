//! No socket or protocol work. Match the native client's absolute release schedule.
#![forbid(unsafe_code)]
use std::time::{Duration, Instant};

const OPERATIONS: usize = 6400;
const PERIOD_NS: u64 = 2_500_000;

fn main() {
    // Reserve before starting the clock, print only after the last sample.
    let mut releases = vec![0; OPERATIONS];
    let origin = Instant::now();
    for (index, value) in releases.iter_mut().enumerate() {
        let scheduled = origin + Duration::from_nanos(index as u64 * PERIOD_NS);
        if index > 0 {
            std::thread::sleep(scheduled.saturating_duration_since(Instant::now()));
        }
        *value = origin.elapsed().as_nanos();
    }
    println!("{releases:?}");
}
