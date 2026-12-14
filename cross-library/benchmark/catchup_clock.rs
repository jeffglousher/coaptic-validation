//! Standalone Windows timer diagnostic for the established OSCORE report.
//! Both arms have the same deadlines, timestamp calls and intentional stalls.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

const PERIOD_NS: u64 = 2_500_000;
const COUNT: usize = 256;
const ORDERS: [&[u8; 4]; 4] = [b"ABDC", b"BCAD", b"CDBA", b"DACB"];

fn run(arm: u8) -> [(u128, u128); COUNT] {
    let always_sleep = matches!(arm, b'A' | b'C');
    let mut samples = [(0, 0); COUNT];
    let origin = Instant::now();
    for (index, sample) in samples.iter_mut().enumerate() {
        let due = Duration::from_nanos(index as u64 * PERIOD_NS);
        if index % 64 == 32 {
            // Resume 16 releases late regardless of the previous sample's phase.
            let resume = due + Duration::from_millis(40);
            std::thread::sleep(resume.saturating_sub(origin.elapsed()));
        }
        let decision = origin.elapsed();
        if index > 0 && (always_sleep || decision < due) {
            std::thread::sleep(due.saturating_sub(decision));
        }
        *sample = (decision.as_nanos(), origin.elapsed().as_nanos());
    }
    samples
}

fn main() {
    for (round, order) in ORDERS.iter().enumerate() {
        for &arm in order.iter() {
            let samples = run(arm);
            println!("{round} {}", char::from(arm));
            for (start, end) in samples {
                println!("{start} {end}");
            }
        }
    }
}
