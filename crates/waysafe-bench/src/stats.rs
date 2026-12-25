use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Interval {
    pub low: f64,
    pub high: f64,
}

/// The exact 95% interval (Clopper–Pearson) for `k` successes in `n` tries.
pub fn interval95(k: u64, n: u64) -> Interval {
    if n == 0 {
        return Interval { low: 0.0, high: 1.0 };
    }
    let log_factorials: Vec<f64> = std::iter::once(0.0)
        .chain((1..=n).scan(0.0, |sum, i| {
            *sum += (i as f64).ln();
            Some(*sum)
        }))
        .collect();
    let probability = |k: u64, p: f64| {
        if p <= 0.0 {
            return f64::from(k == 0);
        }
        if p >= 1.0 {
            return f64::from(k == n);
        }
        let combinations =
            log_factorials[n as usize] - log_factorials[k as usize] - log_factorials[(n - k) as usize];
        (combinations + k as f64 * p.ln() + (n - k) as f64 * (1.0 - p).ln()).exp()
    };
    const TAIL: f64 = 0.025;
    let search = |is_below: &dyn Fn(f64) -> bool| {
        let (mut low, mut high) = (0.0, 1.0);
        for _ in 0..60 {
            let middle = (low + high) / 2.0;
            if is_below(middle) { low = middle } else { high = middle }
        }
        (low + high) / 2.0
    };
    Interval {
        low: if k == 0 { 0.0 } else { search(&|p| (k..=n).map(|i| probability(i, p)).sum::<f64>() < TAIL) },
        high: if k >= n { 1.0 } else { search(&|p| (0..=k).map(|i| probability(i, p)).sum::<f64>() > TAIL) },
    }
}

/// `part / whole`, or 0 if there is nothing.
pub fn rate(part: u64, whole: u64) -> f64 {
    if whole == 0 { 0.0 } else { part as f64 / whole as f64 }
}

pub fn mean(values: impl ExactSizeIterator<Item = f64>) -> f64 {
    let count = values.len();
    if count == 0 { 0.0 } else { values.sum::<f64>() / count as f64 }
}
