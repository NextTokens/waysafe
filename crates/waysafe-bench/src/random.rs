//! The generator that saved samples were drawn with (Mulberry32). A seed must give the
//! same sample forever.

pub struct Random(u32);

impl Random {
    pub fn new(seed: i64) -> Self {
        // `seed >>> 0`
        Self(seed as u32)
    }

    /// From 0 up to, but not including, 1.
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x6d2b_79f5);
        let state = self.0;
        let mut t = (state ^ (state >> 15)).wrapping_mul(1 | state);
        t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
        f64::from(t ^ (t >> 14)) / 4_294_967_296.0
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = (self.next() * (i + 1) as f64) as usize;
            items.swap(i, j);
        }
    }
}
