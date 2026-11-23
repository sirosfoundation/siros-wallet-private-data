use crate::deps::clock::Clock;

/// A clock stuck at a fixed time, so tests don't depend on when they run.
pub struct TestClock(pub u64);

impl Clock for TestClock {
	fn now(&self) -> u64 {
		self.0
	}
}
