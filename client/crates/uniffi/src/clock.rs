use std::time::SystemTime;

use siros_wallet_private_data::deps::clock::Clock;

pub struct UniffiClock;

impl Clock for UniffiClock {
	fn now(&self) -> u64 {
		// A clock set before 1970 reads as 0, rather than panicking. Permits made
		// then are already expired, so the backend refuses them.
		SystemTime::now()
			.duration_since(SystemTime::UNIX_EPOCH)
			.map_or(0, |since| since.as_secs())
	}
}
