use js_sys::Date;
use siros_wallet_private_data::deps::clock::Clock;

pub(crate) struct WebClock;

impl Clock for WebClock {
	fn now(&self) -> u64 {
		Date::now() as u64 / 1000
	}
}
