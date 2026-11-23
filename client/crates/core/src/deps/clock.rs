/// The current time, supplied by the platform: SystemTime natively,
/// Date.now() in the browser.
pub trait Clock {
	/// Unix time in seconds.
	fn now(&self) -> u64;
}
