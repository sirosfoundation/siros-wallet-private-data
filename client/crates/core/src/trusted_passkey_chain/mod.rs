mod chain;
mod passkey;
mod records;
mod resources;
mod step;
mod unlocked;

#[cfg(test)]
mod tests;

pub use resources::Error;

pub use chain::{
	Chain, create_chain, create_next_step_adding_passkey,
	create_next_step_removing_passkey, load_chain, reload_chain, unlock_passkey,
};
pub use passkey::{
	ChainSigner, Passkey, UnverifiedPasskey, unverified_passkeys,
};
pub use records::{PasskeyRecord, PasskeyRecords};
pub use step::PackedStep;
pub use unlocked::Unlocked;
