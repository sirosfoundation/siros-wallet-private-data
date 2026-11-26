mod chain;
mod passkey;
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
pub(crate) use passkey::permit_signed_bytes;
pub use passkey::{
	ChainSigner, Passkey, UnverifiedPasskey, unverified_passkeys,
};
pub use step::PackedStep;
pub use unlocked::Unlocked;
