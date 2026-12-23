mod document;
// The inner module reusing the parent's name is deliberate: the public
// path spells the concept (`private_data::private_data::PrivateData`), and
// renaming it would churn every wrapper's imports for no gain.
#[allow(clippy::module_inception)]
pub mod private_data;
mod resources;
pub mod schemas;

#[cfg(test)]
mod tests;
