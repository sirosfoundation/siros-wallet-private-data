use coset::{
	Algorithm, Header, HeaderBuilder, Label, cbor::value::Value, iana,
};

use crate::{
	algorithms::{Alg, EncryptAlg, KeyAgreementAlg, SignAlg},
	cose::resources::{CoseError, Result, TYP, Typ},
};

pub(super) fn protected(
	typ: Typ,
	alg: Option<iana::Algorithm>,
	extra_headers: Vec<(i64, Value)>,
) -> Header {
	let mut builder =
		HeaderBuilder::new().value(TYP, Value::Text(typ.as_str().into()));

	if let Some(alg) = alg {
		builder = builder.algorithm(alg);
	}

	for (label, value) in extra_headers {
		builder = builder.value(label, value);
	}

	builder.build()
}

/// Only an exact match is accepted. A refused typ is an unknown version when
/// it's the same media type with another `v=` number, so a client can tell
/// "update the app" from "not an object of this kind".
pub(super) fn check_typ(header: &Header, typ: Typ) -> Result<()> {
	match header_value(header, TYP) {
		Some(Value::Text(text)) if text == typ.as_str() => Ok(()),
		Some(Value::Text(text)) => match other_version(text, typ) {
			Some(version) => Err(CoseError::UnsupportedVersion(version)),
			None => Err(CoseError::UnsupportedTyp),
		},
		_ => Err(CoseError::UnsupportedTyp),
	}
}

/// The version `text` names, if it's `typ`'s media type with a different
/// `v=` number.
fn other_version(text: &str, typ: Typ) -> Option<u8> {
	let (media_type, version) = media_type_and_version(text)?;
	let (expected_type, expected_version) = media_type_and_version(typ.as_str())?;
	if media_type != expected_type {
		return None;
	}

	let version: u8 = version.parse().ok()?;
	let expected: u8 = expected_version.parse().ok()?;
	(version != expected).then_some(version)
}

fn media_type_and_version(text: &str) -> Option<(&str, &str)> {
	let mut parts = text.split(';').map(str::trim);
	let media_type = parts.next()?;
	let version = parts.next()?.strip_prefix("v=")?.trim();
	if parts.next().is_some() {
		return None;
	}
	Some((media_type, version))
}

pub(super) fn check_sign_alg(header: &Header) -> Result<SignAlg> {
	SignAlg::ALLOWED
		.iter()
		.copied()
		.find(|alg| header.alg == Some(Algorithm::Assigned(alg.to_iana())))
		.ok_or(CoseError::UnsupportedAlgorithm)
}

pub(super) fn check_encrypt_alg(header: &Header) -> Result<EncryptAlg> {
	EncryptAlg::ALLOWED
		.iter()
		.copied()
		.find(|alg| header.alg == Some(Algorithm::Assigned(alg.to_iana())))
		.ok_or(CoseError::UnsupportedAlgorithm)
}

pub(super) fn check_key_agreement_alg(
	header: &Header,
) -> Result<KeyAgreementAlg> {
	KeyAgreementAlg::ALLOWED
		.iter()
		.copied()
		.find(|alg| header.alg == Some(Algorithm::Assigned(alg.to_iana())))
		.ok_or(CoseError::UnsupportedAlgorithm)
}

pub fn header_value(header: &Header, label: i64) -> Option<&Value> {
	header
		.rest
		.iter()
		.find(|(l, _)| *l == Label::Int(label))
		.map(|(_, v)| v)
}
