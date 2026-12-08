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

pub(super) fn check_typ(header: &Header, typ: Typ) -> Result<()> {
	match header_value(header, TYP) {
		Some(Value::Text(text)) if text == typ.as_str() => Ok(()),
		_ => Err(CoseError::UnsupportedTyp),
	}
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
