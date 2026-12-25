use std::collections::{BTreeMap, HashMap};

use uuid::Uuid;
use yrs::updates::decoder::Decode;
use yrs::{Any, Doc, Map, Out, ReadTxn, Transact, Update};

use super::document::Document;
use super::schemas::credentials::v1::{
	CredentialSchema, Credentials, Metadata,
};
use super::schemas::extensions::v1::Extensions;
use super::schemas::keypairs::v1::{KeypairSchema, Keypairs};
use super::schemas::presentations::v1::{PresentationSchema, Presentations};
use super::schemas::settings::v1::{Settings, SettingsSchema};

// Reading and writing

#[test]
fn a_new_document_has_empty_collections() {
	let document = Document::new();

	assert!(document.get::<Credentials>().unwrap().is_empty());
	assert!(document.get::<Keypairs>().unwrap().is_empty());
	assert!(document.get::<Presentations>().unwrap().is_empty());
	assert!(document.get::<Extensions>().unwrap().is_empty());
}

#[test]
fn a_new_document_has_default_settings() {
	let document = Document::new();

	assert_eq!(
		document.get::<Settings>().unwrap(),
		SettingsSchema {
			openid_refresh_token_max_age_seconds: None,
			other: BTreeMap::new(),
		}
	);
}

#[test]
fn a_credential_reads_back_as_written() {
	let mut document = Document::new();

	document
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential_with_metadata());
		})
		.unwrap();

	assert_eq!(
		document.get::<Credentials>().unwrap(),
		BTreeMap::from([(id(1), credential_with_metadata())])
	);
}

#[test]
fn a_keypair_reads_back_as_written() {
	let mut document = Document::new();

	document
		.update::<Keypairs>(|keypairs| {
			keypairs.insert("kid-1".into(), keypair());
		})
		.unwrap();

	assert_eq!(
		document.get::<Keypairs>().unwrap(),
		BTreeMap::from([("kid-1".to_string(), keypair())])
	);
}

#[test]
fn a_presentation_reads_back_as_written() {
	let mut document = Document::new();

	document
		.update::<Presentations>(|presentations| {
			presentations.insert(id(1), presentation());
		})
		.unwrap();

	assert_eq!(
		document.get::<Presentations>().unwrap(),
		BTreeMap::from([(id(1), presentation())])
	);
}

#[test]
fn extensions_read_back_as_written() {
	let mut document = Document::new();

	document
		.update::<Extensions>(|extensions| {
			extensions.insert(
				"org.example".into(),
				BTreeMap::from([("key".into(), "value".into())]),
			);
		})
		.unwrap();

	assert_eq!(
		document.get::<Extensions>().unwrap()["org.example"]["key"],
		"value"
	);
}

#[test]
fn settings_read_back_as_written() {
	let mut document = Document::new();

	document
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = Some(60);
			settings.other.insert("theme".into(), Any::from("dark"));
		})
		.unwrap();

	assert_eq!(
		document.get::<Settings>().unwrap(),
		SettingsSchema {
			openid_refresh_token_max_age_seconds: Some(60),
			other: BTreeMap::from([("theme".into(), Any::from("dark"))]),
		}
	);
}

#[test]
fn a_setting_can_be_cleared() {
	let mut document = Document::new();
	document
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = Some(60)
		})
		.unwrap();

	document
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = None
		})
		.unwrap();

	assert_eq!(
		document
			.get::<Settings>()
			.unwrap()
			.openid_refresh_token_max_age_seconds,
		None
	);
}

#[test]
fn removing_an_entry_deletes_it() {
	let mut document = Document::new();
	document
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
			credentials.insert(id(2), credential());
		})
		.unwrap();

	document
		.update::<Credentials>(|credentials| {
			credentials.remove(&id(1));
		})
		.unwrap();

	assert_eq!(
		document
			.get::<Credentials>()
			.unwrap()
			.into_keys()
			.collect::<Vec<_>>(),
		vec![id(2)]
	);
}

#[test]
fn a_change_to_one_section_leaves_the_others_alone() {
	let mut document = Document::new();
	document
		.update::<Keypairs>(|keypairs| {
			keypairs.insert("kid-1".into(), keypair());
		})
		.unwrap();

	document
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();

	assert_eq!(document.get::<Keypairs>().unwrap().len(), 1);
}

// Saving, loading and applying

#[test]
fn load_restores_what_save_wrote() {
	let mut document = Document::new();
	document
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential_with_metadata());
		})
		.unwrap();

	let loaded = Document::load(&document.save()).unwrap();

	assert_eq!(
		loaded.get::<Credentials>().unwrap(),
		document.get::<Credentials>().unwrap()
	);
}

#[test]
fn load_refuses_bytes_that_are_not_a_document() {
	assert!(Document::load(&[0xff, 0xff, 0xff]).is_err());
}

#[test]
fn apply_refuses_bytes_that_are_not_an_update() {
	let mut document = Document::new();

	assert!(document.apply(&[0xff, 0xff, 0xff]).is_err());
}

#[test]
fn an_update_brings_another_device_up_to_date() {
	let (mut phone, mut laptop) = two_devices();

	let added = phone
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();
	laptop.apply(&added).unwrap();

	assert_eq!(
		laptop.get::<Credentials>().unwrap(),
		phone.get::<Credentials>().unwrap()
	);
}

#[test]
fn updates_that_arrive_out_of_order_are_still_applied() {
	let (mut phone, mut laptop) = two_devices();
	let added = phone
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();
	let used = phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();

	laptop.apply(&used).unwrap();
	laptop.apply(&added).unwrap();

	assert_eq!(usage(&laptop, id(1)), 1);
}

#[test]
fn applying_the_same_update_twice_changes_nothing() {
	let (mut phone, mut laptop) = two_devices_with_a_credential();
	let used = phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();

	laptop.apply(&used).unwrap();
	laptop.apply(&used).unwrap();

	assert_eq!(usage(&laptop, id(1)), 1);
}

#[test]
fn apply_reports_the_sections_it_changed() {
	let (mut phone, mut laptop) = two_devices();
	let added = phone
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();

	let changed = laptop.apply(&added).unwrap();

	assert_eq!(changed, vec!["credentials.v1".to_string()]);
}

#[test]
fn apply_reports_nothing_for_an_update_it_already_has() {
	let (mut phone, mut laptop) = two_devices();
	let added = phone
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();
	laptop.apply(&added).unwrap();

	let changed = laptop.apply(&added).unwrap();

	assert!(changed.is_empty());
}

// Writing only what changed

#[test]
fn an_update_that_changes_nothing_writes_nothing() {
	let mut document = Document::new();
	document
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential_with_metadata());
		})
		.unwrap();

	let update = document.update::<Credentials>(|_| {}).unwrap();

	assert!(is_empty(&update));
}

#[test]
fn an_update_to_settings_that_changes_nothing_writes_nothing() {
	let mut document = Document::new();

	let update = document.update::<Settings>(|_| {}).unwrap();

	assert!(is_empty(&update));
}

// Merging changes from two devices

#[test]
fn usage_from_two_devices_is_merged() {
	let (mut phone, mut laptop) = two_devices_with_a_credential();

	let from_phone = phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();
	let from_laptop = laptop
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();
	exchange(&mut phone, &from_phone, &mut laptop, &from_laptop);

	assert_eq!(usage(&phone, id(1)), 2);
	assert_eq!(usage(&laptop, id(1)), 2);
}

#[test]
fn usage_appends_to_what_was_already_there() {
	let (mut phone, mut laptop) = two_devices_with_a_credential();
	let first = phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();
	laptop.apply(&first).unwrap();

	let from_phone = phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();
	let from_laptop = laptop
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();
	exchange(&mut phone, &from_phone, &mut laptop, &from_laptop);

	assert_eq!(usage(&phone, id(1)), 3);
	assert_eq!(usage(&laptop, id(1)), 3);
}

#[test]
fn usage_never_shrinks() {
	let (mut phone, _) = two_devices_with_a_credential();
	phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();

	phone
		.update::<Credentials>(|credentials| {
			credentials.get_mut(&id(1)).unwrap().usage.clear();
		})
		.unwrap();

	assert_eq!(usage(&phone, id(1)), 1);
}

#[test]
fn a_use_on_a_deleted_credential_does_not_bring_it_back() {
	let (mut phone, mut laptop) = two_devices_with_a_credential();

	let deleted = phone
		.update::<Credentials>(|credentials| {
			credentials.remove(&id(1));
		})
		.unwrap();
	let used = laptop
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();
	exchange(&mut phone, &deleted, &mut laptop, &used);

	assert!(phone.get::<Credentials>().unwrap().is_empty());
	assert!(laptop.get::<Credentials>().unwrap().is_empty());
}

#[test]
fn credentials_added_on_two_devices_both_survive() {
	let (mut phone, mut laptop) = two_devices();

	let from_phone = phone
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();
	let from_laptop = laptop
		.update::<Credentials>(|credentials| {
			credentials.insert(id(2), credential());
		})
		.unwrap();
	exchange(&mut phone, &from_phone, &mut laptop, &from_laptop);

	for device in [&phone, &laptop] {
		assert_eq!(
			device
				.get::<Credentials>()
				.unwrap()
				.into_keys()
				.collect::<Vec<_>>(),
			vec![id(1), id(2)]
		);
	}
}

#[test]
fn a_delete_on_one_device_and_an_add_on_another_both_apply() {
	let (mut phone, mut laptop) = two_devices_with_a_credential();

	let deleted = phone
		.update::<Credentials>(|credentials| {
			credentials.remove(&id(1));
		})
		.unwrap();
	let added = laptop
		.update::<Credentials>(|credentials| {
			credentials.insert(id(2), credential());
		})
		.unwrap();
	exchange(&mut phone, &deleted, &mut laptop, &added);

	for device in [&phone, &laptop] {
		assert_eq!(
			device
				.get::<Credentials>()
				.unwrap()
				.into_keys()
				.collect::<Vec<_>>(),
			vec![id(2)]
		);
	}
}

#[test]
fn settings_changed_on_two_devices_both_survive() {
	let (mut phone, mut laptop) = two_devices();

	let from_phone = phone
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = Some(60)
		})
		.unwrap();
	let from_laptop = laptop
		.update::<Settings>(|settings| {
			settings.other.insert("theme".into(), Any::from("dark"));
		})
		.unwrap();
	exchange(&mut phone, &from_phone, &mut laptop, &from_laptop);

	for device in [&phone, &laptop] {
		let settings = device.get::<Settings>().unwrap();
		assert_eq!(settings.openid_refresh_token_max_age_seconds, Some(60));
		assert_eq!(settings.other.get("theme"), Some(&Any::from("dark")));
	}
}

#[test]
fn the_same_setting_changed_on_two_devices_ends_up_the_same_on_both() {
	let (mut phone, mut laptop) = two_devices();

	let from_phone = phone
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = Some(60)
		})
		.unwrap();
	let from_laptop = laptop
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = Some(120)
		})
		.unwrap();
	exchange(&mut phone, &from_phone, &mut laptop, &from_laptop);

	assert_eq!(
		phone.get::<Settings>().unwrap(),
		laptop.get::<Settings>().unwrap()
	);
}

#[test]
fn extension_keys_changed_on_two_devices_both_survive() {
	let (mut phone, mut laptop) = two_devices();
	let namespace = phone
		.update::<Extensions>(|extensions| {
			extensions.insert(
				"org.example".into(),
				BTreeMap::from([("a".into(), "1".into())]),
			);
		})
		.unwrap();
	laptop.apply(&namespace).unwrap();

	let from_phone = phone
		.update::<Extensions>(|extensions| {
			extensions
				.get_mut("org.example")
				.unwrap()
				.insert("b".into(), "2".into());
		})
		.unwrap();
	let from_laptop = laptop
		.update::<Extensions>(|extensions| {
			extensions
				.get_mut("org.example")
				.unwrap()
				.insert("c".into(), "3".into());
		})
		.unwrap();
	exchange(&mut phone, &from_phone, &mut laptop, &from_laptop);

	for device in [&phone, &laptop] {
		assert_eq!(device.get::<Extensions>().unwrap()["org.example"].len(), 3);
	}
}

// Data this client doesn't know about

#[test]
fn fields_this_client_does_not_know_survive_an_update() {
	let (mut phone, _) = two_devices_with_a_credential();
	let newer = raw_update(&phone, |doc| {
		let credentials = doc.get_or_insert_map("credentials.v1");
		let mut txn = doc.transact_mut();
		let Some(Out::YMap(credential)) = credentials.get(&txn, &id(1).to_string())
		else {
			panic!("credential isn't a map");
		};
		credential.insert(&mut txn, "added_later", "value");
	});
	phone.apply(&newer).unwrap();

	phone
		.update::<Credentials>(|credentials| use_once(credentials, id(1)))
		.unwrap();

	let doc = raw(&phone);
	let credentials = doc.get_or_insert_map("credentials.v1");
	let txn = doc.transact();
	let Some(Out::YMap(credential)) = credentials.get(&txn, &id(1).to_string())
	else {
		panic!("credential isn't a map");
	};
	assert_eq!(
		credential.get(&txn, "added_later"),
		Some(Out::Any(Any::from("value")))
	);
}

#[test]
fn sections_this_client_does_not_know_survive_an_update() {
	let mut document = Document::new();
	let newer = raw_update(&document, |doc| {
		let future = doc.get_or_insert_map("future.v1");
		future.insert(&mut doc.transact_mut(), "key", "value");
	});
	document.apply(&newer).unwrap();

	document
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();

	let doc = raw(&document);
	let future = doc.get_or_insert_map("future.v1");
	assert_eq!(
		future.get(&doc.transact(), "key"),
		Some(Out::Any(Any::from("value")))
	);
}

#[test]
fn settings_this_client_does_not_know_are_kept() {
	let mut document = Document::new();
	let newer = raw_update(&document, |doc| {
		let settings = doc.get_or_insert_map("settings.v1");
		settings.insert(&mut doc.transact_mut(), "added_later", "value");
	});
	document.apply(&newer).unwrap();

	document
		.update::<Settings>(|settings| {
			settings.openid_refresh_token_max_age_seconds = Some(60)
		})
		.unwrap();

	assert_eq!(
		document.get::<Settings>().unwrap().other.get("added_later"),
		Some(&Any::from("value"))
	);
}

#[test]
fn get_refuses_an_entry_that_does_not_match_the_schema() {
	let mut document = Document::new();
	let malformed = raw_update(&document, |doc| {
		let credentials = doc.get_or_insert_map("credentials.v1");
		credentials.insert(
			&mut doc.transact_mut(),
			id(1).to_string(),
			"not a credential",
		);
	});
	document.apply(&malformed).unwrap();

	assert!(document.get::<Credentials>().is_err());
}

#[test]
fn update_refuses_a_section_that_does_not_match_the_schema() {
	let mut document = Document::new();
	let malformed = raw_update(&document, |doc| {
		let credentials = doc.get_or_insert_map("credentials.v1");
		credentials.insert(
			&mut doc.transact_mut(),
			id(1).to_string(),
			"not a credential",
		);
	});
	document.apply(&malformed).unwrap();

	let result = document.update::<Credentials>(|credentials| {
		credentials.insert(id(2), credential());
	});

	assert!(result.is_err());
}

// Required schemas

#[test]
fn a_new_document_can_be_written_by_any_client() {
	let document = Document::new();

	assert!(document.can_write(&[]));
}

#[test]
fn can_write_needs_every_required_schema() {
	let mut document = Document::new();
	let required = require(&document, &["credentials.v1", "credentials.v2"]);
	document.apply(&required).unwrap();

	assert!(!document.can_write(&["credentials.v1"]));
	assert!(document.can_write(&["credentials.v1", "credentials.v2"]));
	assert!(document.can_write(&[
		"credentials.v1",
		"credentials.v2",
		"keypairs.v1"
	]));
}

#[test]
fn an_update_from_a_newer_device_can_stop_writing() {
	let mut document = Document::new();
	assert!(document.can_write(&["credentials.v1"]));

	let required = require(&document, &["credentials.v2"]);
	document.apply(&required).unwrap();

	assert!(!document.can_write(&["credentials.v1"]));
}

fn id(n: u128) -> Uuid {
	Uuid::from_u128(n)
}

fn credential() -> CredentialSchema {
	CredentialSchema {
		credential: b"credential".to_vec(),
		metadata: None,
		issuer_identifier: "https://issuer.example".into(),
		credential_configuration_id: "pid".into(),
		batch_id: id(100),
		format: "dc+sd-jwt".into(),
		kid: "kid-1".into(),
		usage: Vec::new(),
	}
}

fn credential_with_metadata() -> CredentialSchema {
	CredentialSchema {
		metadata: Some(vec![
			Metadata {
				kind: "display".into(),
				value: Any::from("Personal ID"),
			},
			Metadata {
				kind: "logo".into(),
				value: Any::from(vec![1u8, 2, 3]),
			},
		]),
		usage: vec![true],
		..credential()
	}
}

fn keypair() -> KeypairSchema {
	KeypairSchema {
		alg: "ES256".into(),
		did: "did:key:example".into(),
		public_key: jwk(&[("kty", "EC"), ("crv", "P-256"), ("x", "x"), ("y", "y")]),
		private_key: jwk(&[("kty", "EC"), ("crv", "P-256"), ("d", "d")]),
	}
}

fn jwk(members: &[(&str, &str)]) -> Any {
	Any::from(HashMap::from_iter(
		members
			.iter()
			.map(|(name, value)| (name.to_string(), Any::from(*value))),
	))
}

fn presentation() -> PresentationSchema {
	PresentationSchema {
		transaction_id: id(200),
		timestamp: 1_700_000_000_000,
		data: b"presentation".to_vec(),
		audience: "https://verifier.example".into(),
		used_credential_ids: vec![id(1), id(2)],
	}
}

fn use_once(credentials: &mut BTreeMap<Uuid, CredentialSchema>, id: Uuid) {
	credentials.get_mut(&id).unwrap().usage.push(true);
}

fn usage(document: &Document, id: Uuid) -> usize {
	document.get::<Credentials>().unwrap()[&id].usage.len()
}

fn two_devices() -> (Document, Document) {
	let phone = Document::new();
	let laptop = Document::load(&phone.save()).unwrap();
	(phone, laptop)
}

fn two_devices_with_a_credential() -> (Document, Document) {
	let mut phone = Document::new();
	phone
		.update::<Credentials>(|credentials| {
			credentials.insert(id(1), credential());
		})
		.unwrap();
	let laptop = Document::load(&phone.save()).unwrap();
	(phone, laptop)
}

/// Sends each device's update to the other.
fn exchange(a: &mut Document, from_a: &[u8], b: &mut Document, from_b: &[u8]) {
	a.apply(from_b).unwrap();
	b.apply(from_a).unwrap();
}

fn is_empty(update: &[u8]) -> bool {
	Update::decode_v1(update).unwrap().is_empty()
}

/// Opens a document's saved state with plain Yrs, to look at or write data
/// the schema doesn't describe.
fn raw(document: &Document) -> Doc {
	let doc = Doc::new();
	doc
		.transact_mut()
		.apply_update(Update::decode_v1(&document.save()).unwrap())
		.unwrap();
	doc
}

/// Makes an update with plain Yrs, as a newer or broken client would.
fn raw_update(document: &Document, write: impl FnOnce(&Doc)) -> Vec<u8> {
	let doc = raw(document);
	let before = doc.transact().state_vector();
	write(&doc);
	doc.transact().encode_state_as_update_v1(&before)
}

fn require(document: &Document, schemas: &[&str]) -> Vec<u8> {
	raw_update(document, |doc| {
		let required = doc.get_or_insert_map("required_schemas");
		let mut txn = doc.transact_mut();
		for schema in schemas {
			required.insert(&mut txn, *schema, true);
		}
	})
}

#[test]
fn array_valued_settings_replace_not_merge() {
	use super::private_data::{PrivateData, Setting};

	// The reviewer's repro (PR #3): setting `prefs` to `["a"]` and then
	// `["b"]` read back `["a"]` — the write path treated every array as
	// the append-only usage log. Only the usage log merges; a setting's
	// array replaces, and the empty array clears it.
	let mut pd = PrivateData::new();
	pd.update_settings(Setting::Other(
		"prefs".into(),
		Any::from_json(r#"["a"]"#).unwrap(),
	))
	.unwrap();
	pd.update_settings(Setting::Other(
		"prefs".into(),
		Any::from_json(r#"["b"]"#).unwrap(),
	))
	.unwrap();
	assert_eq!(
		pd.settings().unwrap().other.get("prefs"),
		Some(&Any::from_json(r#"["b"]"#).unwrap())
	);

	pd.update_settings(Setting::Other(
		"prefs".into(),
		Any::from_json("[]").unwrap(),
	))
	.unwrap();
	assert_eq!(
		pd.settings().unwrap().other.get("prefs"),
		Some(&Any::from_json("[]").unwrap())
	);
}

#[test]
fn array_valued_settings_replace_across_consecutive_updates() {
	use super::private_data::{PrivateData, Setting};

	// The same, twice over: ["a"] -> ["b"] -> ["a","c"] — each write
	// replaces, none appends past what the value says.
	let mut pd = PrivateData::new();
	for value in [r#"["a"]"#, r#"["b"]"#, r#"["a","c"]"#] {
		pd.update_settings(Setting::Other(
			"prefs".into(),
			Any::from_json(value).unwrap(),
		))
		.unwrap();
	}
	assert_eq!(
		pd.settings().unwrap().other.get("prefs"),
		Some(&Any::from_json(r#"["a","c"]"#).unwrap())
	);
}

#[test]
fn a_usage_log_over_the_cap_is_refused_before_the_allocation() {
	use super::private_data::{
		Credential, MAX_RECORDED_PRESENTATIONS, PrivateData,
	};
	use crate::deps::test_crypto::TestCrypto;
	use crate::resources::CoreError;

	// PR #3's review round 3: a type-valid u32::MAX is still an
	// allocation bomb (the log materializes one bool per recorded
	// presentation), so the cap is enforced BEFORE the document write —
	// the typed refusal, never the four-gigabyte vec.
	let credential = |usage: u32| Credential {
		credential: b"credential".to_vec(),
		metadata: Vec::new(),
		issuer_identifier: "https://issuer.example".into(),
		credential_configuration_id: "pid".into(),
		batch_id: id(100),
		format: "dc+sd-jwt".into(),
		kid: "kid-1".into(),
		usage,
	};
	let mut pd = PrivateData::new();
	let crypto = TestCrypto::new(&[1; 32]);

	let error =
		pollster::block_on(pd.add_credential(&crypto, credential(u32::MAX)))
			.unwrap_err();
	assert_eq!(error.code(), "invalid_input");
	let error = pollster::block_on(
		pd.add_credential(&crypto, credential(MAX_RECORDED_PRESENTATIONS + 1)),
	)
	.unwrap_err();
	assert_eq!(error.code(), "invalid_input");

	// The boundary itself is accepted — the refusal is strictly the
	// over-cap side (`>` in the guard, never `>=`). Materializing a full
	// million-entry log through the document's JSON round-trip is minutes
	// in a debug build, so the at-cap store is not exercised here.
}

#[test]
fn the_refresh_token_max_age_parses_json_not_bare_digits() {
	use super::private_data::Setting;

	// Whitespace around the token is JSON; a leading `+` is not.
	let max_age = |json: &str| {
		Setting::from_parts("openid_refresh_token_max_age_seconds".into(), json)
	};
	assert!(matches!(
		max_age("3600").unwrap(),
		Setting::OpenidRefreshTokenMaxAgeSeconds(Some(3600))
	));
	assert!(matches!(
		max_age(" 3600 ").unwrap(),
		Setting::OpenidRefreshTokenMaxAgeSeconds(Some(3600))
	));
	assert!(matches!(
		max_age("null").unwrap(),
		Setting::OpenidRefreshTokenMaxAgeSeconds(None)
	));
	assert!(matches!(
		max_age(" null ").unwrap(),
		Setting::OpenidRefreshTokenMaxAgeSeconds(None)
	));
	assert!(max_age("+3600").is_err(), "a leading + is not JSON");
	assert!(
		max_age("\"3600\"").is_err(),
		"a JSON string is not a number"
	);
	assert!(
		max_age("3600.5").is_err(),
		"a fraction is not a whole number"
	);
	assert!(max_age("an hour").is_err(), "not JSON at all");

	let other = Setting::from_parts("engine.mode".into(), r#""local""#).unwrap();
	assert!(matches!(
		&other,
		Setting::Other(name, value)
			if name == "engine.mode" && *value == Any::from_json(r#""local""#).unwrap()
	));
	assert!(Setting::from_parts("engine.mode".into(), "not json").is_err());
}
