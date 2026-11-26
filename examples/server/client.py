#!/usr/bin/env -S uv run --script
# /// script
# requires-python = '>=3.10'
# dependencies = ['rich>=13', 'cbor2>=6', 'requests>=2']
# ///

import base64
from hashlib import sha256
from cbor2 import dumps, loads
import requests

initial_list = requests.get(
	url="http://localhost:1337/private-data/chain",
	headers={
		"X-Account": "alice",
		"Accept": "application/cbor"
	}
)
initial_list.raise_for_status()

content_type = initial_list.headers.get("Content-Type", "")
if not initial_list.content:
	content = []
elif "application/cbor" in content_type:
	content = loads(initial_list.content)
else:
	content = initial_list.json()

if content:
	last_entry = content[-1]
	raw_cbor = base64.b64decode(last_entry) if isinstance(last_entry, str) else last_entry
	decoded_item = loads(raw_cbor)
	body = decoded_item["body"]
	prev = sha256(body).digest()
	print("Prev hash:", prev.hex())
else:
	prev = None

# Rust's serde writes [u8; 32] as an array of 32 numbers, not a byte string.
step_body = dumps(
	{
		"prev": list(prev) if prev is not None else None,
		"passkeys": [
			{
				"credential_id": b"helowewe",
				"prf_input": b"fake-prf-input",
				"hkdf_input": b"fake-hkdf-input",
				"chain_signing_public_key": b"fake-chain-signing-public-key",
				"chain_signing_private_key_encrypted": b"fake-chain-signing-private-key",
				"data_signing_public_key": b"fake-data-signing-public-key",
				"data_signing_private_key_encrypted": b"fake-data-signing-private-key",
				"ecdh_public_key": b"fake-ecdh-public-key",
				"ecdh_private_key_encrypted": b"fake-ecdh-private-key",
			}
		],
	},
	canonical=True,
)

packed_step = dumps(
	{
		"body": step_body,
		"signatures": [
			{
				"credential_id": b"helowewe",
				"sig": b"aow8ye987waye8waye98awe",
			}
		],
	},
	canonical=True,
)

res = requests.put(
	url="http://localhost:1337/private-data/chain",
	headers={
		"X-Account": "alice",
		"Content-Type": "application/cbor"
	},
	data=packed_step
)

print("PUT status:", res.status_code)
print("PUT response:", res.content)
