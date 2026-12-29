# Teecryptor integration reference

Teecryptor decrypts a cofhe ciphertext to a value, or seals that value to a
recipient's key. You send a ciphertext handle, plus an access permission when
you ask for a sealed value. You receive the plaintext, or a sealed box, and a
signature.

Write your client in any language. This guide gives the model and points to the
code for the exact shapes. The code is the source of truth; read it there rather
than a copy that can drift.

## Endpoints

Routes are wired in `src/main.rs`; the handlers and every request and response
type are in `src/http.rs`.

- `POST /decrypt`, `POST /sealoutput` — v1, synchronous.
- `POST /v2/decrypt`, `POST /v2/sealoutput` — v2, synchronous. The result is
  in the POST response. The old async polls, `GET /v2/decrypt/{id}` and
  `GET /v2/sealoutput/{id}`, are deprecated and return 404 through the load
  balancer. A direct caller still reaches them until the handlers are removed.
- `GET /signerAddress` — the address that signs responses.
- `GET /healthz` — readiness.

The request body and each response shape are the Rust types in `src/http.rs`.

## Permissions (ACP)

A `/sealoutput` request carries an **ACP** — cofhe's Permit V3 access object.
The result is sealed to the ACP's `sealingKey`.

`/decrypt` and `/v2/decrypt` return the plaintext unsealed, so they serve only
handles the contract marked publicly decryptable (`FHE.allowPublic`). They
ignore an `acp` field. A handle that is not public returns
`403 not_publicly_allowed`. To read a private value, call `/sealoutput`. To
publish a value on-chain, the contract must first call `FHE.allowPublic`: only
`/decrypt` returns the signed plaintext that `FHE.publishDecryptResult` takes.

You sign an ACP with EIP-712 `signTypedData`. Two facts a client must get right:

- Sign against the **ACL contract**, not the TaskManager.
- The `scope` field selects what the permission covers: everything, a
  list of contracts, or specific handles.

The ACP object, the EIP-712 domain, and the typed-data types are in
`src/permit.rs`.

## Ciphertext

You reference a ciphertext by **handle**, not by sending its bytes. A handle is
exactly 32 bytes: 64 hex digits, with or without a `0x` prefix. Teecryptor
rejects any other length with `400 bad_request`. It does not pad a short
handle or truncate a long one.

Teecryptor fetches the stored **compressed** ciphertext from cofhe's ct-server
(`POST /GetStoredCt`) and decrypts that form. The fetch is in `src/ct_source.rs`;
the accepted form and the type mapping are in `src/decrypt.rs`.

## Response signature

A successful response includes a signature over the result, which a contract
verifies on-chain. The exact bytes that are signed are built in `src/signing/`
(`message_builder.rs` and `service.rs`).

The signature's last byte is a raw recovery id (0 or 1) by default. Send the
header `x-signature-v-format: evm` to get 27 or 28, which on-chain
verification needs.

## Sealed output

`/sealoutput` returns the value inside a NaCl `crypto_box`, sealed to the
32-byte X25519 public key you supply. The box layout and encoding are in
`src/seal.rs`.

## Errors

A failure returns a status code and a JSON body that carries the stable error
code and nothing else. v2 returns `{ "error": "<code>" }`. v1 also repeats the
code as `error_message`, the key old v1 clients surface. Internal detail stays
in the server log. Some codes are retryable and some are terminal. The codes
and how they map to HTTP are in `src/error.rs` and `src/http.rs`.
