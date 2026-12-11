# Fork record

This `patch-d5d2043a` branch is a linear series above upstream `d5d2043a5bdbce136ca089aa1e36812c8b3e56c6`.

## Carried series

- `e27d68862da659d89a828c6cf69031907fe7b951` patches secp256k1 and secp256k1-sys to one fork source in the root, `benches` and `bitcoin/embedded` manifests, and maps the new typed parse errors to the existing public variants; the locks record that source and its required minimum dependencies.
- `14257d9323c6e2bce993cd08dc7dd48a28ae38e6` moves those patches to the secp fork's owned-secret revision; `Xpriv`, `XprivParts` and `EncodedXpriv` lose `Copy`, while child derivation borrows a secret tweak instead of converting it to a public scalar.
- `5cb2d4b907aaca748f7cb88af4dc7f7ed2717b8b` makes diagnostics for private-key carriers constant, removes implicit `Display` from `Xpriv` and `EncodedXpriv`, and provides explicit base58 exports; serde keeps the same text and binary forms, and local parse and export arrays are erased on ordinary exits.
- `24468ce45a495f08148bbe4001b291006a9b0410` erases the BIP32 HMAC outputs after key derivation without a by-value HMAC copy in `ChainCode::from_hmac` and removes an extra WIF key copy; `key_expression/src/bip32/mod.rs` and `crypto/src/key.rs` carry those changes.

## Source and notices

This repository contains Rust sources and no bundled secp256k1 C tree; `Cargo.toml`, `benches/Cargo.toml` and `bitcoin/embedded/Cargo.toml` select the separate secp fork at `8e970eb7d90277a67349b8e35c472e2c62da0973`, a revision on that fork's branch; the record that branch carries describes its native source and patches.

The root `LICENSE` states CC0-1.0, as does every Cargo manifest that declares a licence; source-local notices remain with their files.

## Limits

The series does not erase the retained `ChainCode` or the HMAC engine's consumed input; `key_expression/src/bip32/mod.rs` still defines `ChainCode` as `Copy`.

Explicit base58 and WIF text returned to a caller belongs to that caller, and the base58 formatter's partially initialized text buffer is not erased by this series; the erasures reach named local arrays on ordinary exits and an owned key's final location when dropped, not copies left by moves or other compiler-created copies.
