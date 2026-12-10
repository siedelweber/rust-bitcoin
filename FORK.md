# Fork record

This `patch-37c15a24` branch is a linear series above upstream `37c15a244ecd0e27cff8a01b1900b58f3cba7749`.

## Carried series

- `e6be2e6cf421c0579c082027253f0f588a5b011f` patches secp256k1 and secp256k1-sys to one fork source in the root, `benches` and `bitcoin/embedded` manifests, and maps the new typed parse errors to the existing public variants; the locks record that source and its required minimum dependencies.
- `31e17822f21ba131eda0b586b9c06305fedfa2ad` moves those patches to the secp fork's owned-secret revision; `Xpriv`, `XprivParts` and `EncodedXpriv` lose `Copy`, while child derivation borrows a secret tweak instead of converting it to a public scalar.
- `882f98ffce25ba361e5fb29008a7f29b0c279819` makes diagnostics for private-key carriers constant, removes implicit `Display` from `Xpriv` and `EncodedXpriv`, and provides explicit base58 exports; serde keeps the same text and binary forms, and local parse and export arrays are erased on ordinary exits.
- `e78b19e36be6f198c117e174519edb9ac5e8592a` erases the BIP32 HMAC outputs after key derivation and removes an extra WIF key copy; `key_expression/src/bip32/mod.rs` and `crypto/src/key.rs` carry those changes.

## Source and notices

This repository contains Rust sources and no bundled secp256k1 C tree; `Cargo.toml`, `benches/Cargo.toml` and `bitcoin/embedded/Cargo.toml` select the separate secp fork at `bb5d882fef10d460e39992e5351e5b5095e5b429`, a revision on that fork's branch; the record that branch carries describes its native source and patches.

The root `LICENSE` states CC0-1.0, as does every Cargo manifest that declares a licence; source-local notices remain with their files.

## Limits

The series does not erase the retained `ChainCode` or the HMAC engine's consumed input; `key_expression/src/bip32/mod.rs` still defines `ChainCode` as `Copy`.

Explicit base58 and WIF text returned to a caller belongs to that caller, and the base58 formatter's partially initialized text buffer is not erased by this series; the erasures reach named local arrays on ordinary exits and an owned key's final location when dropped, not copies left by moves or other compiler-created copies.
