# Changelog

## 2.3.2

- Align the facade with `tauri-plugin-majik-signature-client 2.3.2` and the published Rust client 2.3.2.
- Add typed V2-default, explicit-V1 buffered text and file signing methods plus version-aware text and file verification methods.
- Preserve V1/V2 signature records, algorithm-tagged V2 hashes and complete V2 file-integrity results across the Tauri IPC boundary.
- Add typed record parsing and trust-explicit verification, V2 inspection/sealing, chain/revision/order/anchor/extraction/strip methods, and discriminated V1/V2 verification results.
- Add V2 embedded batch signing, mixed V1/V2 batch verification, SignRoom session sign/verify, TSA sign/verify, detached MJKSMAP map/separate sign/verify, and lossless detached TSA/session-context routing.
- Add a startup plugin compatibility handshake for API/contract 2.3.2, 198 commands and required feature flags.
- Add payload-mapping, preflight-rejection and incompatible-plugin tests; document trust boundaries and buffered 1 GiB limits.


## 2.3.1

- Align the facade with `tauri-plugin-majik-signature-client 2.3.1` and the published Rust client 2.3.1.
- Add explicit V2 native-path prior-file revision methods for embedded and detached signatures.
- Add typed V2 MJKSMAP batch signing and verification options, including algorithm selection, trusted signer resolution, embedded-key opt-in, MIME fallback and exact algorithm-set policy.
- Preserve original prior-path and native-path batch methods as V1 compatibility APIs.
- Add V2 IPC mapping and preflight validation coverage.

## 2.3.0

- Align the TypeScript facade with `tauri-plugin-majik-signature-client 2.3.0` and the published Rust client 2.3.0.
- Make native embedded and detached single-file streaming V2-default while preserving explicit V1 selection through `protocolVersion: 1`.
- Add typed algorithm-agile V2 signer, hash, policy, file-version and TSA streaming options.
- Return protocol-tagged signing results and the complete V2 file-verification integrity result.
- Add V2 IPC mapping and preflight validation tests; document compatibility boundaries for prior-path revisions and native-path MJKSMAP batches.
## 2.2.0

- Align the TypeScript facade with `tauri-plugin-majik-signature-client` 2.2.0.
- Expose the crypto-agile key registry: supported IDs, account inventory, key-presence checks and key addition.
- Expose encrypted MJKKEY account import/export with byte-safe IPC serialization and read-model refresh after mutations.
- Allow additional registry algorithms to be selected during account creation, mnemonic-backup import/replacement and passphrase recovery.
- Add typed registry/transfer DTOs, preflight validation, command-mapping tests and updated security guidance.

## 1.6.0

- Align the facade package version with the Rust client and Tauri plugin at 1.6.0.
- Expose native detached batch signing and trusted-key MJKSMAP streaming verification.
- Add bounded client-side IPC preflight checks and adversarial boundary tests.
- Align streaming chunk limits with the Rust client's 64 MiB maximum.
- Expand JSDoc, wire DTO documentation, README usage and the facade-specific SECURITY.md.

## 1.5.1 - 2026-11-27

- Add native system-profile and recommended-streaming-configuration methods.
- Support optional/null chunk-size overrides up to 128 MiB, with automatic mode when omitted.
- Add strict override mode and retry-aware progress metadata.
- Document adaptive allocation fallback and the system recommendation policy.

