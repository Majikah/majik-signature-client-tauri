# @majikah/majik-signature-client-tauri

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-signature-client-tauri) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature-client-tauri) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature-client-tauri)](https://badge.socket.dev/npm/package/@majikah/majik-signature-client-tauri) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

TypeScript facade over `tauri-plugin-majik-signature-client`. Extends `MajikKeyClientTauri` (accounts, lock/unlock,
passphrases, synchronous read-model and its events) and adds crypto-agile key registry and encrypted MJKKEY transfer,
contacts, groups, stamps, logs, preferences, signing and verification, seals, signature maps, backups, and native-path streaming.

```ts
const majik = await MajikSignatureClientTauri.open({ onUnlockRequested: askForPassphrase });

const signed = await majik.signFileVersioned({
  input: { path: "C:\\docs\\contract.pdf" },
  output: { path: "C:\\docs\\contract.signed.pdf" },
});
const result = await majik.verifyFileVersioned({
  input: { path: signed.file.path! },
  options: { v2: { expectedSigners: [{ accountId: majik.getActiveAccountId()! }] } },
});

// Optional additional algorithms; the mandatory core account keys are always included.
await majik.createAccount({
  mnemonic,
  passphrase,
  keys: ["pq:ml-kem-1024", "pq:ml-dsa-65"],
});

await majik.withSigningSession(undefined, async () => { /* several signs, one unlock */ });
majik.onSig("new-stamp", (stamp) => {});
```
Files: pass `{ path }` (Rust reads/validates; nothing large crosses IPC) or, for small blobs, `await toFileInput(blob)`.
Results: `output.path` writes to disk; otherwise read `outputBytes(result.file)` / `outputBlob(...)`.
Errors are `MajikKeyClientError` with `.kind` (`unlockRequired`, `fileNotFound`, `fileNotAFile`, `fileUnreadable`, `fileEmpty`,
`fileTooLarge`, `fileInvalid`, `fileExists`, `fileWriteFailed`, ...).

## Crypto-agile account keys and MJKKEY

The facade exposes the plugin's crypto-agile key registry. `KeyId` is an open string type so new
namespaced algorithms can be added without waiting for a TypeScript union update. Registry reads
return algorithm identifiers, public metadata and public keys only; private key material remains
inside Rust.

```ts
const supported = await majik.getSupportedKeyIds();
const accountKeys = await majik.listAccountKeys(accountId);
const hasMlDsa = await majik.hasAccountKey(accountId, "pq:ml-dsa-87");

await majik.addAccountKeys({
  id: accountId,
  keyIds: ["pq:ml-dsa-65"],
  mnemonic,
  passphrase,
});

const encryptedAccount = await majik.exportAccountMJKKEY(accountId);
// Export locks and persists the source account.
const imported = await majik.importAccountMJKKEY(encryptedAccount, {
  label: "Imported account",
});
// Imported accounts remain locked until explicitly unlocked.
```

The optional `keys` field is also available on `createAccount()`,
`importAccountFromMnemonicBackup()`, `replaceAccountFromMnemonicBackup()` and
`replacePassphrase()`. These APIs allow additional algorithms to be selected during account
creation and recovery; the mandatory core account keys remain included.

`addAccountKeys()` requires both the account mnemonic and passphrase as proofs. Keep those
JavaScript strings short-lived and never log or persist them. MJKKEY import/export transfers the
encrypted account container; it is not a plaintext private-key export.

## Version-aware buffered signing and verification (2.3.2)

The facade exposes additive methods backed by the Rust client's version-aware buffered IPC. New signing methods default to V2; pass `protocolVersion: 1` and a `v1` options object only when legacy wire compatibility is required.

```ts
const signedText = await majik.signTextVersioned({
  text: "Approve the attached agreement",
  options: {
    v2: {
      algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
      hashAlgorithm: "hash:sha-512",
    },
  },
});

const textCheck = await majik.verifyTextVersioned({
  text: "Approve the attached agreement",
  signature: signedText.serialized,
  target: { accountId: majik.getActiveAccountId()! },
});

const signedFile = await majik.signFileVersioned({
  input: { path: "C:\\docs\\contract.pdf" },
  output: { path: "C:\\docs\\contract.signed.pdf" },
  options: { v2: { algorithms: ["classic:ed25519", "pq:ml-dsa-87"] } },
});

const fileCheck = await majik.verifyFileVersioned({
  input: { path: signedFile.file.path! },
  options: { v2: { expectedSigners: [{ accountId: majik.getActiveAccountId()! }] } },
});
```

The corresponding APIs are `signTextVersioned`, `verifyTextVersioned`,
`signFileVersioned`, `signFileDetachedVersioned`, and `verifyFileVersioned`.
Embedded verification can auto-detect V1/V2. Detached verification requires a selected
protocol version, either directly or through its V1/V2 options. The returned V2
verification object retains per-signer results and policy, revision-chain and seal integrity
rather than being reduced to the legacy V1 result shape.

The V2 facade also exposes `canAnchorV2File()`, `registerV2ChainAnchor()`, `extractV2Signatures()`,
`stripV2Signature()`, embedded/detached chain verification, embedded/detached revision-archive
verification, and embedded/detached signer-order verification. These verification methods require
independent expected-signer descriptors unless `allowEmbeddedSigners: true` is explicitly selected.
That override accepts self-asserted embedded keys and must not be treated as independent identity proof.

Buffered V2 signing preserves `sessionContextHash` through a dedicated native command when the caller supplies an independently established digest. TSA token attachment is reserved for detached V2 signing and requires a matching trusted TSA signer reference.

The facade also provides `inspectV2File()` to retrieve V2 envelope metadata, allowlists, signatories,
issuer information, chain anchors, signature records, status flags and seal integrity in one
response. `sealV2File()` writes a V2 integrity seal and returns either an output path or inline bytes.
Inspection remains distinct from signer authentication; use the dedicated verification methods for
cryptographic signer verification.

The record-level APIs `parseVersionedSignature()`, `deserializeVersionedSignature()`, and
`parseVersionedSignatureCbor()` perform structural parsing only. Use
`verifyVersionedSignature()` when the original bytes are available,
`verifyVersionedCommitment()` when only the signed commitment is available, or
`verifyVersionedDigest()` when the caller has independently established the digest.
Every verification method requires independent expected-signer material; embedded keys alone
are not identity proof. Commitment and digest modes do not prove that original content bytes are
available or intact.

Buffered `FileInput` operations, including version-aware signing and verification, load the file bytes
into memory and remain subject to the native client's 1 GiB buffered-input limit. For multi-gigabyte
files, use the native-path streaming methods described below.

For a workflow that must write a legacy V1 file, select it explicitly:

```ts
const legacySigned = await majik.signFileVersioned({
  input: { path: "C:/docs/contract.pdf" },
  options: { protocolVersion: 1, v1: { contentType: "application/pdf" } },
});
```

The existing unversioned buffered methods remain V1 compatibility operations in this release.
Native-path streaming continues to use its existing V2-default APIs and explicit V1 compatibility
methods.

## Native plugin compatibility

This facade release requires the matching `tauri-plugin-majik-signature-client 2.3.2`
contract and the published `majik-signature-client 2.3.2` Rust crate. The facade queries
`get_contract_info` during initialization and checks API version, contract version,
command count and required feature flags. Older plugins and partial command surfaces fail
initialization with an explicit compatibility error instead of silently failing later when
a V2 method is called. The current native contract reports 198 commands.

The 2.3.2 buffered V2 surface includes versioned record parsing/verification, V2 inspection
and seals, chain/revision/order workflows, V2 embedded batch signing, mixed V1/V2 batch
verification, detached TSA attachment, SignRoom session operations, V2 TSA sign/verify,
and detached MJKSMAP signing/verification. Embedded signer keys remain self-asserted;
identity-sensitive methods accept independent account/contact/expected-signer references.

If your Tauri application uses a restrictive capability allowlist, grant the individual permissions
needed by the operations your webview calls:

- `majik-signature-client:allow-supported-key-ids`
- `majik-signature-client:allow-list-account-keys`
- `majik-signature-client:allow-has-account-key`
- `majik-signature-client:allow-has-account-keys`
- `majik-signature-client:allow-add-account-keys`
- `majik-signature-client:allow-export-account-mjkkey`
- `majik-signature-client:allow-import-account-mjkkey`

The plugin's `majik-signature-client:default` permission already enables its full command surface.
Use the narrower per-command permissions when granting only the minimum required access.

## Native-path streaming

For multi-gigabyte files, use the streaming methods instead of the legacy `FileInput` methods.
They pass native paths directly to Rust and return metadata rather than materializing file bytes
in the webview.

```ts
const operationId = crypto.randomUUID();
const unsubscribe = majik.onStreamProgress((progress) => {
  if (progress.operationId === operationId) {
    console.info(progress.bytesProcessed, progress.totalBytes);
  }
});

const signed = await majik.signFileEmbeddedStream({
  operationId,
  inputPath: "C:\\docs\\large-video.mov",
  outputPath: "C:\\docs\\large-video.signed.mov",
  streaming: { chunkSize: 4 * 1024 * 1024 },
});

unsubscribe();
console.info(signed.output.path, signed.output.sizeBytes);
```

The facade also exposes `signFileDetachedStream`,
`signFileEmbeddedStreamWithPrior`, `signFileDetachedStreamWithPrior`,
`verifyFileEmbeddedStream`, and `verifyFileDetachedStream`. Revision methods take
`priorFilePath`; they do not accept an in-memory prior file. Use `cancelStream(operationId)`
to request cancellation, and `onStreamProgress()` to observe progress. A progress event contains
`operationId`, `bytesProcessed`, and nullable `totalBytes`; it is delivered on the dedicated
`majik-signature-client:stream-progress` channel to avoid unnecessary read-model refreshes.

### Protocol version and V2 options (2.3.1)

Native-path embedded and detached single-file streaming defaults to signature protocol V2. The V2 prior-path revision and native-path MJKSMAP batch methods are available with the aligned Rust client and native plugin 2.3.1. Each `StreamingSignResult` carries `protocolVersion` and the full V1 or V2 signature JSON record.

- Omit `protocolVersion` or set it to `2` for V2 signing and version-aware V2 verification.
- Set `protocolVersion: 1` to explicitly use legacy V1 signing or verification.
- V2 signing options belong under `v2`: `algorithms`, `hashAlgorithm`, `policy`, `expectedSigners`, `fileVersion`, `existingEnvelope`, and, for detached signing, `tsa` / `trustedTsaSigner`.
- V2 verification accepts algorithm-indexed signer references under `v2.expectedSigners`. Its result preserves per-signer `keySource`, policy integrity, revision-chain integrity, seal integrity, and whether the current file matches the latest recorded content.
- Embedded keys are self-asserted, not identity proof. Supply a trusted `target.accountId`, `target.contactId`, or `v2.expectedSigners` for identity-sensitive verification. Address-based verification is available only through explicit V1 compatibility.
- The original `signFileEmbeddedStreamWithPrior`, `signFileDetachedStreamWithPrior`, `signBatchDetachedPathsStream` and `verifyMjksMapPathsStream` methods remain V1 compatibility workflows.
- Use `signFileEmbeddedStreamWithPriorV2`, `signFileDetachedStreamWithPriorV2`, `signBatchDetachedPathsStreamV2` and `verifyV2MjksMapPathsStream` for V2 native-path operations.


Streaming options accept a preferred `chunkSize` between 64 KiB and 64 MiB. Omit it or set it to `null` to use the native system recommendation. Allocation failures automatically retry with the system recommendation and progressively smaller sizes; set `strictChunkSize: true` to disable fallback. The automatic recommendation is capped at 64 MiB, while 64 MiB is the maximum explicit override. Signing writes atomically to `outputPath`; `overwrite` defaults to `false`. The detached envelope input remains separately bounded by Rust.

Use `getSystemProfile()` and `getRecommendedStreamingConfig()` to inspect the native resource profile and current recommendation. Streaming commands resolve their own recommendation at operation start, so callers do not need to query it before every operation. Progress updates include the effective chunk size, attempt number and whether adaptive fallback is active.


Subclass it for online features (`MajikSignatureClientDatabase`): `this.invoke()` for any command, your own axios layer on top.
`npm ci` installs the published peer and development dependencies; `npm run typecheck`, `npm test` and `npm run build` validate the facade package.



## Additional buffered V2 batch, session, TSA and MJKSMAP IPC

The remaining 2.3.2 buffered V2 operations are exposed through dedicated commands:

- `batch_sign_files_versioned` signs a bounded list of embedded V2 files with per-file output targets and independent per-file failure results.
- `batch_verify_files_versioned` identifies each input as V1 or V2, verifies each protocol with its appropriate trusted-signer input, and preserves request order and per-file failures.
- `sign_file_detached_versioned_with_tsa` carries both the V2 timestamp token and the independently trusted TSA signer; the token and trust input must be supplied together.
- `sign_file_versioned_with_session_context` preserves the caller-established tagged `sessionContextHash` for buffered embedded V2 signing.
- `sign_session_file_v2` and `verify_session_file_v2` implement SignRoom participant signing and authoritative session-context/public-key verification.
- `sign_tsa_v2` and `verify_tsa_v2` issue and verify V2 timestamp-authority tokens. Verification reports cryptographic validity separately from independent TSA trust.
- `sign_batch_detached_v2` supports V2 MJKSMAP or separate-sidecar output. `verify_files_from_v2_mjksmap` checks supplied files against a validated V2 map.

The new `get_contract_info` command returns the API version, contract version, command count and supported feature flags. The TypeScript facade checks this response during initialization and rejects an older or incomplete native plugin contract before accepting calls. The current 2.3.2 contract reports 198 commands.

Embedded signer keys remain self-asserted. Provide independent account/contact/expected-signer material for identity-sensitive verification. Embedded keys may be used only when the caller explicitly opts into that trust model. The V2 session verifier requires authoritative session contexts and trusted signer keys; it does not derive trust from the signature envelope.

Buffered file operations remain capped at 1 GiB aggregate bytes for batch operations and should not be used for multi-gigabyte inputs. Use the native-path streaming methods for large files. V2 MJKSMAP anchor registration records an externally confirmed anchor; it does not submit a blockchain transaction.

## Native-path streaming batches (V1 and V2)

Version 1.6.0 exposes the Rust client's detached batch signing and MJKSMAP streaming verification. Source file bytes stay on disk and do not cross webview IPC.

```ts
const unsubscribe = majik.onStreamProgress((progress) => {
  // Batch progress also includes fileIndex, totalFiles and the manifest path.
  console.info(progress.path, progress.bytesProcessed, progress.totalBytes);
});

const signed = await majik.signBatchDetachedPathsStream({
  operationId: crypto.randomUUID(),
  inputs: [
    { manifestPath: "contracts/nda.pdf", sourcePath: "C:/docs/nda.pdf" },
    { manifestPath: "media/demo.mov", sourcePath: "C:/media/demo.mov" },
  ],
  mapOutputPath: "C:/output/contracts.mjksmap",
  options: { mode: "map", continueOnError: true },
  streaming: { chunkSize: 4 * 1024 * 1024, maxBytesPerFile: 10 * 1024 * 1024 * 1024 },
});

const verification = await majik.verifyMjksMapPathsStream({
  operationId: crypto.randomUUID(),
  mapPath: "C:/output/contracts.mjksmap",
  inputs: [
    { manifestPath: "contracts/nda.pdf", sourcePath: "C:/docs/nda.pdf" },
    { manifestPath: "media/demo.mov", sourcePath: "C:/media/demo.mov" },
  ],
  target: { accountId: majik.getActiveAccountId()! }, // trusted key required
  streaming: { chunkSize: 4 * 1024 * 1024 },
});

unsubscribe();
```

### V2 native-path revisions and batches (2.3.1)

The V2 APIs use distinct methods and IPC commands so existing V1 callers are not silently switched to another protocol. V2 batch verification accepts independently trusted account/contact/algorithm-indexed signer references. Embedded signer keys are self-asserted, so use `allowEmbeddedSigners: true` only when that trust model is acceptable.

```ts
await majik.signFileEmbeddedStreamWithPriorV2({
  operationId: "revision-v2",
  inputPath: "C:/contracts/revision-2.pdf",
  outputPath: "C:/contracts/revision-2.signed.pdf",
  priorFilePath: "C:/contracts/revision-1.signed.pdf",
});

const signed = await majik.signBatchDetachedPathsStreamV2({
  operationId: "batch-sign-v2",
  inputs: [{ manifestPath: "nda.pdf", sourcePath: "C:/contracts/nda.pdf" }],
  mapOutputPath: "C:/output/nda.mjksmap",
  options: { algorithms: ["classic:ed25519", "pq:ml-dsa-87"] },
});
const verified = await majik.verifyV2MjksMapPathsStream({
  operationId: "batch-verify-v2",
  mapPath: signed.map!.path,
  inputs: [{ manifestPath: "nda.pdf", sourcePath: "C:/contracts/nda.pdf" }],
  v2: { expectedSigners: [{ accountId: "trusted-account" }] },
});
```

Detached V2 prior-path revisions require `v2.existingEnvelope` with the previous detached MJKSIG sidecar. The native Rust client currently does not attach TSA tokens during these prior-path revisions. V2 map verification supports `requiredAlgorithms` as an exact algorithm-set requirement, `mimeType` as a fallback only when an input has no explicit override, and `forceFallback` to select generic universal-trailer canonicalization.

Separate output mode requires `outputDir` instead of `mapOutputPath` and writes unique numbered sidecars. Streaming MJKSMAP verification requires a trusted account, contact or address key; it does not use self-reported keys. Batch input is limited to 10,000 files, 4,096 UTF-16 code units per native or manifest path, 1,024 code units per MIME value, and 8 MiB of aggregate path/MIME metadata. The map file is limited to 64 MiB. Chunk sizes are 64 KiB–64 MiB. `maxBytesPerFile` is optional; omitting it does not impose an arbitrary total source-size cap.

The TypeScript facade performs early checks for paths, operation IDs, metadata, chunk sizes, duplicate manifest aliases, batch counts and trusted verification targets. The Rust plugin repeats validation because IPC arguments are untrusted. Native paths are not sandboxed by this package; the host app must configure Tauri capabilities and OS permissions.
## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---
## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

## About the Developer

- **Developer**: Josef Elijah Fabian
- **GitHub**: [https://github.com/jedlsf](https://github.com/jedlsf)
- **Project Repository**: [https://github.com/Majikah/majik-signature-client-tauri](https://github.com/Majikah/majik-signature-client-tauri)

---

## Contact

- **Business Email**: [business@thezelijah.world](mailto:business@thezelijah.world)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)