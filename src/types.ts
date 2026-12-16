/**
 * Wire types for the signature plugin (camelCase JSON). They mirror the native IPC DTOs.
 * Versioned records and verification results use explicit protocol-specific structures.
 * Json remains for intentionally open-ended extension metadata and nested native records
 * whose schema is not part of the stable facade contract.
 */

import type {
  BackupAccountOptions as BaseBackupAccountOptions,
  CreateAccountOptions as BaseCreateAccountOptions,
  CreatedAccount,
  MajikContactMeta,
  MajikKeyJson,
  ReplacePassphraseOptions as BaseReplacePassphraseOptions,
  SerializedMajikContact,
} from "@majikah/majik-key-client-tauri";

export type { CreatedAccount, MajikContactMeta, MajikKeyJson, SerializedMajikContact };

/** Canonical, namespaced algorithm identifier (for example, `pq:ml-dsa-87`). */
export type KeyId = string;

/** Account creation options with optional additional crypto-agile algorithms. */
export interface CreateAccountOptions extends BaseCreateAccountOptions {
  /** Additional registry algorithms; the mandatory core account keys are always included. */
  keys?: KeyId[];
}

/** Mnemonic-backup import/replacement options with optional additional algorithms. */
export interface BackupAccountOptions extends BaseBackupAccountOptions {
  /** Additional registry algorithms; existing supported algorithms are preserved. */
  keys?: KeyId[];
}

/** Passphrase-replacement options with optional additional algorithms. */
export interface ReplacePassphraseOptions extends BaseReplacePassphraseOptions {
  /** Additional registry algorithms; existing supported algorithms are preserved. */
  keys?: KeyId[];
}

/** Public, non-secret metadata returned by the native key registry. */
export interface KeyInfo {
  id: KeyId;
  family: "classic" | "pq" | "web3";
  purpose: "kem" | "key-agreement" | "signature" | "wallet";
  kind: "stored" | "derived";
  status: "stable" | "experimental" | "reserved" | "unsupported";
  /** May be absent when a derived view cannot expose its public key while locked. */
  publicKeyBase64?: string;
}

/** Inputs required to add registered algorithms to an existing account. */
export interface AddAccountKeysOptions {
  id: string;
  keyIds: KeyId[];
  mnemonic: string;
  passphrase: string;
}

/** The non-secret identity returned after importing an encrypted account container. */
export interface ImportedAccount {
  id: string;
  fingerprint: string;
}

/** MJKKEY is transferred over the Tauri JSON bridge as encrypted byte values. */
export type MJKKEYBytes = number[];

/** Public TypeScript wire shape for Json in the signature-client facade. */
export type Json = { [key: string]: unknown };

// ─── Files ───────────────────────────────────────────────────────────────────

/**
 * A file argument. Prefer `{ path }` (Rust reads and validates the file; nothing large crosses
 * IPC). Use `{ data }` (standard base64) only for small in-memory blobs.
 */
export type FileInput =
  | { path: string; mimeType?: string }
  | { data: string; name?: string; mimeType?: string };

/** Where a result goes. Omit `path` to receive the bytes inline as base64. */
export interface OutputTarget {
  path?: string;
  /** Replace an existing file (default: reject with `fileExists`). */
  overwrite?: boolean;
}

/** Public TypeScript wire shape for BytesOutput in the signature-client facade. */
export interface BytesOutput {
  size: number;
  /** Set when the result was written to disk. */
  path?: string;
  /** Set when the result was returned inline (base64). */
  data?: string;
}

// ─── Shared args ─────────────────────────────────────────────────────────────

/** Public TypeScript wire shape for HistorySource in the signature-client facade. */
export type HistorySource = "gui" | "cli" | "mcp" | "api" | "sdk" | "system";

/** Public TypeScript wire shape for Ctx in the signature-client facade. */
export interface Ctx {
  /** Defaults to the active account. */
  accountId?: string;
  source?: HistorySource;
}

/** Public TypeScript wire shape for VerifyTarget in the signature-client facade. */
export interface VerifyTarget {
  contactId?: string;
  /** Base64 X25519 public key of a known contact. */
  address?: string;
  /** One of your own accounts. */
  accountId?: string;
  expectedSignerId?: string;
  mimeType?: string;
  /** ISO timestamp to verify "as of". */
  now?: string;
}

/** Public TypeScript wire shape for ExpectedSigner in the signature-client facade. */
export interface ExpectedSigner {
  signerId: string;
  edPublicKey: string;
  mlDsaPublicKey: string;
}

/** Public TypeScript wire shape for SignerRef in the signature-client facade. */
export type SignerRef =
  | { contactId: string }
  | { accountId: string }
  | ExpectedSigner;

// ─── Signatures & verification ───────────────────────────────────────────────

/** Public TypeScript wire shape for MajikSignatureJSON in the signature-client facade. */
export interface MajikSignatureJSON extends Json {
  signerId: string;
  contentHash: string;
  timestamp: string;
  contentType?: string | null;
}

/** Public TypeScript wire shape for VerificationResult in the signature-client facade. */
export interface VerificationResult extends Json {
  valid: boolean;
  signerId?: string | null;
  contentHash?: string | null;
  timestamp: string;
  contentType?: string | null;
  reason?: string | null;
}

/** Public TypeScript wire shape for VerifyResult in the signature-client facade. */
export interface VerifyResult extends VerificationResult {
  signerLabel?: string;
}

/** Public TypeScript wire shape for MajikTimestamp in the signature-client facade. */
export interface MajikTimestamp extends Json {}
/** Public TypeScript wire shape for MajikTsaRequest in the signature-client facade. */
export interface MajikTsaRequest extends Json {}
/** Public TypeScript wire shape for MajikChainAnchor in the signature-client facade. */
export interface MajikChainAnchor extends Json {
  status?: string;
}

/** Public TypeScript wire shape for SignTextOptions in the signature-client facade. */
export interface SignTextOptions {
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
}

/** Public TypeScript wire shape for SignTextResult in the signature-client facade. */
export interface SignTextResult {
  signature: MajikSignatureJSON;
  /** Base64 `serialize()` form, ready to store or send. */
  serialized: string;
  signerId: string;
  contentHash: string;
  timestamp: string;
  contentType: string | null;
}

/** Public TypeScript wire shape for SignatureMetadata in the signature-client facade. */
export interface SignatureMetadata {
  signerId: string;
  contentHash: string;
  contentType: string | null;
  timestamp: string;
  version: number;
  isExpired: boolean;
  hasTsa: boolean;
}

/** Public TypeScript wire shape for VerifyTextArgs in the signature-client facade. */
export interface VerifyTextArgs {
  text: string;
  /** Base64 `serialize()` output or a JSON string. */
  signature: string;
  target?: VerifyTarget;
  source?: HistorySource;
}

// ─── Version-aware buffered signing and verification (Rust client 2.3.2) ────

/** Algorithm-agile V2 text-signing options. */
export interface VersionedSignTextV2Options {
  algorithms?: KeyId[];
  hashAlgorithm?: string;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
}

/** Protocol selection for version-aware text signing; V2 is the default. */
export interface VersionedSignTextOptions {
  protocolVersion?: 1 | 2;
  v1?: SignTextOptions;
  v2?: VersionedSignTextV2Options;
}

/** Version-aware text-signing request. */
export interface VersionedSignTextArgs {
  text: string;
  options?: VersionedSignTextOptions;
  ctx?: Ctx;
}

/** Result of V1/V2 text signing, retaining the exact protocol-specific record and tagged V2 hash. */
export interface VersionedSignTextResult {
  signature: VersionedSignatureRecordJson;
  serialized: string;
  protocolVersion: 1 | 2;
  signerId: string;
  contentHash: string;
  contentHashAlgorithm?: string;
  contentHashEntry?: MajikHashV2;
  timestamp: string;
  contentType: string | null;
}

/** Trusted target for version-aware text verification. */
export interface VersionedVerifyTextTarget {
  accountId?: string;
  contactId?: string;
  expectedSignerV2?: ExpectedSignerV2;
  now?: string;
}

/** Version-aware text verification request. */
export interface VersionedVerifyTextArgs {
  text: string;
  /** Canonical Base64 serialization or raw JSON string for a V1/V2 record. */
  signature: string;
  target?: VersionedVerifyTextTarget;
  source?: HistorySource;
}

/** Protocol-tagged text verification; V1 and V2 payloads retain their native result types. */
export type VersionedVerifyTextResult =
  | { protocolVersion: 1; valid: boolean; verification: VerificationResult }
  | { protocolVersion: 2; valid: boolean; verification: StreamingVerificationResultV2 };

/** V2 file-version metadata supplied to the buffered file-signing IPC. */
export interface VersionedFileVersionV2Input {
  version: number;
  timestamp: string;
  contentHash: { alg: string; hash: string };
  previousVersionHash?: { alg: string; hash: string };
  createdBy?: string;
  message?: string;
}

/** V2 options for buffered embedded and detached file signing. */
export interface VersionedFileSigningV2Options {
  algorithms?: KeyId[];
  hashAlgorithm?: string;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
  mimeType?: string;
  forceFallback?: boolean;
  existingEnvelope?: FileInput;
  fileVersion?: VersionedFileVersionV2Input;
  message?: string;
  policy?: StreamingEnvelopePolicyOptionsV2;
  expectedSigners?: StreamingSignerRefV2[];
  saveHistoryPayload?: boolean;
  /** V2 SignRoom context hash, when the application already has an authoritative digest. */
  sessionContextHash?: { alg: string; hash: string };
  /** Optional V2 timestamp token to attach to the detached or embedded signature. */
  tsa?: MajikTimestampV2;
  /** Independently trusted TSA signer used to validate an attached token. */
  trustedTsaSigner?: StreamingSignerRefV2;
}

/** V1/V2 protocol selection for embedded buffered file signing. */
export interface VersionedFileSignOptions {
  protocolVersion?: 1 | 2;
  v1?: SignFileOptions;
  v2?: VersionedFileSigningV2Options;
}

/** V1 detached options supported by the version-aware IPC, including prior-file metadata. */
export interface VersionedDetachedSignV1Options extends SignDetachedOptions {
  priorFile?: FileInput;
  sessionContextHash?: string;
}

/** V1/V2 protocol selection for detached buffered file signing. */
export interface VersionedDetachedFileSignOptions {
  protocolVersion?: 1 | 2;
  v1?: VersionedDetachedSignV1Options;
  v2?: VersionedFileSigningV2Options;
}

/** Version-aware embedded signing request. */
export interface VersionedSignFileArgs {
  input: FileInput;
  output?: OutputTarget;
  options?: VersionedFileSignOptions;
  ctx?: Ctx;
}

/** Version-aware detached signing request. */
export interface VersionedSignDetachedFileArgs {
  input: FileInput;
  output?: OutputTarget;
  strippedOutput?: OutputTarget;
  options?: VersionedDetachedFileSignOptions;
  ctx?: Ctx;
}

/** Version-aware embedded signing result. */
export interface VersionedSignedFile {
  file: BytesOutput;
  signature: VersionedSignatureRecordJson;
  protocolVersion: 1 | 2;
  handler: string;
  mimeType: string;
  envelope?: MajikSignatureV2EnvelopeJson;
}

/** Version-aware detached signing result. */
export interface VersionedDetachedSignedFile {
  envelope: BytesOutput;
  stripped?: BytesOutput;
  signature: VersionedSignatureRecordJson;
  protocolVersion: 1 | 2;
  handler: string;
  mimeType: string;
}

/** V2 signer-trust and format options for buffered file verification. */
export interface VersionedVerifyFileV2Options {
  algorithms?: KeyId[];
  expectedSigners?: StreamingSignerRefV2[];
  allowEmbeddedSigners?: boolean;
  now?: string;
  mimeType?: string;
  forceFallback?: boolean;
}

/** Protocol and trust options for embedded or detached file verification. */
export interface VersionedFileVerifyOptions {
  protocolVersion?: 1 | 2;
  v1?: VerifyTarget;
  v2?: VersionedVerifyFileV2Options;
}

/** Version-aware embedded or detached verification request. */
export interface VersionedVerifyFileArgs {
  input: FileInput;
  envelope?: FileInput;
  options?: VersionedFileVerifyOptions;
  source?: HistorySource;
}

// ─── File signing ────────────────────────────────────────────────────────────

/** Public TypeScript wire shape for SignFileOptions in the signature-client facade. */
export interface SignFileOptions {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: SignerRef[];
  validUntil?: string;
  priorSignedFile?: FileInput;
  message?: string;
  /** Keep an encrypted copy of the output in the history (default true). */
  saveHistory?: boolean;
}

/** Public TypeScript wire shape for SignDetachedOptions in the signature-client facade. */
export interface SignDetachedOptions {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: SignerRef[];
  validUntil?: string;
  /** An existing `.mjksig` to co-sign. */
  existingEnvelope?: FileInput;
  tsa?: MajikTimestamp;
  saveHistory?: boolean;
}

/** Public TypeScript wire shape for SignFileArgs in the signature-client facade. */
export interface SignFileArgs {
  input: FileInput;
  output?: OutputTarget;
  options?: SignFileOptions;
  ctx?: Ctx;
}

/** Public TypeScript wire shape for SignDetachedArgs in the signature-client facade. */
export interface SignDetachedArgs {
  input: FileInput;
  /** The `.mjksig` envelope. */
  output?: OutputTarget;
  /** The original with embedded signatures stripped (rarely needed). */
  strippedOutput?: OutputTarget;
  options?: SignDetachedOptions;
  ctx?: Ctx;
}

/** Authoritative SignRoom context issued by the session service. */
export interface SessionSigningContext {
  sessionId: string;
  challengeId: string;
  policyHash: string;
}

/** Immutable SignRoom document-revision entry committed by the signature. */
export interface FileVersion {
  version: number;
  timestamp: string;
  contentHash: string;
  createdBy: string;
  previousVersionHash?: string;
  message?: string;
}

/** Public TypeScript wire shape for SignSessionFileOptions in the signature-client facade. */
export interface SignSessionFileOptions {
  sessionContext: SessionSigningContext;
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: SignerRef[];
  validUntil?: string;
  existingEnvelope?: FileInput;
  fileVersion?: FileVersion;
  priorFile?: FileInput;
  message?: string;
}

/** Public TypeScript wire shape for SignSessionFileArgs in the signature-client facade. */
export interface SignSessionFileArgs {
  input: FileInput;
  options: SignSessionFileOptions;
  ctx?: Ctx;
}

/** Public TypeScript wire shape for SessionSigned in the signature-client facade. */
export interface SessionSigned {
  signature: MajikSignatureJSON;
  handler: string;
  mimeType: string;
}

 
/** Public TypeScript wire shape for SignRoomPublicEncryptionIdentity in the signature-client facade. */
export interface SignRoomPublicEncryptionIdentity {
  fingerprint: string;
  publicKey: string;
  mlKemPublicKey: string;
}

/** Public TypeScript wire shape for SignRoomPublicRecipient in the signature-client facade. */
export interface SignRoomPublicRecipient {
  fingerprint: string;
  publicKey: string;
  mlKemPublicKey: string;
}

/** Public TypeScript wire shape for EncryptSignRoomFileArgs in the signature-client facade. */
export interface EncryptSignRoomFileArgs {
  input: FileInput;
  owner: SignRoomPublicEncryptionIdentity;
  recipients?: SignRoomPublicRecipient[];
  output?: OutputTarget;
}

/** Public TypeScript wire shape for EncryptSignRoomFileResult in the signature-client facade. */
export interface EncryptSignRoomFileResult {
  file: BytesOutput;
  contentHash: string;
  originalName: string;
  contentType: string;
  sizeBytes: number;
}

/** Public TypeScript wire shape for DecryptSignRoomFileArgs in the signature-client facade. */
export interface DecryptSignRoomFileArgs {
  input: FileInput;
  accountId: string;
  expectedOriginalName: string;
  expectedContentType: string;
  expectedSizeBytes: number;
  expectedContentHash: string;
  output?: OutputTarget;
}

/** Public TypeScript wire shape for DecryptSignRoomFileResult in the signature-client facade. */
export interface DecryptSignRoomFileResult {
  file: BytesOutput;
  originalName: string;
  contentType: string;
  sizeBytes: number;
  contentHash: string;
}

/** Public TypeScript wire shape for ResignArgs in the signature-client facade. */
export interface ResignArgs {
  previousSignedFile: FileInput;
  newFile: FileInput;
  output?: OutputTarget;
  options?: SignFileOptions;
  ctx?: Ctx;
}

/** Public TypeScript wire shape for BatchSignFilesArgs in the signature-client facade. */
export interface BatchSignFilesArgs {
  inputs: FileInput[];
  /** Folder that receives `<name>` for every signed file. */
  outputDir: string;
  overwrite?: boolean;
  options?: SignFileOptions;
  ctx?: Ctx;
}

/** Public TypeScript wire shape for SignedFile in the signature-client facade. */
export interface SignedFile {
  file: BytesOutput;
  signature: MajikSignatureJSON;
  handler: string;
  mimeType: string;
}

/** Public TypeScript wire shape for DetachedSigned in the signature-client facade. */
export interface DetachedSigned {
  envelope: BytesOutput;
  stripped?: BytesOutput;
  signature: MajikSignatureJSON;
  handler: string;
  mimeType: string;
}

/** Public TypeScript wire shape for BatchSignOutcome in the signature-client facade. */
export interface BatchSignOutcome {
  name: string;
  ok: boolean;
  output?: BytesOutput;
  error?: string;
}

/** Public TypeScript wire shape for TsaBegin in the signature-client facade. */
export interface TsaBegin {
  /** Hand back to `completeSignFile*WithTsa` together with the TSA's timestamp. */
  token: string;
  /** POST this to the TSA. */
  tsaRequest: MajikTsaRequest;
}

// ─── Verify args & results ───────────────────────────────────────────────────

/** Public TypeScript wire shape for VerifyFileArgs in the signature-client facade. */
export interface VerifyFileArgs {
  input: FileInput;
  target?: VerifyTarget;
  source?: HistorySource;
}

/** Public TypeScript wire shape for VerifyDetachedArgs in the signature-client facade. */
export interface VerifyDetachedArgs {
  input: FileInput;
  envelope: FileInput;
  target?: VerifyTarget;
  source?: HistorySource;
}


/** Read/write settings for native-path streaming operations. */
export interface StreamingFileOptions {
  /**
   * Preferred chunk size in bytes (64 KiB–64 MiB).
   * Omit or set to null to use the current native system recommendation.
   * Allocation failures automatically retry with the recommendation and smaller sizes.
   */
  chunkSize?: number | null;
  /** Disable adaptive fallback after an explicit chunk-size allocation failure. */
  strictChunkSize?: boolean;
  /** Optional maximum size for the source and any prior revision file. */
  maxBytes?: number;
}

/** Privacy-preserving system-resource profile returned by the native plugin. */
export interface SystemProfile {
  totalMemoryBytes: number;
  availableMemoryBytes: number;
  hostAvailableMemoryBytes: number;
  /** False when sysinfo could not initialize; available memory may then come from cgroups. */
  memoryProbeSucceeded: boolean;
  cgroupMemoryLimitBytes: number | null;
  cpuThreads: number;
  architecture: string;
  operatingSystem: string;
}

/** Native resource manager recommendation for one streaming operation. */
export interface RecommendedStreamingConfig {
  chunkSize: number;
  memoryBudgetBytes: number;
  maximumOverrideChunkSize: number;
  automaticMaxChunkSize: number;
  profile: "highPerformance" | "balanced" | "lowMemory";
}


/** Algorithm-indexed public key used by V2 signature evidence. */
export interface StreamingSignerKeyEntryV2 {
  id: KeyId;
  /** Base64-encoded public key bytes for the registered signature algorithm. */
  publicKey: string;
}

/** Independently trusted or policy-allowlisted signer for V2 operations. */
export interface ExpectedSignerV2 {
  signerId: string;
  keys: StreamingSignerKeyEntryV2[];
}

/** Signer admission rule for a V2 file envelope. */
export type StreamingEnvelopeSignerRuleV2 =
  | { mode: "open" }
  | { mode: "allowlist"; allowedSigners: ExpectedSignerV2[] };

/** Signature-algorithm admission rule for a V2 file envelope. */
export type StreamingEnvelopeAlgorithmRuleV2 =
  | { mode: "issuer" }
  | { mode: "open" }
  | { mode: "allowlist"; allowedAlgorithms: KeyId[] };

/** Issuer-authenticated policy applied to a V2 file envelope. */
export interface StreamingEnvelopePolicyOptionsV2 {
  signers: StreamingEnvelopeSignerRuleV2;
  algorithms: StreamingEnvelopeAlgorithmRuleV2;
}

/** Exact next revision supplied by an application workflow for V2 streaming signing. */
export interface StreamingFileVersionV2Input {
  version: number;
  timestamp: string;
  contentHash: { alg: string; hash: string };
  previousVersionHash?: { alg: string; hash: string };
  createdBy?: string;
  message?: string;
}

/** V2 signer reference accepted over native-path streaming IPC. */
export type StreamingSignerRefV2 =
  | { contactId: string }
  | { accountId: string }
  | ExpectedSignerV2;

/** Algorithm-agile V2 signing options for native-path streaming. */
export interface StreamingSignV2Options {
  /** Registered signature algorithm identifiers; omission uses Ed25519 + ML-DSA-87. */
  algorithms?: KeyId[];
  /** Existing detached V2 MJKSIG envelope to extend; native validation applies a 16 MiB ceiling. */
  existingEnvelope?: FileInput;
  /** Namespaced hash identifier such as `hash:sha-512`. */
  hashAlgorithm?: string;
  /** Optional V2 policy to establish for a new envelope. */
  policy?: StreamingEnvelopePolicyOptionsV2;
  /** Existing local contacts/accounts or independent public-key descriptors. */
  expectedSigners?: StreamingSignerRefV2[];
  /** Exact next V2 file-version entry supplied by an application workflow. */
  fileVersion?: StreamingFileVersionV2Input;
  /** V2 TSA token to attach during detached signing. */
  tsa?: MajikTimestamp;
  /** Independently trusted TSA public-key descriptor. */
  trustedTsaSigner?: ExpectedSignerV2;
  /** Force the generic universal-trailer format handler. */
  forceFallback?: boolean;
}

/** V2 signer-trust and format options for native-path streaming verification. */
export interface StreamingVerifyV2Options {
  expectedSigners?: StreamingSignerRefV2[];
  /** Permit embedded keys for co-signers not included in expectedSigners. */
  allowEmbeddedSigners?: boolean;
  /** Require this signer to be present and valid in the aggregate result. */
  expectedSignerId?: string;
  mimeType?: string;
  forceFallback?: boolean;
}

/** Native Rust V2 verification record nested inside each streaming file-signer result. */
export interface StreamingVerificationResultV2 extends Json {
  valid: boolean;
  signerId?: string | null;
  contentHash?: { alg: string; hash: string } | null;
  algorithms?: KeyId[] | null;
  timestamp: string;
  contentType?: string | null;
  expired?: boolean | null;
  reason?: string | null;
}

/** Per-signer result from the native Rust V2 file-streaming verifier. */
export interface StreamingFileSignatureVerificationV2 {
  verification: StreamingVerificationResultV2;
  keySource: "caller" | "embedded";
  handler: string;
  commitmentOnly?: boolean;
  revisionVersion?: number;
}

/** Aggregate V2 file verification including envelope and integrity status. */
export interface StreamingFileVerificationV2 {
  valid: boolean;
  results: StreamingFileSignatureVerificationV2[];
  envelope?: Json;
  handler?: string;
  mimeType?: string;
  policyIntegrity: { valid: boolean; reason?: string; [key: string]: unknown };
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: { valid: boolean; reason?: string; [key: string]: unknown };
  revisionAware: boolean;
  fileContentValid: boolean;
  reason?: string;
}

/** V1 or V2 native-path streaming verification result, tagged by protocolVersion. */
export type StreamingVerifyResult =
  | (VerifyResult & { protocolVersion: 1 })
  | (StreamingFileVerificationV2 & { protocolVersion: 2 });

/** Common result for embedded and detached streaming signing. */
export interface StreamingSignResult {
  /** Complete V1 or V2 signature record returned by the native client. */
  signature: Json;
  protocolVersion: 1 | 2;
  output: {
    path: string;
    sizeBytes: number;
  };
  sourceSizeBytes: number;
  handler: string;
  mimeType: string;
}

/** Native-path embedded signing. File bytes never cross the webview IPC boundary. */
export interface StreamingEmbeddedSignArgs {
  operationId: string;
  inputPath: string;
  outputPath: string;
  /** Omit or use 2 for V2 (default); use 1 only for legacy evidence. */
  protocolVersion?: 1 | 2;
  /** Algorithm-agile options used for V2 signing. */
  v2?: StreamingSignV2Options;
  options?: Omit<SignFileOptions, "priorSignedFile">;
  ctx?: Ctx;
  streaming?: StreamingFileOptions;
  overwrite?: boolean;
}

/** Native-path detached signing; existingEnvelope is separately size-bounded by Rust. */
export interface StreamingDetachedSignArgs {
  operationId: string;
  inputPath: string;
  outputPath: string;
  /** Omit or use 2 for V2 (default); use 1 only for legacy evidence. */
  protocolVersion?: 1 | 2;
  /** Algorithm-agile options used for V2 detached signing, including optional TSA attachment. */
  v2?: StreamingSignV2Options;
  options?: SignDetachedOptions;
  ctx?: Ctx;
  streaming?: StreamingFileOptions;
  overwrite?: boolean;
}

/** Append an embedded revision using a native path to the previous signed file. */
export interface StreamingEmbeddedRevisionArgs extends Omit<StreamingEmbeddedSignArgs, "protocolVersion" | "v2"> {
  /** Prior-path revision streaming is a V1 compatibility workflow in plugin 2.3.0. */
  priorFilePath: string;
}

/** Append a detached revision using a native path to the previous signed file. */
export interface StreamingDetachedRevisionArgs extends Omit<StreamingDetachedSignArgs, "protocolVersion" | "v2"> {
  /** Prior-path revision streaming is a V1 compatibility workflow in plugin 2.3.0. */
  priorFilePath: string;
}

/** Append an embedded V2 revision using a native path to the previous V2-signed file. */
export interface StreamingEmbeddedRevisionV2Args extends Omit<StreamingEmbeddedSignArgs, "protocolVersion"> {
  priorFilePath: string;
}

/** Append a detached V2 revision using a prior source path and a detached V2 MJKSIG envelope. */
export interface StreamingDetachedRevisionV2Args extends Omit<StreamingDetachedSignArgs, "protocolVersion"> {
  priorFilePath: string;
}

/** Verify an embedded signature without loading the whole source into webview memory. */
export interface StreamingVerifyArgs {
  operationId: string;
  inputPath: string;
  /** Omit or use 2 for version-aware V2 verification; use 1 for legacy V1 only. */
  protocolVersion?: 1 | 2;
  /** Additional signer-trust and format options for V2 verification. */
  v2?: StreamingVerifyV2Options;
  target?: VerifyTarget;
  source?: HistorySource;
  streaming?: StreamingFileOptions;
}

/** Verify a native file against a native detached envelope path. */
export interface StreamingDetachedVerifyArgs extends StreamingVerifyArgs {
  envelopePath: string;
}

/** Progress payload emitted while a native-path stream operation is running. */
export interface StreamingProgressPayload {
  operationId: string;
  bytesProcessed: number;
  totalBytes: number | null;
  /** One-based streaming attempt; increases when an allocation retry begins. */
  attempt?: number;
  /** Chunk size used by this attempt, in bytes. */
  effectiveChunkSize?: number;
  /** True when this progress belongs to a fallback attempt. */
  adaptiveFallback?: boolean;
  /** Zero-based index of the file currently being processed in a batch. */
  fileIndex?: number;
  /** Number of source files in the batch. */
  totalFiles?: number;
  /** Manifest path of the file currently being processed. */
  path?: string;
}

/** Envelope sent on the dedicated streaming-progress event channel. */
export interface StreamingProgressEvent {
  type: "stream-progress";
  payload: StreamingProgressPayload;
}

/** Public TypeScript wire shape for FileChain in the signature-client facade. */
export interface FileChain {
  latest: VerificationResult;
  history: Json[];
  chainValid: boolean;
}

/** Public TypeScript wire shape for RevisionSet in the signature-client facade. */
export interface RevisionSet {
  allValid: boolean;
  isCompleteSet: boolean;
  results: Array<{
    version: number;
    status: string;
    signerId: string | null;
    reason: string | null;
  }>;
}

/** Public TypeScript wire shape for Permit in the signature-client facade. */
export interface Permit {
  permitted: boolean;
  reason: string | null;
}

/** Public TypeScript wire shape for FileSignatureInfo in the signature-client facade. */
export interface FileSignatureInfo {
  isSigned: boolean;
  signatures: Array<{
    signerId: string;
    signerLabel: string;
    contentHash: string;
    timestamp: string;
    hasTsa: boolean;
    isExpired: boolean;
  }>;
  envelope: Json | null;
}

/** Public TypeScript wire shape for SealedFile in the signature-client facade. */
export interface SealedFile {
  file: BytesOutput;
  sealInfo: Json;
  handler: string;
  mimeType: string;
}

/** Public TypeScript wire shape for SignatoriesFilter in the signature-client facade. */
export type SignatoriesFilter = "signed" | "pending" | "all";

// ─── Maps, batches, order ────────────────────────────────────────────────────

/** Public TypeScript wire shape for BatchDetachedOptions in the signature-client facade. */
export interface BatchDetachedOptions {
  mode?: "map" | "separate";
  contentType?: string;
  timestamp?: string;
  expectedSigners?: SignerRef[];
  validUntil?: string;
  continueOnError?: boolean;
}

/** Public TypeScript wire shape for BatchDetachedArgs in the signature-client facade. */
export interface BatchDetachedArgs {
  inputs: FileInput[];
  /** Map mode: where the `.mjksmap` goes. */
  mapOutput?: OutputTarget;
  /** Separate mode: folder for the `<name>.mjksig` files. */
  outputDir?: string;
  overwrite?: boolean;
  options?: BatchDetachedOptions;
  ctx?: Ctx;
}

/** Public TypeScript wire shape for Failure in the signature-client facade. */
export interface Failure {
  path: string;
  error: string;
}

/** Public TypeScript wire shape for BatchDetached in the signature-client facade. */
export interface BatchDetached {
  map?: BytesOutput;
  signatures: Array<{ path: string; output: BytesOutput }>;
  failures: Failure[];
}

/** A source file for native-path detached batch signing or MJKSMAP verification. */
export interface StreamingBatchPathInput {
  /** Relative path committed in the MJKSMAP manifest. */
  manifestPath: string;
  /** Native filesystem path opened by Rust; source bytes do not cross IPC. */
  sourcePath: string;
  /** Optional MIME metadata; otherwise inferred from the file name. */
  mimeType?: string;
}

/** Bounded chunking and optional per-file size policy for native batch operations. */
export interface BatchStreamingFileOptions {
  /** Requested native buffer size (64 KiB–64 MiB); defaults to the system recommendation. */
  chunkSize?: number;
  /** Optional per-source-file byte ceiling checked against canonical streamed input. */
  maxBytesPerFile?: number;
  /** Disable adaptive chunk-size fallback after an allocation failure. */
  strictChunkSize?: boolean;
}

/** Detached native batch signing options. */
export interface StreamingBatchSignOptions {
  /** map writes one .mjksmap file; separate writes one .mjksig sidecar per successful file. */
  mode?: "map" | "separate";
  contentType?: string;
  timestamp?: string;
  expectedSigners?: SignerRef[];
  validUntil?: string;
  continueOnError?: boolean;
}

/** Request native detached batch signing without materializing source files in the webview. */
export interface StreamingBatchSignArgs {
  operationId: string;
  inputs: StreamingBatchPathInput[];
  options?: StreamingBatchSignOptions;
  ctx?: Ctx;
  streaming?: BatchStreamingFileOptions;
  /** Required when mode is map (the default). */
  mapOutputPath?: string;
  /** Required when mode is separate; the directory must already exist. */
  outputDir?: string;
  overwrite?: boolean;
}

/** Output metadata for one native-path batch result. */
export interface StreamingBatchOutput {
  path: string;
  sizeBytes: number;
}

/** Result of native detached batch signing. Source-file bytes are never returned over IPC. */
export interface StreamingBatchSignResult {
  mode: "map" | "separate";
  map?: StreamingBatchOutput;
  signatures: Array<{ manifestPath: string; output: StreamingBatchOutput }>;
  failures: Failure[];
}

/** V2 detached native batch signing options. */
export interface StreamingBatchSignV2Options {
  mode?: "map" | "separate";
  continueOnError?: boolean;
  algorithms?: KeyId[];
  hashAlgorithm?: string;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
  policy?: StreamingEnvelopePolicyOptionsV2;
  expectedSigners?: StreamingSignerRefV2[];
  message?: string;
  mimeType?: string;
  forceFallback?: boolean;
}

/** Native V2 batch signing request. Source documents are opened and streamed by Rust. */
export interface StreamingBatchSignV2Args {
  operationId: string;
  inputs: StreamingBatchPathInput[];
  options?: StreamingBatchSignV2Options;
  ctx?: Ctx;
  streaming?: BatchStreamingFileOptions;
  mapOutputPath?: string;
  outputDir?: string;
  overwrite?: boolean;
}

/** Trust, time, format and algorithm policy for V2 native-path MJKSMAP verification. */
export interface StreamingBatchVerifyV2Options {
  expectedSigners?: StreamingSignerRefV2[];
  /** Embedded public keys are self-asserted; opt in only when this trust model is acceptable. */
  allowEmbeddedSigners?: boolean;
  expectedSignerId?: string;
  now?: string;
  requireAllPresent?: boolean;
  /** Used only when an input has no explicit MIME override. */
  mimeType?: string;
  forceFallback?: boolean;
  /** Exact algorithm set required on each selected signer record. */
  requiredAlgorithms?: KeyId[];
}

/** Native V2 MJKSMAP verification request; supply trusted signers or explicitly allow embedded keys. */
export interface StreamingBatchVerifyV2Args {
  operationId: string;
  mapPath: string;
  inputs: StreamingBatchPathInput[];
  v2?: StreamingBatchVerifyV2Options;
  ctx?: Ctx;
  streaming?: BatchStreamingFileOptions;
}

/** V2 native-path MJKSMAP result with the trust-model signal returned by Rust. */
export interface MapVerifyV2 extends Json {
  results: Json[];
  summary: Json;
  missingFromBatch: string[];
  trustedKeys: boolean;
}

/**
 * Request native MJKSMAP verification against explicitly trusted signer material.
 *
 * The Rust streaming verifier requires an account, contact or address in target; it does not
 * use the self-reported keys embedded in the signature envelope.
 */
export interface StreamingBatchVerifyArgs {
  operationId: string;
  mapPath: string;
  inputs: StreamingBatchPathInput[];
  target: VerifyTarget;
  requireAllPresent?: boolean;
  source?: HistorySource;
  streaming?: BatchStreamingFileOptions;
}
/** Public TypeScript wire shape for CosignArgs in the signature-client facade. */
export interface CosignArgs {
  map: FileInput;
  files: FileInput[];
  output?: OutputTarget;
  validUntil?: string;
  continueOnError?: boolean;
  ctx?: Ctx;
}

/** Public TypeScript wire shape for Cosign in the signature-client facade. */
export interface Cosign {
  map: BytesOutput;
  failures: Failure[];
}

/** Public TypeScript wire shape for VerifyMapArgs in the signature-client facade. */
export interface VerifyMapArgs {
  map: FileInput;
  files: FileInput[];
  target?: VerifyTarget;
  requireAllPresent?: boolean;
  source?: HistorySource;
}

/** Public TypeScript wire shape for FileVerifyStatus in the signature-client facade. */
export type FileVerifyStatus =
  | "verified"
  | "invalid"
  | "tampered"
  | "not_in_map";

/** Public TypeScript wire shape for MapVerify in the signature-client facade. */
export interface MapVerify {
  results: Array<{
    path: string;
    status: FileVerifyStatus;
    results: VerificationResult[] | null;
    reason: string | null;
    relocatedFrom: string | null;
  }>;
  summary: {
    total: number;
    verified: number;
    invalid: number;
    tampered: number;
    notInMap: number;
    allValid: boolean;
  };
  missingFromBatch: string[];
}

/** Public TypeScript wire shape for MapFileInfo in the signature-client facade. */
export interface MapFileInfo {
  path: string;
  contentHash: string;
  size: number | null;
  mimeType: string | null;
  info: Json;
}

/** Public TypeScript wire shape for OrderArgs in the signature-client facade. */
export interface OrderArgs {
  input: FileInput;
  /** Set for a detached order check. */
  envelope?: FileInput;
  expected: SignerRef[];
  strict?: boolean;
  source?: HistorySource;
}

/** Public TypeScript wire shape for MapOrder in the signature-client facade. */
export interface MapOrder {
  path: string;
  resolveStatus: string;
  order: Json | null;
  reason: string | null;
}

// ─── Stamps ──────────────────────────────────────────────────────────────────

/** Public TypeScript wire shape for StampAssetKind in the signature-client facade. */
export type StampAssetKind = "image" | "audio" | "video" | "text";

/** Public TypeScript wire shape for StampMeta in the signature-client facade. */
export interface StampMeta {
  id: string;
  kind: StampAssetKind;
  name: string;
  mimeType: string | null;
  sizeBytes: number;
  fingerprint: string;
  timestamp: string;
  lastUpdate: string;
}

/** Public TypeScript wire shape for CreateStampArgs in the signature-client facade. */
export interface CreateStampArgs {
  input: FileInput;
  kind: StampAssetKind;
  name: string;
  mimeType?: string;
  accountId?: string;
}

/** Public TypeScript wire shape for SkippedItem in the signature-client facade. */
export interface SkippedItem {
  id: string;
  reason: string;
}

// ─── Contacts & groups ───────────────────────────────────────────────────────

/** Public TypeScript wire shape for SerializedMajikContactGroup in the signature-client facade. */
export interface SerializedMajikContactGroup extends Json {
  id: string;
  isSystem: boolean;
  memberIds: string[];
}

/** Public TypeScript wire shape for ApiResponse in the signature-client facade. */
export interface ApiResponse {
  success: boolean;
  message: string;
}

/** Public TypeScript wire shape for CreateGroupArgs in the signature-client facade. */
export interface CreateGroupArgs {
  id: string;
  name: string;
  meta?: Json;
  initialMemberIds?: string[];
}

/** Public TypeScript wire shape for UpdateGroupMetaArgs in the signature-client facade. */
export interface UpdateGroupMetaArgs {
  id: string;
  name?: string;
  description?: string;
  color?: string;
}

// ─── Logs & preferences ──────────────────────────────────────────────────────

/** Public TypeScript wire shape for HistoryLog in the signature-client facade. */
export interface HistoryLog extends Json {
  id: string;
  reference_id: string;
  timestamp: string;
  fingerprint?: string;
  historyType: "sign" | "verify" | "seal" | "notarize";
  status: "success" | "failed" | "cancelled" | "pending";
  source: HistorySource;
  operation: {
    digest: string;
    detached: boolean;
    sealed: boolean;
    tsa: boolean;
  };
  valid?: boolean;
}

/** Public TypeScript wire shape for UserActivityLog in the signature-client facade. */
export interface UserActivityLog extends Json {
  id: string;
  reference_id: string;
  timestamp: string;
  fingerprint?: string;
  action: string;
  metadata?: Json;
}

/** Tri-state leaves (absent / false / true) exactly as stored; see `UserAppPreferences` in Rust. */
export type UserAppPreferences = Json;

// ─── Backups ─────────────────────────────────────────────────────────────────

/** Public TypeScript wire shape for BackupType in the signature-client facade. */
export type BackupType = "stamps" | "contacts" | "appData" | "unknown";

/** Public TypeScript wire shape for AppDataSummary in the signature-client facade. */
export interface AppDataSummary {
  contacts: SerializedMajikContact[];
  groups: SerializedMajikContactGroup[];
  stamps: StampMeta[];
  preferences: UserAppPreferences | null;
}

/** Public TypeScript wire shape for SelectiveRestoreOptions in the signature-client facade. */
export interface SelectiveRestoreOptions {
  stamps?: boolean;
  contacts?: boolean;
  groups?: boolean;
  preferences?: boolean;
  overwriteContacts?: boolean;
}

// ─── Hydration & events ──────────────────────────────────────────────────────

/** Public TypeScript wire shape for SigHydrateReport in the signature-client facade. */
export interface SigHydrateReport {
  contacts: { contactsLoaded: number; contactsSkipped: SkippedItem[] };
  historySkipped: SkippedItem[];
  activitySkipped: SkippedItem[];
  stampsSkipped: SkippedItem[];
  keys: {
    keysLoaded: number;
    keysSkipped: SkippedItem[];
    accountsFailed: SkippedItem[];
  };
}

/** Events emitted by the signature client in addition to the key client's. */
export interface SigOnlyEventMap {
  sign: Json;
  verify: VerifyResult;
  "new-stamp": StampMeta;
  "removed-stamp": string;
  "new-contact": SerializedMajikContact;
  "new-contact-group": SerializedMajikContactGroup;
  "removed-contact": string;
  "removed-contact-group": SerializedMajikContactGroup;
  "contact-group-change": SerializedMajikContactGroup;
  "history-log": HistoryLog;
  "activity-log": UserActivityLog;
}

/** Public TypeScript wire shape for SigOnlyEventType in the signature-client facade. */
export type SigOnlyEventType = keyof SigOnlyEventMap;

// ─── Versioned signature-record parsing and trust-explicit verification ─────

/** Protocol-specific V2 JSON record returned by the parser. */
export interface MajikSignatureV2RecordJson extends Json {
  version: 2;
  payloadVersion: 1 | 2;
  signerId: string;
  keys: StreamingSignerKeyEntryV2[];
  contentHash: MajikHashV2;
  contentType?: string | null;
  timestamp: string;
  signatures: Array<{ alg: string; signature: string }>;
  allowlistHash?: MajikHashV2 | null;
  validUntil?: string | null;
  versionChainHash?: MajikHashV2 | null;
  sessionContextHash?: MajikHashV2 | null;
  policyHash?: MajikHashV2 | null;
  tsa?: MajikTimestampV2 | null;
}

/** V1 or V2 record shape, retained without converting one protocol into the other. */
export type VersionedSignatureRecordJson = MajikSignatureJSON | MajikSignatureV2RecordJson;

/** Parsed record and its declared protocol version; parsing does not authenticate it. */
export interface VersionedSignatureRecordResult {
  protocolVersion: 1 | 2;
  signature: VersionedSignatureRecordJson;
}

/** V1 fixed-key or V2 algorithm-indexed signer material from an independent trust source. */
export type VersionedExpectedSignerInput = ExpectedSigner | ExpectedSignerV2;

/** Digest committed by the record: Base64 SHA-256 for V1 or a tagged hash for V2. */
export type VersionedSignatureDigestInput = string | { alg: string; hash: string };

/** Content verification request. The content is independently loaded and hashed by Rust. */
export interface VerifyVersionedSignatureArgs {
  content: FileInput;
  signature: string;
  expectedSigner: VersionedExpectedSignerInput;
  now?: string;
}

/** Commitment-only request; it does not establish the availability or integrity of original bytes. */
export interface VerifyVersionedCommitmentArgs {
  signature: string;
  expectedSigner: VersionedExpectedSignerInput;
  now?: string;
}

/** Digest-commitment request; the digest and signer must be independently established. */
export interface VerifyVersionedDigestArgs {
  signature: string;
  expectedDigest: VersionedSignatureDigestInput;
  expectedSigner: VersionedExpectedSignerInput;
  expectedSessionContextHash?: string;
  now?: string;
}

/** Full-content verification result for a versioned signature record. */
export type VersionedRecordVerificationResult =
  | { protocolVersion: 1; verification: VerificationResult }
  | { protocolVersion: 2; verification: StreamingVerificationResultV2 };

/** V1 commitment result is explicitly marked as checking the signature commitment only. */
export interface RevisionCommitmentVerificationV1 extends VerificationResult {
  commitmentOnly: true;
}

/** V2 digest result is a signed commitment and does not prove the original bytes were available. */
export interface RevisionCommitmentVerificationV2 extends StreamingVerificationResultV2 {
  commitmentOnly: true;
  revisionVersion?: number | null;
}

/** Version-specific commitment-only result. */
export type VersionedCommitmentVerificationResult =
  | { protocolVersion: 1; verification: RevisionCommitmentVerificationV1 }
  | { protocolVersion: 2; verification: StreamingVerificationResultV2 };

/** Version-specific independently established digest result. */
export type VersionedDigestVerificationResult =
  | { protocolVersion: 1; verification: RevisionCommitmentVerificationV1 }
  | { protocolVersion: 2; verification: RevisionCommitmentVerificationV2 };

/** Read-only inspection of a V2 file; structural fields do not establish signer identity. */
export interface InspectV2FileArgs {
  input: FileInput;
  mimeType?: string;
  forceFallback?: boolean;
}

/** Shared V2 integrity result shape. */
export interface IntegrityResultV2 extends Json {
  valid: boolean;
  reason?: string | null;
}

/** Issuer-policy verification details in a V2 envelope. */
export interface PolicyIntegrityV2 extends Json {
  valid: boolean;
  policyVersion?: number | null;
  issuerSignerId?: string | null;
  issuerAlgorithms?: KeyId[] | null;
  reason?: string | null;
}

/** A signer represented in a V2 envelope's expected/signed/pending view. */
export interface SignatoryInfoV2 {
  signerId: string;
  keys: StreamingSignerKeyEntryV2[];
  hasSigned: boolean;
  signedAt?: string | null;
}

/** Complete expected/signed/pending breakdown for a V2 envelope. */
export interface SignatoriesResultV2 {
  all: SignatoryInfoV2[];
  signed: SignatoryInfoV2[];
  pending: SignatoryInfoV2[];
}

/** Structural V2 seal metadata; this is distinct from seal-integrity verification. */
export interface SealInfoV2 {
  valid: boolean;
  hash: MajikHashV2;
  timestamp: string;
  sealedBy: string;
}

/** Typed summary returned by the V2 envelope inspection API. */
export interface EnvelopeInfoV2 {
  isMultiSig: boolean;
  hasMultipleSignatories: boolean;
  isSealed: boolean;
  sealInfo: SealInfoV2 | null;
  issuer: SignatoryInfoV2 | null;
  signatories: SignatoriesResultV2 | null;
  allowlist: ExpectedSignerV2[] | null;
  signatureCount: number;
  policyIntegrity: PolicyIntegrityV2;
  versionChainIntegrity: IntegrityResultV2;
  sealIntegrity: IntegrityResultV2;
}

/** Complete V2 inspection response, including separately reported seal integrity. */
export interface VersionedV2FileInspection {
  protocolVersion: 2;
  envelope: MajikSignatureV2EnvelopeJson | null;
  envelopeInfo: EnvelopeInfoV2 | null;
  allowlist: ExpectedSignerV2[] | null;
  signatories: SignatoriesResultV2 | null;
  allSignatories: SignatoriesResultV2 | null;
  issuer: SignatoryInfoV2 | null;
  chainAnchors: ChainAnchorV2[];
  signatures: MajikSignatureV2RecordJson[];
  status: {
    multiSig: boolean;
    hasSignature: boolean;
    signed: boolean;
    sealed: boolean;
  };
  sealInfo: SealInfoV2 | null;
  sealIntegrity: IntegrityResultV2;
}

/** V2 envelope sealing request. */
export interface SealV2FileArgs {
  input: FileInput;
  sealedBy: string;
  timestamp?: string;
  mimeType?: string;
  forceFallback?: boolean;
  hashAlgorithm?: string;
  output?: OutputTarget;
}

/** Result of sealing a V2 file. */
export interface SealedV2FileResult {
  file: BytesOutput;
  envelope: MajikSignatureV2EnvelopeJson;
  handler: string;
  mimeType: string;
}

/** V2 external chain anchor record used only after a transaction is confirmed externally. */
export interface ChainAnchorV2 {
  version: number;
  id: string;
  chain: string;
  network: string;
  digest: { alg: string; hash: string };
  memo: string;
  txSignature: string;
  slot?: number | null;
  blockTime?: number | null;
  confirmedAt?: string | null;
  status: string;
}

export interface V2FileInputOptions {
  input: FileInput;
  mimeType?: string;
  forceFallback?: boolean;
}

export interface CanAnchorV2FileArgs extends V2FileInputOptions {}
export interface RegisterV2ChainAnchorArgs extends V2FileInputOptions {
  anchor: ChainAnchorV2;
  output?: OutputTarget;
}
export interface StripV2SignatureArgs extends V2FileInputOptions { output?: OutputTarget; }
export interface ExtractV2SignaturesArgs extends V2FileInputOptions {}

export interface VerifyV2FileChainArgs extends V2FileInputOptions {
  expectedSigners?: ExpectedSignerV2[];
  allowEmbeddedSigners?: boolean;
  now?: string;
}
export interface VerifyV2DetachedChainArgs extends VerifyV2FileChainArgs { envelope: FileInput; }
export interface VerifyV2FileRevisionsArgs extends Omit<VerifyV2FileChainArgs, "input"> {
  finalFile: FileInput;
  revisions?: FileInput[];
}
export interface VerifyV2DetachedRevisionsArgs extends VerifyV2FileRevisionsArgs { envelope: FileInput; }
export interface VerifyV2FileOrderArgs extends VerifyV2FileChainArgs {
  expectedOrder: ExpectedSignerV2[];
  strict?: boolean;
  trustedTsaSigners?: ExpectedSignerV2[];
}
export interface VerifyV2DetachedOrderArgs extends VerifyV2FileOrderArgs { envelope: FileInput; }

/** Historical V2 signature result when only its signed commitment is checked. */
export interface RevisionCommitmentVerificationResultV2 extends StreamingVerificationResultV2 {
  commitmentOnly: boolean;
  revisionVersion?: number | null;
}

/** Archive-assisted result for one historical revision entry. */
export interface V2RevisionCheckResult {
  version: number;
  status: "verified" | "unmatched" | "chain_broken" | "signature_invalid";
  signerId?: string | null;
  reason?: string | null;
  contentHash?: MajikHashV2 | null;
  keySource?: string | null;
}

/** Embedded or detached V2 revision-chain verification result. */
export interface V2FileChainVerificationResult extends Json {
  latest: StreamingVerificationResultV2;
  history: RevisionCommitmentVerificationResultV2[];
  chainValid: boolean;
  policyIntegrity: PolicyIntegrityV2;
  versionChainIntegrity: IntegrityResultV2;
  sealIntegrity: IntegrityResultV2;
}

/** Complete archive-assisted V2 revision-set verification result. */
export interface V2RevisionSetVerificationResult extends Json {
  version: number;
  allValid: boolean;
  isCompleteSet: boolean;
  results: V2RevisionCheckResult[];
  policyIntegrity: PolicyIntegrityV2;
  versionChainIntegrity: IntegrityResultV2;
  sealIntegrity: IntegrityResultV2;
}

/** One signer position in a V2 chronological-order verification. */
export interface V2SignerOrderStatus {
  signerId: string;
  expectedPosition: number;
  hasSigned: boolean;
  valid?: boolean | null;
  reason?: string | null;
  effectiveTimestamp?: string | null;
  timestampSource?: "tsa" | "self-reported" | null;
}

export interface V2OrderViolation {
  earlier: string;
  later: string;
  earlierTimestamp: string;
  laterTimestamp: string;
}

export interface V2SoftTieWarning {
  a: string;
  b: string;
  timestamp: string;
}

/** Complete V2 chronological signing-order result. */
export interface V2SignatureOrderResult extends Json {
  valid: boolean;
  allExpectedSigned: boolean;
  allValid: boolean;
  orderRespected: boolean;
  strict: boolean;
  unexpectedSigners: string[];
  pendingSigners: string[];
  invalidSigners: string[];
  violations: V2OrderViolation[];
  softTieWarnings: V2SoftTieWarning[];
  usesUnattestedTimestamp: boolean;
  untrustedTsaSigners: string[];
  signers: V2SignerOrderStatus[];
  integrityValid: boolean;
  fileContentValid: boolean;
  latestKeySource: string;
  envelopeSignaturesValid: boolean;
  invalidEnvelopeSigners: string[];
  reason?: string | null;
}
export interface V2AnchorRegistrationResult {
  file: BytesOutput;
  handler: string;
  mimeType: string;
}

// ─── 2.3.2 remaining buffered V2 workflows ──────────────────────────────────

/** An algorithm-tagged V2 digest. The hash is lowercase hexadecimal in canonical JSON. */
export interface MajikHashV2 {
  alg: string;
  hash: string;
}

/** Scope of the digest attested by a V2 timestamp authority. */
export type TsaDigestScopeV2 = "content" | "signature";

/** V2 TSA digest descriptor. */
export interface TsaDigestV2 extends MajikHashV2 {
  scope?: TsaDigestScopeV2 | null;
}

/** Stable V2 timestamp-authority identity. */
export interface TsaIdentityV2 {
  id: string;
  signerFingerprint: string;
}

/** Signed V2 timestamp payload. */
export interface MajikTsaPayloadV2 {
  digest: TsaDigestV2;
  nonce: string;
  timestamp: string;
  tsa: TsaIdentityV2;
}

/** V2 TSA token attached to a signature record or returned by the TSA signing API. */
export interface MajikTimestampV2 extends MajikTimestamp {
  version: 2;
  payloadVersion: 1 | 2;
  id: string;
  payload: MajikTsaPayloadV2;
  signature: MajikSignatureV2RecordJson;
}

/** Request to have a timestamp authority sign a V2 digest. */
export interface MajikTsaRequestV2 {
  digest: TsaDigestV2;
}

/** V2 TSA verification keeps cryptographic validity and independent trust separate. */
export interface TsaVerificationResultV2 {
  valid: boolean;
  trusted: boolean;
  tsaId?: string | null;
  signerId?: string | null;
  timestamp?: string | null;
  digest?: TsaDigestV2 | null;
  reason?: string | null;
}

/** Optional V2 timestamp issuance settings. */
export interface SignTsaOptionsV2 {
  timestamp?: string;
  nonce?: string;
  id?: string;
  algorithms?: KeyId[];
  hashAlgorithm?: string;
}

/** Caller-supplied authoritative SignRoom context committed into the V2 participant record. */
export interface MajikSessionSigningContext {
  sessionId: string;
  challengeId: string;
  policyHash: string;
}

/** Session signing arguments for the buffered V2 SignRoom operation. */
export interface SignSessionFileV2Args {
  input: FileInput;
  output?: OutputTarget;
  envelopeOutput?: OutputTarget;
  sessionContext: MajikSessionSigningContext;
  algorithms?: KeyId[];
  hashAlgorithm?: string;
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  validUntil?: string;
  policy?: StreamingEnvelopePolicyOptionsV2;
  expectedSigners?: StreamingSignerRefV2[];
  existingEnvelope?: FileInput;
  fileVersion?: StreamingFileVersionV2Input;
  message?: string;
  tsa?: MajikTimestampV2;
  trustedTsaSigner?: StreamingSignerRefV2;
  context?: Ctx;
}

/** Result of producing a detached V2 SignRoom participant signature. */
export interface SessionSignedV2 {
  protocolVersion: 2;
  file: BytesOutput;
  envelopeFile: BytesOutput;
  envelope: Json;
  signature: MajikSignatureV2RecordJson;
  handler: string;
  mimeType: string;
  sessionContextHash: MajikHashV2;
}

/** Authoritative session verification inputs from the server/session store. */
export interface VerifySessionFileV2Args {
  input: FileInput;
  envelope: FileInput;
  expectedSessionContexts: Record<string, MajikSessionSigningContext>;
  expectedSignerPublicKeys: Record<string, StreamingSignerRefV2>;
  mimeType?: string;
  now?: string;
  trustedTsaPublicKeys?: StreamingSignerRefV2;
  requireTsa?: boolean;
  requireTrustedTsa?: boolean;
  context?: Ctx;
}

/** Session verification separates participant signature results from TSA and envelope integrity. */
export interface SessionFileVerificationResultV2 {
  protocolVersion: 2;
  valid: boolean;
  results: StreamingVerificationResultV2[];
  tsaResults: Array<{
    signerId: string;
    present: boolean;
    valid: boolean;
    trusted: boolean;
    reason?: string | null;
  }>;
  policyIntegrity: PolicyIntegrityV2;
  versionChainIntegrity: IntegrityResultV2;
  sealIntegrity: IntegrityResultV2;
  reason?: string | null;
}

/** Arguments for issuing an independently signed V2 TSA token. */
export interface SignTsaV2Args {
  request: MajikTsaRequestV2;
  identity: TsaIdentityV2;
  options?: SignTsaOptionsV2;
  context?: Ctx;
}

/** Arguments for verifying a V2 TSA signature record. */
export interface VerifyTsaV2Args {
  signature: string;
  trustedTsaSigner?: StreamingSignerRefV2;
}

/** Buffered embedded batch options; detached-only TSA attachment is intentionally excluded. */
export type BatchEmbeddedSignV2Options = Omit<
  VersionedFileSigningV2Options,
  "tsa" | "trustedTsaSigner"
>;

/** One file participating in a version-aware embedded batch-sign request. */
export interface BatchEmbeddedSignItemV2 {
  input: FileInput;
  output?: OutputTarget;
  options?: BatchEmbeddedSignV2Options;
}

/** V2 embedded batch signing uses the same signing profile/options for each item. */
export interface BatchEmbeddedSignArgsV2 {
  files: BatchEmbeddedSignItemV2[];
  context?: Ctx;
}

export interface BatchEmbeddedSignItemResultV2 {
  index: number;
  ok: boolean;
  error?: string;
  file?: BytesOutput;
  signature?: MajikSignatureV2RecordJson;
  serialized?: string;
  handler?: string;
  mimeType?: string;
}

export interface BatchEmbeddedSignResultV2 {
  protocolVersion: 2;
  results: BatchEmbeddedSignItemResultV2[];
}

/** Per-file input for mixed V1/V2 verification; each file is independently dispatched. */
export interface MixedBatchVerifyFileV2 {
  input: FileInput;
  mimeType?: string;
}

export interface MixedBatchVerifyArgsV2 {
  files: MixedBatchVerifyFileV2[];
  expectedSignerV1?: ExpectedSigner;
  expectedSignersV2?: StreamingSignerRefV2[];
  allowEmbeddedSigners?: boolean;
  expectedSignerId?: string;
  now?: string;
  forceFallback?: boolean;
  context?: Ctx;
}

export interface MixedBatchVerifyItemResultV2 {
  index: number;
  protocolVersion?: 1 | 2 | null;
  ok: boolean;
  verification?: VerifyResult | VersionedV2FileVerification;
  mimeType?: string;
  handler?: string;
  error?: string;
}

export interface MixedBatchVerifyResultV2 {
  protocol: "mixed-v1-v2";
  results: MixedBatchVerifyItemResultV2[];
}

/** Detached batch file input used for V2 MJKSMAP or separate MJKSIG output. */
export interface DetachedMapFileV2 {
  path: string;
  input: FileInput;
  mimeType?: string;
}

export interface SignBatchDetachedV2Options {
  mode?: "map" | "separate";
  continueOnError?: boolean;
  algorithms?: KeyId[];
  hashAlgorithm?: string;
  sessionContextHash?: MajikHashV2;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
  policy?: StreamingEnvelopePolicyOptionsV2;
  expectedSigners?: StreamingSignerRefV2[];
  message?: string;
  mimeType?: string;
  forceFallback?: boolean;
}

export interface SignBatchDetachedV2Args {
  files: DetachedMapFileV2[];
  options?: SignBatchDetachedV2Options;
  mapOutput?: OutputTarget;
  outputDirectory?: string;
  overwrite?: boolean;
  context?: Ctx;
}

export interface MajikSignatureV2PolicyJson {
  version: number;
  issuerSignerId: string;
  signers: StreamingEnvelopeSignerRuleV2;
  algorithms: StreamingEnvelopeAlgorithmRuleV2;
}

export interface MajikSignatureV2SealJson {
  hash: MajikHashV2;
  timestamp: string;
  sealedBy: string;
  payloadVersion: 1 | 2;
}

export interface MajikSignatureV2FileVersionJson {
  hashVersion: 1 | 2;
  version: number;
  timestamp: string;
  contentHash: MajikHashV2;
  previousVersionHash?: MajikHashV2 | null;
  createdBy?: string | null;
  message?: string | null;
}

export interface MajikSignatureV2EnvelopeJson extends Json {
  version: 2;
  alg: KeyId[];
  policy?: MajikSignatureV2PolicyJson | null;
  signatures: MajikSignatureV2RecordJson[];
  seal?: MajikSignatureV2SealJson | null;
  chainAnchors?: ChainAnchorV2[] | null;
  fileVersions?: MajikSignatureV2FileVersionJson[] | null;
}

export interface MjksMapV2Entry {
  path: string;
  contentHash: MajikHashV2;
  size?: number | null;
  mimeType?: string | null;
  envelope: MajikSignatureV2EnvelopeJson;
}

/** Caller-provided schema-V2 manifest input; the implementation derives the root hash when omitted. */
export interface MjksMapV2Input {
  version: 2;
  createdAt: string;
  entries: MjksMapV2Entry[];
  hash?: MajikHashV2;
}

/** Canonical logical MJKSMAP manifest returned by native verification/signing operations. */
export interface MjksMapV2JSON extends MjksMapV2Input {
  hash: MajikHashV2;
}

export interface BatchSignFailureV2 {
  path: string;
  error: string;
}

export interface SeparateSignatureV2 {
  path: string;
  file: BytesOutput;
}

export type SignBatchDetachedV2Result =
  | {
      protocolVersion: 2;
      mode: "map";
      map: MjksMapV2JSON;
      mapFile: BytesOutput;
      failures: BatchSignFailureV2[];
    }
  | {
      protocolVersion: 2;
      mode: "separate";
      signatures: SeparateSignatureV2[];
      failures: BatchSignFailureV2[];
    };

export interface VerifyFilesFromV2MjksMapArgs {
  map: MjksMapV2Input;
  files: DetachedMapFileV2[];
  expectedSigners?: StreamingSignerRefV2[];
  allowEmbeddedSigners?: boolean;
  expectedSignerId?: string;
  now?: string;
  requireAllPresent?: boolean;
  mimeType?: string;
  forceFallback?: boolean;
}

export type MjksMapFileStatusV2 = "verified" | "invalid" | "tampered" | "not_in_map";

export interface MjksMapFileVerificationV2 {
  path: string;
  status: MjksMapFileStatusV2;
  verification?: VersionedV2FileVerification | null;
  reason?: string | null;
  relocatedFrom?: string | null;
}

export interface VerifyFilesFromV2MjksMapResult {
  protocolVersion: 2;
  map: MjksMapV2JSON;
  results: MjksMapFileVerificationV2[];
  summary: {
    total: number;
    verified: number;
    invalid: number;
    tampered: number;
    notInMap: number;
    allValid: boolean;
  };
}

/** Feature/version handshake returned by the Tauri plugin before the facade is marked open. */
export interface PluginContractInfo {
  apiVersion: string;
  contractVersion: string;
  commandCount: number;
  features: string[];
}

/** One V2 signature verification annotated with its source and revision semantics. */
export interface VersionedV2SignerVerification {
  verification: StreamingVerificationResultV2;
  keySource: "caller" | "embedded";
  handler: string;
  commitmentOnly: boolean;
  revisionVersion?: number | null;
}

/** Typed aggregate V2 embedded-file verification result returned by the Rust IPC adapter. */
export interface VersionedV2FileVerification {
  valid: boolean;
  revisionAware: boolean;
  fileContentValid: boolean;
  results: VersionedV2SignerVerification[];
  envelope?: Json | null;
  handler: string;
  mimeType: string;
  policyIntegrity: Json;
  versionChainIntegrity: Json;
  sealIntegrity: Json;
  reason?: string | null;
}

/** V1 or V2 file verification. The verification detail shape is protocol-specific. */
export type VersionedFileVerifyResult =
  | { protocolVersion: 1; valid: boolean; verification: VerifyResult }
  | { protocolVersion: 2; valid: boolean; verification: VersionedV2FileVerification };
