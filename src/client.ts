/**
 * Typed client facade for the native Majik Signature Tauri plugin.
 * Command payload validation here is preflight only; Rust remains authoritative.
 */
import {
  MajikKeyClientTauri,
  type MajikKeyClientTauriOptions,
  type MajikContactMeta,
  type OpenedSession,
} from "@majikah/majik-key-client-tauri";

import type {
  AddAccountKeysOptions,
  ApiResponse,
  BackupAccountOptions,
  CreateAccountOptions,
  CreatedAccount,
  ImportedAccount,
  KeyId,
  KeyInfo,
  MJKKEYBytes,
  ReplacePassphraseOptions,
  AppDataSummary,
  BackupType,
  BatchDetached,
  BatchDetachedArgs,
  BatchSignFilesArgs,
  BatchStreamingFileOptions,
  StreamingBatchSignArgs,
  StreamingBatchSignResult,
  StreamingBatchSignV2Args,
  StreamingBatchVerifyArgs,
  StreamingBatchVerifyV2Args,
  StreamingBatchPathInput,
  MapVerifyV2,
  StreamingEmbeddedRevisionV2Args,
  StreamingDetachedRevisionV2Args,
  BatchSignOutcome,
  BytesOutput,
  Cosign,
  CosignArgs,
  CreateGroupArgs,
  CreateStampArgs,
  Ctx,
  DetachedSigned,
  ExpectedSigner,
  FileChain,
  FileInput,
  FileSignatureInfo,
  HistoryLog,
  HistorySource,
  Json,
  MajikChainAnchor,
  MajikSignatureJSON,
  MajikTimestamp,
  MapFileInfo,
  MapOrder,
  MapVerify,
  OrderArgs,
  OutputTarget,
  Permit,
  ResignArgs,
  RevisionSet,
  SealedFile,
  SelectiveRestoreOptions,
  SerializedMajikContact,
  SerializedMajikContactGroup,
  SigHydrateReport,
  SigOnlyEventMap,
  SigOnlyEventType,
  SignatoriesFilter,
  SignatureMetadata,
  SignDetachedArgs,
  SignSessionFileArgs,
  SessionSigned,
  EncryptSignRoomFileArgs,
  EncryptSignRoomFileResult,
  DecryptSignRoomFileArgs,
  DecryptSignRoomFileResult,
  SignedFile,
  SignerRef,
  SignFileArgs,
  StreamingDetachedRevisionArgs,
  StreamingDetachedSignArgs,
  StreamingDetachedVerifyArgs,
  StreamingEmbeddedRevisionArgs,
  StreamingEmbeddedSignArgs,
  StreamingFileOptions,
  SystemProfile,
  RecommendedStreamingConfig,
  StreamingProgressEvent,
  StreamingProgressPayload,
  StreamingSignResult,
  StreamingVerifyArgs,
  StreamingVerifyResult,
  StreamingSignV2Options,
  StreamingVerifyV2Options,
  StreamingSignerRefV2,
  ExpectedSignerV2,
  SignTextOptions,
  SignTextResult,
  SkippedItem,
  StampAssetKind,
  StampMeta,
  TsaBegin,
  UpdateGroupMetaArgs,
  UserActivityLog,
  UserAppPreferences,
  VerifyDetachedArgs,
  VerifyFileArgs,
  VerifyMapArgs,
  VerifyResult,
  VerifyTarget,
  VersionedSignTextArgs,
  VersionedSignTextResult,
  VersionedVerifyTextArgs,
  VersionedVerifyTextResult,
  VersionedSignFileArgs,
  VersionedSignedFile,
  VersionedSignDetachedFileArgs,
  VersionedDetachedSignedFile,
  VersionedVerifyFileArgs,
  VersionedFileVerifyResult,
  PluginContractInfo,
  BatchEmbeddedSignArgsV2,
  BatchEmbeddedSignResultV2,
  MixedBatchVerifyArgsV2,
  MixedBatchVerifyResultV2,
  SignSessionFileV2Args,
  SessionSignedV2,
  VerifySessionFileV2Args,
  SessionFileVerificationResultV2,
  SignTsaV2Args,
  VerifyTsaV2Args,
  TsaVerificationResultV2,
  MajikTimestampV2,
  MajikSessionSigningContext,
  MajikTsaRequestV2,
  TsaIdentityV2,
  SignBatchDetachedV2Args,
  SignBatchDetachedV2Result,
  VerifyFilesFromV2MjksMapArgs,
  VerifyFilesFromV2MjksMapResult,
  VerifyTextArgs,
} from "./types.js";

import type {
  VersionedSignatureRecordResult,
  MajikSignatureV2RecordJson,
  VerifyVersionedSignatureArgs,
  VerifyVersionedCommitmentArgs,
  VerifyVersionedDigestArgs,
  VersionedRecordVerificationResult,
  VersionedCommitmentVerificationResult,
  VersionedDigestVerificationResult,
  InspectV2FileArgs,
  VersionedV2FileInspection,
  SealV2FileArgs,
  SealedV2FileResult,
  ChainAnchorV2,
  CanAnchorV2FileArgs,
  RegisterV2ChainAnchorArgs,
  StripV2SignatureArgs,
  ExtractV2SignaturesArgs,
  VerifyV2FileChainArgs,
  VerifyV2DetachedChainArgs,
  VerifyV2FileRevisionsArgs,
  VerifyV2DetachedRevisionsArgs,
  VerifyV2FileOrderArgs,
  VerifyV2DetachedOrderArgs,
  V2FileChainVerificationResult,
  V2RevisionSetVerificationResult,
  V2SignatureOrderResult,
  V2AnchorRegistrationResult,
} from "./types.js";


/** Registered Tauri plugin name used by command invocations. */
export const SIGNATURE_PLUGIN = "majik-signature-client";
/** Combined key-client and signature-client state event channel. */
export const SIGNATURE_EVENT_CHANNEL = "majik-signature-client:event";
/** Dedicated progress channel; events do not refresh the signature read-model. */
export const SIGNATURE_STREAM_PROGRESS_EVENT_CHANNEL =
  "majik-signature-client:stream-progress";

export type MajikSignatureClientTauriOptions = MajikKeyClientTauriOptions;

/** Drop `undefined` values: serde treats a missing key differently from an explicit `null`. */
function compact(obj: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(obj).filter(([, v]) => v !== undefined),
  );
}


const MIN_STREAM_CHUNK_SIZE = 64 * 1024;
const MAX_STREAM_CHUNK_SIZE = 64 * 1024 * 1024;
const MAX_STREAM_OPERATION_ID_CHARS = 128;
const MAX_NATIVE_PATH_CHARS = 4_096;
const MAX_BATCH_FILES = 10_000;
const MAX_BATCH_METADATA_BYTES = 8 * 1024 * 1024;
const MAX_EXPECTED_SIGNERS = 1_000;
const UNSAFE_INPUT_CHARACTERS = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u;

/** Reject oversized or control-bearing strings before IPC serialization. */
function validateBoundedText(value: string, field: string, maximum: number): void {
  if (value.length > maximum || UNSAFE_INPUT_CHARACTERS.test(value)) {
    throw new TypeError(field + " must be at most " + maximum +
      " UTF-16 code units and contain no control or bidi override characters.");
  }
}

/** Validate a caller-supplied native path without imposing a filesystem sandbox. */
function validateNativePath(path: string, field: string): void {
  if (path.trim().length === 0) throw new TypeError(field + " must not be empty.");
/** Invoke the native validate_bounded_text operation. */
  validateBoundedText(path, field, MAX_NATIVE_PATH_CHARS);
}

/** Keep stream correlation IDs small and safe for the native active-operation registry. */
function validateOperationId(operationId: string): void {
  if (
    operationId.length === 0 ||
    operationId.length > MAX_STREAM_OPERATION_ID_CHARS ||
    !/^[A-Za-z0-9._:-]+$/u.test(operationId)
  ) {
    throw new TypeError("operationId must contain 1–128 restricted ASCII characters.");
  }
}

function validateStreamingOptions(options?: StreamingFileOptions): void {
  const chunkSize = options?.chunkSize;
  if (
    chunkSize !== undefined &&
    chunkSize !== null &&
    (!Number.isSafeInteger(chunkSize) ||
      chunkSize < MIN_STREAM_CHUNK_SIZE ||
      chunkSize > MAX_STREAM_CHUNK_SIZE)
  ) {
    throw new RangeError(
      "chunkSize must be between " + MIN_STREAM_CHUNK_SIZE + " and " +
      MAX_STREAM_CHUNK_SIZE + " bytes.",
    );
  }
  const maxBytes = options?.maxBytes;
  if (maxBytes !== undefined && (!Number.isSafeInteger(maxBytes) || maxBytes < 0)) {
    throw new RangeError("maxBytes must be a non-negative safe integer.");
  }
}

function validateBatchStreamingOptions(options?: BatchStreamingFileOptions): void {
  const chunkSize = options?.chunkSize;
  if (
    chunkSize !== undefined &&
    (!Number.isSafeInteger(chunkSize) ||
      chunkSize < MIN_STREAM_CHUNK_SIZE ||
      chunkSize > MAX_STREAM_CHUNK_SIZE)
  ) {
    throw new RangeError(
      "chunkSize must be between " + MIN_STREAM_CHUNK_SIZE + " and " +
      MAX_STREAM_CHUNK_SIZE + " bytes.",
    );
  }
  const maxBytes = options?.maxBytesPerFile;
  if (maxBytes !== undefined && (!Number.isSafeInteger(maxBytes) || maxBytes < 0)) {
    throw new RangeError("maxBytesPerFile must be a non-negative safe integer.");
  }
}

/** Mirror the core manifest alias rules before checking duplicate entries. */
function normalizeManifestPath(path: string): string {
/** Invoke the native validate_bounded_text operation. */
  validateBoundedText(path, "manifestPath", MAX_NATIVE_PATH_CHARS);
  let normalized = path.replace(/\\/gu, "/").trim();
  if (/^[A-Za-z]:/u.test(normalized)) normalized = normalized.slice(2);
  normalized = normalized.replace(/^\/+/u, "");
  if (
    normalized.length === 0 ||
    normalized.split("/").some((segment) => segment === "..")
  ) {
    throw new TypeError("manifestPath must normalize to a non-traversing relative path.");
  }
  return normalized;
}

function validateStreamingBatchInputs(inputs: StreamingBatchPathInput[]): void {
  if (inputs.length === 0 || inputs.length > MAX_BATCH_FILES) {
    throw new RangeError("inputs must contain between 1 and " + MAX_BATCH_FILES + " files.");
  }
  const seen = new Set<string>();
  let metadataBytes = 0;
  const encoder = new TextEncoder();
  for (const input of inputs) {
    const manifestPath = normalizeManifestPath(input.manifestPath);
    validateNativePath(input.sourcePath, "sourcePath");
    if (input.mimeType !== undefined) validateBoundedText(input.mimeType, "mimeType", 1_024);
    if (seen.has(manifestPath)) {
      throw new TypeError("Duplicate manifestPath after normalization: " + manifestPath);
    }
    seen.add(manifestPath);
    metadataBytes +=
      encoder.encode(input.manifestPath).byteLength +
      encoder.encode(input.sourcePath).byteLength +
      (input.mimeType === undefined ? 0 : encoder.encode(input.mimeType).byteLength);
    if (metadataBytes > MAX_BATCH_METADATA_BYTES) {
      throw new RangeError("Batch path and MIME metadata exceeds the 8 MiB request limit.");
    }
  }
}

function validateExpectedSigners(signers?: SignerRef[]): void {
  if (!signers) return;
  if (signers.length > MAX_EXPECTED_SIGNERS) {
    throw new RangeError("expectedSigners cannot exceed " + MAX_EXPECTED_SIGNERS + " entries.");
  }
  for (const signer of signers) {
    if ("contactId" in signer) {
      validateBoundedText(signer.contactId, "expectedSigners.contactId", 256);
    } else if ("accountId" in signer) {
      validateBoundedText(signer.accountId, "expectedSigners.accountId", 256);
    } else {
      validateBoundedText(signer.signerId, "expectedSigners.signerId", 256);
      validateBoundedText(signer.edPublicKey, "expectedSigners.edPublicKey", 1_024);
      validateBoundedText(signer.mlDsaPublicKey, "expectedSigners.mlDsaPublicKey", 8_192);
    }
  }
}

function validateSigningMetadata(options?: StreamingBatchSignArgs["options"]): void {
  if (!options) return;
  if (options.contentType !== undefined) validateBoundedText(options.contentType, "contentType", 1_024);
  if (options.timestamp !== undefined) validateBoundedText(options.timestamp, "timestamp", 128);
  if (options.validUntil !== undefined) validateBoundedText(options.validUntil, "validUntil", 128);
/** Invoke the native validate_expected_signers operation. */
  validateExpectedSigners(options.expectedSigners);
}

function validateFileInputMetadata(input: FileInput, field: string): void {
  if ("path" in input) {
    validateNativePath(input.path, field);
  } else {
    const maximumEncodedLength = Math.ceil((16 * 1024 * 1024) / 3) * 4;
    if (input.data.trim().length > maximumEncodedLength) {
      throw new RangeError(field + " exceeds the 16 MiB inline envelope limit.");
    }
    if (input.name !== undefined) validateBoundedText(input.name, "fileName", MAX_NATIVE_PATH_CHARS);
  }
  if (input.mimeType !== undefined) validateBoundedText(input.mimeType, "mimeType", 1_024);
}


function validateVersionedProtocolSelection(
  protocolVersion: number | undefined,
  v1: object | undefined,
  v2: object | undefined,
  requireSelection = false,
): void {
  if (protocolVersion !== undefined && protocolVersion !== 1 && protocolVersion !== 2) {
    throw new TypeError("protocolVersion must be 1 or 2.");
  }
  if (v1 !== undefined && v2 !== undefined) {
    throw new TypeError("A versioned request cannot contain both V1 and V2 options.");
  }
  if (protocolVersion === 1 && v2 !== undefined) {
    throw new TypeError("V2 options require protocolVersion: 2.");
  }
  if (protocolVersion === 2 && v1 !== undefined) {
    throw new TypeError("V1 options require protocolVersion: 1.");
  }
  if (requireSelection && protocolVersion === undefined && v1 === undefined && v2 === undefined) {
    throw new TypeError("Detached verification requires protocolVersion: 1 or 2.");
  }
}



function validateV2SignerRefs(
  signers: StreamingSignerRefV2[] | undefined,
  field: string,
): void {
  if (signers === undefined) return;
  if (!Array.isArray(signers) || signers.length > 10_000) {
    throw new TypeError(field + " must be an array with at most 10000 entries.");
  }
  signers.forEach((signer, index) => validateV2SignerRef(signer, field + "[" + index + "]"));
}

function validateOptionalV2SignerRef(
  signer: StreamingSignerRefV2 | undefined,
  field: string,
): void {
  if (signer !== undefined) validateV2SignerRef(signer, field);
}

function validateV2SignerRef(signer: StreamingSignerRefV2, field: string): void {
  if (!signer || typeof signer !== "object") throw new TypeError(field + " must be a signer reference.");
  if ("accountId" in signer) {
    validateBoundedText(signer.accountId, field + ".accountId", 256);
    if (!signer.accountId.trim()) throw new TypeError(field + ".accountId must not be empty.");
    return;
  }
  if ("contactId" in signer) {
    validateBoundedText(signer.contactId, field + ".contactId", 256);
    if (!signer.contactId.trim()) throw new TypeError(field + ".contactId must not be empty.");
    return;
  }
  if (!signer.signerId?.trim() || !Array.isArray(signer.keys) ||
    signer.keys.length === 0 || signer.keys.length > 32) {
    throw new TypeError(field + " must contain a signerId and 1 to 32 algorithm-tagged keys.");
  }
  validateBoundedText(signer.signerId, field + ".signerId", 256);
  signer.keys.forEach((key, index) => {
    validateBoundedText(key.id, field + ".keys[" + index + "].id", 128);
    validateBoundedText(key.publicKey, field + ".keys[" + index + "].publicKey", 8192);
  });
}

function validateSessionContext(context: MajikSessionSigningContext): void {
  for (const field of ["sessionId", "challengeId", "policyHash"] as const) {
    validateBoundedText(context?.[field], "sessionContext." + field, 256);
    if (!context[field].trim()) throw new TypeError("sessionContext." + field + " must not be empty.");
  }
}

function validateSessionVerificationTrust(args: VerifySessionFileV2Args): void {
  const contexts = Object.entries(args.expectedSessionContexts ?? {});
  const signers = Object.entries(args.expectedSignerPublicKeys ?? {});
  if (contexts.length === 0 || signers.length === 0) {
    throw new TypeError("expectedSessionContexts and expectedSignerPublicKeys are required from authoritative session state.");
  }
  if (contexts.length > 10_000 || signers.length > 10_000) {
    throw new TypeError("Session verification accepts at most 10000 participant contexts and signer entries.");
  }
  for (const [signerId, context] of contexts) {
    validateBoundedText(signerId, "expectedSessionContexts key", 256);
    validateSessionContext(context);
  }
  for (const [signerId, signer] of signers) {
    validateBoundedText(signerId, "expectedSignerPublicKeys key", 256);
    validateV2SignerRef(signer, "expectedSignerPublicKeys[" + signerId + "]");
  }
  validateOptionalV2SignerRef(args.trustedTsaPublicKeys, "trustedTsaPublicKeys");
  if (args.now !== undefined) validateBoundedText(args.now, "now", 128);
}

function validateTsaRequestV2(request: MajikTsaRequestV2): void {
  if (!request?.digest || typeof request.digest.alg !== "string" ||
    typeof request.digest.hash !== "string") {
    throw new TypeError("request.digest must contain an algorithm identifier and hash.");
  }
  validateBoundedText(request.digest.alg, "request.digest.alg", 128);
  validateBoundedText(request.digest.hash, "request.digest.hash", 256);
  if (request.digest.scope !== undefined && request.digest.scope !== null &&
    request.digest.scope !== "content" && request.digest.scope !== "signature") {
    throw new TypeError("request.digest.scope must be 'content' or 'signature'.");
  }
}

function validateTsaIdentityV2(identity: TsaIdentityV2): void {
  validateBoundedText(identity?.id, "identity.id", 256);
  validateBoundedText(identity?.signerFingerprint, "identity.signerFingerprint", 256);
  if (!identity.id.trim() || !identity.signerFingerprint.trim()) {
    throw new TypeError("identity.id and identity.signerFingerprint must not be empty.");
  }
}

function validateBatchEmbeddedSignArgs(args: BatchEmbeddedSignArgsV2): void {
  if (!Array.isArray(args.files) || args.files.length === 0 || args.files.length > 10_000) {
    throw new TypeError("files must contain between 1 and 10000 items.");
  }
  let inlineDataBytes = 0;
  args.files.forEach((file, index) => {
    validateFileInputMetadata(file.input, "files[" + index + "].input");
    if (file.options) {
      const rawOptions = file.options as unknown as Record<string, unknown>;
      if (rawOptions.tsa !== undefined || rawOptions.trustedTsaSigner !== undefined) {
        throw new TypeError("TSA attachment is supported only for detached V2 signing, not embedded batch signing.");
      }
      validateVersionedFileSignArgs({
        input: file.input,
        output: file.output,
        options: { protocolVersion: 2, v2: file.options },
      });
    }
    if ("data" in file.input) inlineDataBytes += file.input.data.length;
  });
  const maxBase64PayloadBytes = Math.ceil((1024 * 1024 * 1024) / 3) * 4;
  if (inlineDataBytes > maxBase64PayloadBytes) {
    throw new TypeError("Combined inline file data exceeds the buffered 1 GiB limit.");
  }
}

function validateMixedBatchVerifyArgs(args: MixedBatchVerifyArgsV2): void {
  if (!Array.isArray(args.files) || args.files.length > 10_000) {
    throw new TypeError("files must contain no more than 10000 items.");
  }
  args.files.forEach((file, index) => validateFileInputMetadata(file.input, "files[" + index + "].input"));
  validateV2SignerRefs(args.expectedSignersV2, "expectedSignersV2");
  if (args.expectedSignerV1 !== undefined) {
    if (!args.expectedSignerV1.signerId?.trim() ||
      !args.expectedSignerV1.edPublicKey?.trim() ||
      !args.expectedSignerV1.mlDsaPublicKey?.trim()) {
      throw new TypeError("expectedSignerV1 must provide the V1 signer fingerprint and both public keys.");
    }
  }
  if ((!args.expectedSignerV1 && (!args.expectedSignersV2 || args.expectedSignersV2.length === 0)) &&
    args.allowEmbeddedSigners !== true) {
    throw new TypeError("Supply independent V1/V2 signer trust or explicitly set allowEmbeddedSigners to true.");
  }
  if (args.now !== undefined) validateBoundedText(args.now, "now", 128);
}

function validateSignBatchDetachedV2Args(args: SignBatchDetachedV2Args): void {
  if (!Array.isArray(args.files) || args.files.length === 0 || args.files.length > 10_000) {
    throw new TypeError("files must contain between 1 and 10000 items.");
  }
  args.files.forEach((file, index) => {
    validateFileInputMetadata(file.input, "files[" + index + "].input");
    validateBoundedText(file.path, "files[" + index + "].path", 4096);
    if (!file.path.trim() || file.path.startsWith("/") || file.path.includes("\\") ||
      file.path.split("/").some((part) => part === ".." || part === "")) {
      throw new TypeError("files[" + index + "].path must be a safe relative POSIX path.");
    }
  });
  validateV2SignerRefs(args.options?.expectedSigners, "options.expectedSigners");
  if (args.options?.mode !== undefined && args.options.mode !== "map" && args.options.mode !== "separate") {
    throw new TypeError("options.mode must be 'map' or 'separate'.");
  }
  if (args.outputDirectory !== undefined) validateBoundedText(args.outputDirectory, "outputDirectory", 4096);
}

function validateVerifyFilesFromV2MjksMapArgs(args: VerifyFilesFromV2MjksMapArgs): void {
  if (!args.map || args.map.version !== 2 || !Array.isArray(args.map.entries) ||
    !args.map.hash || typeof args.map.hash.alg !== "string" || typeof args.map.hash.hash !== "string") {
    throw new TypeError("map must be a schema-V2 MJKSMAP JSON document with entries and a root hash.");
  }
  if (!Array.isArray(args.files) || args.files.length > 10_000) {
    throw new TypeError("files must contain no more than 10000 items.");
  }
  args.files.forEach((file, index) => {
    validateFileInputMetadata(file.input, "files[" + index + "].input");
    validateBoundedText(file.path, "files[" + index + "].path", 4096);
  });
  validateV2SignerRefs(args.expectedSigners, "expectedSigners");
  if ((!args.expectedSigners || args.expectedSigners.length === 0) && args.allowEmbeddedSigners !== true) {
    throw new TypeError("Supply independently trusted expectedSigners or explicitly set allowEmbeddedSigners to true.");
  }
  if (args.now !== undefined) validateBoundedText(args.now, "now", 128);
}

function validateV2FileWorkflowInput(input: FileInput, mimeType?: string): void {
  validateFileInputMetadata(input, "input");
  if (mimeType !== undefined) validateBoundedText(mimeType, "mimeType", 255);
}

function validateV2SignerList(
  signers: ExpectedSignerV2[] | undefined,
  field: string,
  allowEmpty: boolean,
): void {
  if (signers === undefined) return;
  if (!Array.isArray(signers) || (!allowEmpty && signers.length === 0) || signers.length > 10_000) {
    throw new TypeError(field + " must contain " + (allowEmpty ? "0" : "1") + " to 10000 signer descriptors.");
  }
  for (let index = 0; index < signers.length; index += 1) {
    const signer = signers[index];
    if (!signer || typeof signer.signerId !== "string" || !signer.signerId.trim() ||
      !Array.isArray(signer.keys) || signer.keys.length === 0 || signer.keys.length > 32) {
      throw new TypeError(field + "[" + index + "] must include a signerId and 1 to 32 public keys.");
    }
  }
}

function validateV2TrustOptions(
  expectedSigners?: ExpectedSignerV2[],
  allowEmbeddedSigners?: boolean,
  now?: string,
): void {
  validateV2SignerList(expectedSigners, "expectedSigners", true);
  if ((!expectedSigners || expectedSigners.length === 0) && allowEmbeddedSigners !== true) {
    throw new TypeError("Supply expectedSigners or explicitly set allowEmbeddedSigners to true.");
  }
  if (now !== undefined) validateBoundedText(now, "now", 128);
}

function validateV2RevisionInputs(revisions?: FileInput[]): void {
  if (revisions === undefined) return;
  if (!Array.isArray(revisions) || revisions.length > 1000) {
    throw new TypeError("revisions must contain no more than 1000 FileInput values.");
  }
  revisions.forEach((revision, index) => validateFileInputMetadata(revision, "revisions[" + index + "]"));
}

function validateV2ChainAnchor(anchor: ChainAnchorV2): void {
  if (!anchor || anchor.version !== 2) throw new TypeError("anchor.version must be 2.");
  const fields: Array<keyof ChainAnchorV2> = ["id", "chain", "network", "memo", "txSignature", "status"];
  for (const field of fields) {
    const value = anchor[field];
    if (typeof value !== "string") throw new TypeError("anchor." + field + " must be a string.");
    validateBoundedText(value, "anchor." + field, 4096);
  }
  if (!anchor.digest || typeof anchor.digest.alg !== "string" || typeof anchor.digest.hash !== "string") {
    throw new TypeError("anchor.digest must contain alg and hash.");
  }
}

function validateVersionedRecordVerificationArgs(
  signature: string,
  expectedSigner: object,
  now?: string,
): void {
  if (!signature?.trim()) throw new TypeError("signature must be a non-empty record.");
  validateBoundedText(signature, "signature", 16 * 1024 * 1024);
  if (!expectedSigner || typeof expectedSigner !== "object" ||
    Object.keys(expectedSigner).length === 0) {
    throw new TypeError("expectedSigner must contain independently trusted signer material.");
  }
  if (now !== undefined) validateBoundedText(now, "now", 128);
}

function validateVersionedSignTextArgs(args: VersionedSignTextArgs): void {
  if (!args.text?.trim()) throw new TypeError("text must be a non-empty string.");
  validateVersionedProtocolSelection(
    args.options?.protocolVersion,
    args.options?.v1,
    args.options?.v2,
  );
  if (args.options?.v2?.algorithms) {
    validateKeyIdList(args.options.v2.algorithms, "options.v2.algorithms");
  }
  if (args.options?.v2?.hashAlgorithm !== undefined) {
    validateBoundedText(args.options.v2.hashAlgorithm, "options.v2.hashAlgorithm", 128);
  }
}

function validateVersionedVerifyTextArgs(args: VersionedVerifyTextArgs): void {
  if (!args.text?.trim()) throw new TypeError("text must be a non-empty string.");
  if (!args.signature?.trim()) throw new TypeError("signature must be a non-empty string.");
  const target = args.target;
  if (target?.accountId && target.contactId) {
    throw new TypeError("Choose either target.accountId or target.contactId, not both.");
  }
  if ((target?.accountId || target?.contactId) && target.expectedSignerV2) {
    throw new TypeError("Choose a local account/contact or target.expectedSignerV2, not both.");
  }
  if (target?.expectedSignerV2) {
    validateStreamingExpectedSignerV2(target.expectedSignerV2, "target.expectedSignerV2");
  }
}

function validateVersionedFileSignArgs(args: VersionedSignFileArgs | VersionedSignDetachedFileArgs): void {
  validateVersionedProtocolSelection(
    args.options?.protocolVersion,
    args.options?.v1,
    args.options?.v2,
  );
  if (args.ctx?.accountId !== undefined) validateBoundedText(args.ctx.accountId, "ctx.accountId", 256);
  if (args.options?.v1?.expectedSigners) {
    validateExpectedSigners(args.options.v1.expectedSigners);
  }
  const v2 = args.options?.v2;
  if (v2) {
    const { trustedTsaSigner, ...streamingCompatibleOptions } = v2;
    validateStreamingV2SignOptions(
      streamingCompatibleOptions as StreamingSignV2Options,
    );
    validateOptionalV2SignerRef(trustedTsaSigner, "options.v2.trustedTsaSigner");
    if (v2.contentType !== undefined) validateBoundedText(v2.contentType, "options.v2.contentType", 1_024);
    if (v2.timestamp !== undefined) validateBoundedText(v2.timestamp, "options.v2.timestamp", 128);
    if (v2.validUntil !== undefined) validateBoundedText(v2.validUntil, "options.v2.validUntil", 128);
    if (v2.mimeType !== undefined) validateBoundedText(v2.mimeType, "options.v2.mimeType", 1_024);
    if (v2.message !== undefined) validateBoundedText(v2.message, "options.v2.message", 4_096);
    if (v2.forceFallback !== undefined && typeof v2.forceFallback !== "boolean") {
      throw new TypeError("options.v2.forceFallback must be a boolean.");
    }
    if (v2.saveHistoryPayload !== undefined && typeof v2.saveHistoryPayload !== "boolean") {
      throw new TypeError("options.v2.saveHistoryPayload must be a boolean.");
    }
  }
}

function validateVersionedVerifyFileArgs(args: VersionedVerifyFileArgs): void {
  validateVersionedProtocolSelection(
    args.options?.protocolVersion,
    args.options?.v1,
    args.options?.v2,
    args.envelope !== undefined,
  );
  if (args.options?.v1) validateVerificationTarget(args.options.v1);
  const v2 = args.options?.v2;
  if (v2) {
    validateStreamingSignerRefs(v2.expectedSigners, "options.v2.expectedSigners");
    validateKeyIdList(v2.algorithms, "options.v2.algorithms");
    if (v2.now !== undefined) validateBoundedText(v2.now, "options.v2.now", 128);
    if (v2.mimeType !== undefined) validateBoundedText(v2.mimeType, "options.v2.mimeType", 1_024);
    if (v2.allowEmbeddedSigners !== undefined && typeof v2.allowEmbeddedSigners !== "boolean") {
      throw new TypeError("options.v2.allowEmbeddedSigners must be a boolean.");
    }
    if (v2.forceFallback !== undefined && typeof v2.forceFallback !== "boolean") {
      throw new TypeError("options.v2.forceFallback must be a boolean.");
    }
  }
}

function validateStreamingProtocolVersion(protocolVersion?: 1 | 2, v2?: object): void {
  if (protocolVersion !== undefined && protocolVersion !== 1 && protocolVersion !== 2) {
    throw new TypeError("protocolVersion must be 1 or 2.");
  }
  if (protocolVersion === 1 && v2 !== undefined) {
    throw new TypeError("V2 options cannot be combined with protocolVersion: 1.");
  }
}

function validateStreamingExpectedSignerV2(
  signer: ExpectedSignerV2,
  field: string,
): void {
  if (!signer || typeof signer !== "object") {
    throw new TypeError(field + " must be an algorithm-indexed signer descriptor.");
  }
  validateBoundedText(signer.signerId, field + ".signerId", 256);
  if (!Array.isArray(signer.keys) || signer.keys.length === 0 || signer.keys.length > 32) {
    throw new TypeError(field + ".keys must contain 1–32 registered signature keys.");
  }
  const seen = new Set<string>();
  signer.keys.forEach((entry, index) => {
    validateRequiredIdentifier(entry.id, field + ".keys[" + index + "].id");
    validateBoundedText(entry.publicKey, field + ".keys[" + index + "].publicKey", 32_768);
    if (seen.has(entry.id)) {
      throw new TypeError(field + ".keys must not contain duplicate algorithm IDs.");
    }
    seen.add(entry.id);
  });
}

function validateStreamingSignerRefs(
  refs: StreamingSignerRefV2[] | undefined,
  field: string,
): void {
  if (refs === undefined) return;
  if (!Array.isArray(refs) || refs.length > MAX_EXPECTED_SIGNERS) {
    throw new RangeError(field + " must contain no more than " + MAX_EXPECTED_SIGNERS + " signers.");
  }
  refs.forEach((reference, index) => {
    const itemField = field + "[" + index + "]";
    if (!reference || typeof reference !== "object") {
      throw new TypeError(itemField + " must be a signer reference.");
    }
    if ("contactId" in reference) {
      validateBoundedText(reference.contactId, itemField + ".contactId", 256);
    } else if ("accountId" in reference) {
      validateBoundedText(reference.accountId, itemField + ".accountId", 256);
    } else {
      validateStreamingExpectedSignerV2(reference, itemField);
    }
  });
}

function validateStreamingV2SignOptions(
  options?: StreamingSignV2Options,
): void {
  if (!options) return;
  validateKeyIdList(options.algorithms, "v2.algorithms");
  if (options.hashAlgorithm !== undefined) {
    validateBoundedText(options.hashAlgorithm, "v2.hashAlgorithm", 128);
  }
  validateStreamingSignerRefs(options.expectedSigners, "v2.expectedSigners");
  if (options.policy?.signers.mode === "allowlist") {
    options.policy.signers.allowedSigners.forEach((signer, index) =>
      validateStreamingExpectedSignerV2(signer, "v2.policy.signers.allowedSigners[" + index + "]"),
    );
  }
  if (options.policy?.algorithms.mode === "allowlist") {
    validateKeyIdList(options.policy.algorithms.allowedAlgorithms, "v2.policy.algorithms.allowedAlgorithms");
  }
  if (options.fileVersion) {
    if (!Number.isSafeInteger(options.fileVersion.version) || options.fileVersion.version < 1) {
      throw new RangeError("v2.fileVersion.version must be a positive safe integer.");
    }
    validateBoundedText(options.fileVersion.timestamp, "v2.fileVersion.timestamp", 128);
    validateBoundedText(options.fileVersion.contentHash.alg, "v2.fileVersion.contentHash.alg", 128);
    validateBoundedText(options.fileVersion.contentHash.hash, "v2.fileVersion.contentHash.hash", 1_024);
    if (options.fileVersion.previousVersionHash) {
      validateBoundedText(options.fileVersion.previousVersionHash.alg, "v2.fileVersion.previousVersionHash.alg", 128);
      validateBoundedText(options.fileVersion.previousVersionHash.hash, "v2.fileVersion.previousVersionHash.hash", 1_024);
    }
    if (options.fileVersion.createdBy !== undefined) {
      validateBoundedText(options.fileVersion.createdBy, "v2.fileVersion.createdBy", 256);
    }
    if (options.fileVersion.message !== undefined) {
      validateBoundedText(options.fileVersion.message, "v2.fileVersion.message", 4_096);
    }
  }
  if (options.trustedTsaSigner) {
    validateStreamingExpectedSignerV2(options.trustedTsaSigner, "v2.trustedTsaSigner");
  }
  if (options.existingEnvelope) {
    validateFileInputMetadata(options.existingEnvelope, "v2.existingEnvelope");
  }
}

function validateStreamingV2VerifyOptions(
  options: StreamingVerifyV2Options | undefined,
  target?: VerifyTarget,
): void {
  if (target?.address) {
    throw new TypeError("V2 streaming verification uses algorithm-indexed signer keys; use v2.expectedSigners or a local account/contact instead of legacy address targets.");
  }
  if (!options) return;
  validateStreamingSignerRefs(options.expectedSigners, "v2.expectedSigners");
  if (options.expectedSignerId !== undefined) {
    validateBoundedText(options.expectedSignerId, "v2.expectedSignerId", 256);
  }
  if (options.mimeType !== undefined) {
    validateBoundedText(options.mimeType, "v2.mimeType", 1_024);
  }
  if (options.allowEmbeddedSigners !== undefined && typeof options.allowEmbeddedSigners !== "boolean") {
    throw new TypeError("v2.allowEmbeddedSigners must be a boolean.");
  }
}

function validateStreamingSignArgs(
  args: StreamingEmbeddedSignArgs | StreamingDetachedSignArgs,
  priorFilePath?: string,
): void {
/** Invoke the native validate_operation_id operation. */
  validateOperationId(args.operationId);
/** Invoke the native validate_native_path operation. */
  validateNativePath(args.inputPath, "inputPath");
/** Invoke the native validate_native_path operation. */
  validateNativePath(args.outputPath, "outputPath");
/** Invoke the native validate_streaming_options operation. */
  validateStreamingOptions(args.streaming);
  validateStreamingProtocolVersion(args.protocolVersion, args.v2);
  validateStreamingV2SignOptions(args.v2);
  if ((args.protocolVersion ?? 2) === 2 && args.options?.expectedSigners?.length) {
    throw new TypeError("V2 streaming signer descriptors must be supplied through v2.expectedSigners.");
  }
  if ((args.protocolVersion ?? 2) === 2 && args.options && "existingEnvelope" in args.options && args.options.existingEnvelope) {
    throw new TypeError("V2 streaming detached co-signing uses v2.existingEnvelope.");
  }
  if (priorFilePath !== undefined) validateNativePath(priorFilePath, "priorFilePath");
  if (args.ctx?.accountId !== undefined) validateBoundedText(args.ctx.accountId, "accountId", 256);
/** Invoke the native validate_expected_signers operation. */
  validateExpectedSigners(args.options?.expectedSigners);
  if (args.options?.contentType !== undefined) validateBoundedText(args.options.contentType, "contentType", 1_024);
  if (args.options?.timestamp !== undefined) validateBoundedText(args.options.timestamp, "timestamp", 128);
  if (args.options?.mimeType !== undefined) validateBoundedText(args.options.mimeType, "mimeType", 1_024);
  if (args.options?.validUntil !== undefined) validateBoundedText(args.options.validUntil, "validUntil", 128);
  if (args.options && "tsa" in args.options && args.options.tsa && (args.protocolVersion ?? 2) === 2) {
    throw new TypeError("V2 detached streaming timestamp tokens must be passed through v2.tsa.");
  }
  if (args.options && "message" in args.options && args.options.message !== undefined) {
    validateBoundedText(args.options.message, "message", 4_096);
  }
  if (args.options && "existingEnvelope" in args.options && args.options.existingEnvelope) {
    validateFileInputMetadata(args.options.existingEnvelope, "existingEnvelope");
  }
}

function validateStreamingBatchV2SignOptions(
  options?: StreamingBatchSignV2Args["options"],
): void {
  if (!options) return;
  validateStreamingV2SignOptions(options);
  if (options.contentType !== undefined) validateBoundedText(options.contentType, "options.contentType", 1_024);
  if (options.timestamp !== undefined) validateBoundedText(options.timestamp, "options.timestamp", 128);
  if (options.validUntil !== undefined) validateBoundedText(options.validUntil, "options.validUntil", 128);
  if (options.message !== undefined) validateBoundedText(options.message, "options.message", 4_096);
  if (options.mimeType !== undefined) validateBoundedText(options.mimeType, "options.mimeType", 1_024);
  if (options.forceFallback !== undefined && typeof options.forceFallback !== "boolean") {
    throw new TypeError("options.forceFallback must be a boolean.");
  }
  if (options.continueOnError !== undefined && typeof options.continueOnError !== "boolean") {
    throw new TypeError("options.continueOnError must be a boolean.");
  }
}

function validateStreamingBatchV2VerifyOptions(
  options?: StreamingBatchVerifyV2Args["v2"],
): void {
  if (!options) {
    throw new TypeError("V2 MJKSMAP verification requires expectedSigners or allowEmbeddedSigners: true.");
  }
  validateStreamingSignerRefs(options.expectedSigners, "v2.expectedSigners");
  if (options.expectedSignerId !== undefined) {
    validateBoundedText(options.expectedSignerId, "v2.expectedSignerId", 256);
  }
  if (options.now !== undefined) validateBoundedText(options.now, "v2.now", 128);
  if (options.mimeType !== undefined) validateBoundedText(options.mimeType, "v2.mimeType", 1_024);
  for (const [value, field] of [
    [options.allowEmbeddedSigners, "v2.allowEmbeddedSigners"],
    [options.requireAllPresent, "v2.requireAllPresent"],
    [options.forceFallback, "v2.forceFallback"],
  ] as const) {
    if (value !== undefined && typeof value !== "boolean") {
      throw new TypeError(field + " must be a boolean.");
    }
  }
  validateKeyIdList(options.requiredAlgorithms, "v2.requiredAlgorithms");
  if ((options.expectedSigners?.length ?? 0) === 0 && options.allowEmbeddedSigners !== true) {
    throw new TypeError("V2 MJKSMAP verification requires trusted expectedSigners unless allowEmbeddedSigners is explicitly true.");
  }
}

function validateVerificationTarget(target?: VerifyTarget, requireTrusted = false): void {
  if (target?.accountId !== undefined) validateBoundedText(target.accountId, "accountId", 256);
  if (target?.contactId !== undefined) validateBoundedText(target.contactId, "contactId", 256);
  if (target?.address !== undefined) validateBoundedText(target.address, "address", 4_096);
  if (target?.expectedSignerId !== undefined) validateBoundedText(target.expectedSignerId, "expectedSignerId", 256);
  if (target?.mimeType !== undefined) validateBoundedText(target.mimeType, "mimeType", 1_024);
  if (target?.now !== undefined) validateBoundedText(target.now, "now", 128);
  if (requireTrusted && !target?.accountId && !target?.contactId && !target?.address) {
    throw new TypeError(
      "Streaming MJKSMAP verification requires a trusted accountId, contactId or address.",
    );
  }
}


function validateRequiredIdentifier(value: string, field: string): void {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new TypeError(field + " must not be empty.");
  }
  validateBoundedText(value, field, 256);
}

function validateKeyIdList(keyIds: KeyId[] | undefined, field: string): void {
  if (keyIds === undefined) return;
  if (!Array.isArray(keyIds)) throw new TypeError(field + " must be an array.");
  const seen = new Set<string>();
  keyIds.forEach((keyId, index) => {
    validateRequiredIdentifier(keyId, field + "[" + index + "]");
    if (seen.has(keyId)) {
      throw new TypeError(field + " must not contain duplicates: " + keyId);
    }
    seen.add(keyId);
  });
}

function normalizeMJKKEYInput(input: Uint8Array | readonly number[]): number[] {
  if (input.length === 0) throw new RangeError("MJKKEY input must not be empty.");
  const bytes = Array.from(input);
  for (let index = 0; index < bytes.length; index += 1) {
    const byte = bytes[index];
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new TypeError("MJKKEY input contains an invalid byte at index " + index + ".");
    }
  }
  return bytes;
}

type AnyOn = (type: string, listener: (payload: unknown) => void) => () => void;

/**
 * TypeScript facade over `tauri-plugin-majik-signature-client`.
 *
 * It extends the key client facade (accounts, lock/unlock, passphrases, the read-model and its
 * events all work exactly as there) and adds contacts, groups, stamps, logs, preferences,
 * signing and verification, seals, signature maps and backups. Every key, stamp and signature
 * operation runs in Rust.
 *
 * **Files:** pass `{ path }` (Rust reads and validates the file) rather than bytes. Results are
 * written to `output.path`, or returned inline as base64 when no path is given
 * (see `outputBytes()` / `outputBlob()`).
 *
 * Subclass this for the online features (see `MajikSignatureClientDatabase`): use `this.invoke()`
 * for further commands and `this.getUser()`-style state of your own.
 */
export class MajikSignatureClientTauri extends MajikKeyClientTauri {
  /** Set by `open()` when this call hydrated the Rust client (null if it was already open). */
  lastSigHydrateReport: SigHydrateReport | null = null;

  private unlistenStreamProgress: (() => void) | null = null;
  private readonly streamProgressListeners = new Set<
    (payload: StreamingProgressPayload) => void
  >();

/** Create the typed facade using the supplied native transport or the default Tauri transport. */
  constructor(options: MajikSignatureClientTauriOptions = {}) {
    super({
      plugin: SIGNATURE_PLUGIN,
      eventChannel: SIGNATURE_EVENT_CHANNEL,
      ...options,
    });
  }

/** Attach the dedicated streaming progress listener and initialize the native session. */
  protected override async initialize(): Promise<OpenedSession> {
    // Progress events use a dedicated channel so they never trigger snapshot refreshes
    // in the inherited key-client event pipeline.
    this.unlistenStreamProgress = await this.transport.listen<StreamingProgressEvent>(
      SIGNATURE_STREAM_PROGRESS_EVENT_CHANNEL,
      (event) => {
        if (event.type !== "stream-progress") return;
        for (const listener of [...this.streamProgressListeners]) {
          try {
            listener(event.payload);
          } catch (error) {
            console.error("[majik-signature-client] stream progress listener threw", error);
          }
        }
      },
    );

    try {
      const opened = await super.initialize();
      this.lastSigHydrateReport =
        opened.report as unknown as SigHydrateReport | null;

      const contract = await this.invoke<PluginContractInfo>("get_contract_info");
      const requiredFeatures = [
        "versioned-record-parse-verify",
        "v2-inspection-seal",
        "v2-chain-revision-order",
        "v2-buffered-batch-sign-verify",
        "v2-signroom-session",
        "v2-tsa-sign-verify",
        "v2-detached-mjksmap",
        "v2-detached-tsa-attachment",
        "v2-buffered-session-context",
      ];
      const missingFeatures = requiredFeatures.filter(
        (feature) => !contract.features.includes(feature),
      );
      if (
        contract.apiVersion !== "2.3.2" ||
        contract.contractVersion !== "2.3.2" ||
        contract.commandCount !== 198 ||
        missingFeatures.length > 0
      ) {
        throw new Error(
          "Incompatible Majik Signature native plugin: expected API/contract 2.3.2 " +
            "with 198 commands; received API " +
            String(contract.apiVersion) +
            ", contract " +
            String(contract.contractVersion) +
            ", command count " +
            String(contract.commandCount) +
            (missingFeatures.length > 0
              ? ", missing features: " + missingFeatures.join(", ")
              : ""),
        );
      }
      return opened;
    } catch (error) {
      this.unlistenStreamProgress?.();
      this.unlistenStreamProgress = null;
      throw error;
    }
  }

  /** Subscribe to native streaming progress without refreshing the signature read-model. */
/** Subscribe to native streaming progress without refreshing the signature read-model. */
  onStreamProgress(
    listener: (payload: StreamingProgressPayload) => void,
  ): () => void {
    this.streamProgressListeners.add(listener);
    return () => this.streamProgressListeners.delete(listener);
  }

  /** Stop progress notifications before disposing the inherited key/signature session. */
/** Release progress subscriptions and dispose the inherited key-client session. */
  override async dispose(): Promise<void> {
    this.unlistenStreamProgress?.();
    this.unlistenStreamProgress = null;
    this.streamProgressListeners.clear();
    await super.dispose();
  }

  /** Build the current Rust snapshot without rehydrating storage. */
/** Invoke the native snapshot_signature_client operation. */
  snapshotSignatureClient(): Promise<unknown> {
    return this.invoke<unknown>("snapshot");
  }

  /** Open the signature session and hydrate the Rust client if needed. */
/** Invoke the native open_signature_session operation. */
  openSignatureSession(): Promise<OpenedSession> {
    return this.invoke<OpenedSession>("open_session");
  }

  /** Reload contacts, logs, stamps and keys from storage without clobbering the key client setup. */
/** Invoke the native hydrate_signature_client operation. */
  hydrateSignatureClient(): Promise<SigHydrateReport> {
    return this.invoke<SigHydrateReport>("hydrate");
  }

  /** Reset managed signature data while preserving audit history. */
/** Invoke the native reset_data operation. */
  resetData(): Promise<void> {
    return this.invoke<void>("reset_data");
  }

  /** Subscribe to the signature client's own events (`sign`, `new-stamp`, `new-contact`, ...). */
  onSig<K extends SigOnlyEventType>(
    type: K,
    listener: (payload: SigOnlyEventMap[K]) => void,
  ): () => void {
    const on = (this as unknown as { on: AnyOn }).on.bind(this);
    return on(type, listener as (payload: unknown) => void);
  }

  /**
   * Run `fn` with the account unlocked for the whole callback, however many signing operations it
   * performs. The account is re-locked afterwards (unless one-time unlock is on), even if `fn`
   * throws.
   */
  async withSigningSession<T>(
    accountId: string | undefined,
    fn: () => Promise<T>,
  ): Promise<T> {
    await this.beginSigningSession(accountId);
    try {
      return await fn();
    } finally {
      await this.endSigningSession();
    }
  }

  /** Rename an account and keep its contact in the directory in sync. */
/** Invoke the native update_account_label operation. */
  override updateAccountLabel(id: string, label: string): Promise<void> {
    return super.updateAccountLabel(id, label);
  }

  /** Update an own account's contact meta (a non-empty label also renames the key). */
/** Invoke the native update_own_account_meta operation. */
  updateOwnAccountMeta(id: string, meta: MajikContactMeta): Promise<void> {
    return this.invoke<void>("update_own_account_meta", compact({ id, meta }));
  }

  // ── Crypto-agile account creation and recovery ──────────────────────────────

  /** Create an account with optional additional registry algorithms. */
  override createAccount(options: CreateAccountOptions): Promise<CreatedAccount> {
    validateKeyIdList(options.keys, "keys");
    return this.mutate<CreatedAccount>("create_account", {
      args: compact({ ...options }),
    });
  }

  /** Import a mnemonic backup with optional additional registry algorithms. */
  override importAccountFromMnemonicBackup(
    options: BackupAccountOptions,
  ): Promise<ImportedAccount> {
    validateKeyIdList(options.keys, "keys");
    return this.mutate<ImportedAccount>("import_account_from_mnemonic_backup", {
      args: compact({ ...options }),
    });
  }

  /** Replace an account from a mnemonic backup while preserving requested algorithms. */
  override replaceAccountFromMnemonicBackup(
    options: BackupAccountOptions,
  ): Promise<ImportedAccount> {
    validateKeyIdList(options.keys, "keys");
    return this.mutate<ImportedAccount>("replace_account_from_mnemonic_backup", {
      args: compact({ ...options }),
    });
  }

  /** Recover an account under a new passphrase with optional additional registry algorithms. */
  override replacePassphrase(options: ReplacePassphraseOptions): Promise<string> {
    validateKeyIdList(options.keys, "keys");
    return this.mutate<string>("replace_passphrase", {
      args: compact({ ...options }),
    });
  }

  // ── Crypto-agile key registry and encrypted account transfer ────────────────

  /** List the algorithm identifiers supported by the native Rust key registry. */
  getSupportedKeyIds(): Promise<KeyId[]> {
    return this.invoke<KeyId[]>("supported_key_ids");
  }

  /** List an account's key registry metadata and public keys; private keys are never returned. */
  listAccountKeys(id: string): Promise<KeyInfo[]> {
    validateRequiredIdentifier(id, "id");
    return this.invoke<KeyInfo[]>("list_account_keys", compact({ id }));
  }

  /** Check whether an account contains a particular registered key. */
  hasAccountKey(id: string, keyId: KeyId): Promise<boolean> {
    validateRequiredIdentifier(id, "id");
    validateRequiredIdentifier(keyId, "keyId");
    return this.invoke<boolean>("has_account_key", compact({ id, keyId }));
  }

  /** Check whether an account contains the requested set of registered keys. */
  hasAccountKeys(id: string, keyIds: KeyId[]): Promise<boolean> {
    validateRequiredIdentifier(id, "id");
    validateKeyIdList(keyIds, "keyIds");
    return this.invoke<boolean>("has_account_keys", compact({ id, keyIds }));
  }

  /**
   * Add algorithms to an existing account using its mnemonic and passphrase as proofs.
   * Keep both secrets short-lived and never log or persist them in the webview.
   */
  addAccountKeys(options: AddAccountKeysOptions): Promise<KeyId[]> {
    validateRequiredIdentifier(options.id, "id");
    if (!Array.isArray(options.keyIds) || options.keyIds.length === 0) {
      throw new TypeError("keyIds must contain at least one algorithm identifier.");
    }
    validateKeyIdList(options.keyIds, "keyIds");
    return this.mutate<KeyId[]>("add_account_keys", {
      args: compact({ ...options }),
    });
  }

  /**
   * Export an encrypted MJKKEY account container.
   * The native client locks and persists the source account before returning the bytes.
   */
  exportAccountMJKKEY(id: string): Promise<MJKKEYBytes> {
    validateRequiredIdentifier(id, "id");
    return this.mutate<MJKKEYBytes>("export_account_mjkkey", compact({ id }));
  }

  /**
   * Import an encrypted MJKKEY account container.
   * The restored account remains locked; the native client validates and decrypts the container.
   */
  importAccountMJKKEY(
    input: Uint8Array | readonly number[],
    meta?: MajikContactMeta,
  ): Promise<ImportedAccount> {
    const bytes = normalizeMJKKEYInput(input);
    return this.mutate<ImportedAccount>("import_account_mjkkey", {
      args: compact({ input: bytes, meta }),
    });
  }

/** Invoke the native get_user_app_preferences operation. */
  getUserAppPreferences(): Promise<UserAppPreferences> {
    return this.invoke<UserAppPreferences>("get_user_app_preferences");
  }

/** Invoke the native set_user_app_preferences operation. */
  setUserAppPreferences(preferences: UserAppPreferences): Promise<void> {
    return this.invoke<void>(
      "set_user_app_preferences",
      compact({ preferences }),
    );
  }

/** Invoke the native reset_user_app_preferences operation. */
  resetUserAppPreferences(): Promise<void> {
    return this.invoke<void>("reset_user_app_preferences");
  }

  /** History entries of the active account. */
/** Invoke the native list_history_logs operation. */
  listHistoryLogs(): Promise<HistoryLog[]> {
    return this.invoke<HistoryLog[]>("list_history_logs");
  }

  /** Audit entries of the active account. */
/** Invoke the native list_activity_logs operation. */
  listActivityLogs(): Promise<UserActivityLog[]> {
    return this.invoke<UserActivityLog[]>("list_activity_logs");
  }

/** Invoke the native clear_history_logs operation. */
  clearHistoryLogs(): Promise<void> {
    return this.invoke<void>("clear_history_logs");
  }

/** Invoke the native clear_activity_logs operation. */
  clearActivityLogs(): Promise<void> {
    return this.invoke<void>("clear_activity_logs");
  }

  /** Clear both logs for the active account and leave a restart audit entry. */
/** Invoke the native restart_logs operation. */
  restartLogs(): Promise<void> {
    return this.invoke<void>("restart_logs");
  }

/** Invoke the native hydrate_logs operation. */
  hydrateLogs(): Promise<void> {
    return this.invoke<void>("hydrate_logs");
  }

  /** Own-account label, else contact label, else a shortened id. */
/** Invoke the native resolve_signer_label operation. */
  resolveSignerLabel(signerId: string): Promise<string> {
    return this.invoke<string>("resolve_signer_label", compact({ signerId }));
  }

  /** Unlock once for several signing operations; pair with `endSigningSession()`. */
/** Invoke the native begin_signing_session operation. */
  beginSigningSession(accountId?: string): Promise<void> {
    return this.invoke<void>("begin_signing_session", compact({ accountId }));
  }

/** Invoke the native end_signing_session operation. */
  endSigningSession(): Promise<void> {
    return this.invoke<void>("end_signing_session");
  }

/** Invoke the native force_end_signing_session operation. */
  forceEndSigningSession(): Promise<void> {
    return this.invoke<void>("force_end_signing_session");
  }

/** Invoke the native is_signing_session_active operation. */
  isSigningSessionActive(): Promise<boolean> {
    return this.invoke<boolean>("is_signing_session_active");
  }

  /** Resolve the account's domain-separated Majik Key Solana signer address. */
/** Invoke the native get_solana_signer_address operation. */
  getSolanaSignerAddress(accountId?: string): Promise<string> {
    return this.invoke<string>(
      "get_solana_signer_address",
      compact({ accountId }),
    );
  }

  /**
   * Sign exact message bytes with the Majik Key Solana signer.
   * Only the 64-byte signature is returned; private key material remains in Rust.
   */
  async signSolanaMessage(
    message: Uint8Array,
    accountId?: string,
  ): Promise<Uint8Array> {
    const signature = await this.invoke<number[]>(
      "sign_solana_message",
      compact({ message: Array.from(message), accountId }),
    );
    if (
      !Array.isArray(signature) ||
      signature.length !== 64 ||
      !signature.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)
    ) {
      throw new Error("Rust returned an invalid Solana Ed25519 signature.");
    }
    return Uint8Array.from(signature);
  }

/** Invoke the native list_contacts operation. */
  listContacts(
    sortedByLabel?: boolean,
    majikahOnly?: boolean,
  ): Promise<SerializedMajikContact[]> {
    return this.invoke<SerializedMajikContact[]>(
      "list_contacts",
      compact({ sortedByLabel, majikahOnly }),
    );
  }

/** Invoke the native get_contact operation. */
  getContact(id: string): Promise<SerializedMajikContact | null> {
    return this.invoke<SerializedMajikContact | null>(
      "get_contact",
      compact({ id }),
    );
  }

/** Invoke the native get_contact_by_fingerprint operation. */
  getContactByFingerprint(
    fingerprint: string,
  ): Promise<SerializedMajikContact | null> {
    return this.invoke<SerializedMajikContact | null>(
      "get_contact_by_fingerprint",
      compact({ fingerprint }),
    );
  }

/** Invoke the native get_contact_by_address operation. */
  getContactByAddress(address: string): Promise<SerializedMajikContact | null> {
    return this.invoke<SerializedMajikContact | null>(
      "get_contact_by_address",
      compact({ address }),
    );
  }

/** Invoke the native add_contact operation. */
  addContact(contact: SerializedMajikContact): Promise<void> {
    return this.invoke<void>("add_contact", compact({ contact }));
  }

/** Invoke the native remove_contact operation. */
  removeContact(id: string): Promise<void> {
    return this.invoke<void>("remove_contact", compact({ id }));
  }

/** Invoke the native update_contact_meta operation. */
  updateContactMeta(id: string, meta: MajikContactMeta): Promise<void> {
    return this.invoke<void>("update_contact_meta", compact({ id, meta }));
  }

/** Invoke the native import_contact_from_json operation. */
  importContactFromJson(json: string): Promise<ApiResponse> {
    return this.invoke<ApiResponse>(
      "import_contact_from_json",
      compact({ json }),
    );
  }

/** Invoke the native import_contact_from_string operation. */
  importContactFromString(data: string): Promise<ApiResponse> {
    return this.invoke<ApiResponse>(
      "import_contact_from_string",
      compact({ data }),
    );
  }

/** Invoke the native export_contact_json operation. */
  exportContactJson(id: string): Promise<string | null> {
    return this.invoke<string | null>("export_contact_json", compact({ id }));
  }

/** Invoke the native export_contact_string operation. */
  exportContactString(id: string): Promise<string | null> {
    return this.invoke<string | null>("export_contact_string", compact({ id }));
  }

  /** Empty the directory; your own accounts' contacts are put back. */
/** Invoke the native clear_directory operation. */
  clearDirectory(): Promise<void> {
    return this.invoke<void>("clear_directory");
  }

/** Invoke the native set_majikah_status operation. */
  setMajikahStatus(
    id: string,
    status: boolean,
  ): Promise<SerializedMajikContact> {
    return this.invoke<SerializedMajikContact>(
      "set_majikah_status",
      compact({ id, status }),
    );
  }

/** Invoke the native block_contact operation. */
  blockContact(id: string): Promise<SerializedMajikContact> {
    return this.invoke<SerializedMajikContact>(
      "block_contact",
      compact({ id }),
    );
  }

/** Invoke the native unblock_contact operation. */
  unblockContact(id: string): Promise<SerializedMajikContact> {
    return this.invoke<SerializedMajikContact>(
      "unblock_contact",
      compact({ id }),
    );
  }

/** Invoke the native list_groups operation. */
  listGroups(
    includeSystem?: boolean,
    sortedByName?: boolean,
  ): Promise<SerializedMajikContactGroup[]> {
    return this.invoke<SerializedMajikContactGroup[]>(
      "list_groups",
      compact({ includeSystem, sortedByName }),
    );
  }

/** Invoke the native get_group operation. */
  getGroup(id: string): Promise<SerializedMajikContactGroup | null> {
    return this.invoke<SerializedMajikContactGroup | null>(
      "get_group",
      compact({ id }),
    );
  }

/** Invoke the native get_contacts_in_group operation. */
  getContactsInGroup(id: string): Promise<SerializedMajikContact[]> {
    return this.invoke<SerializedMajikContact[]>(
      "get_contacts_in_group",
      compact({ id }),
    );
  }

/** Invoke the native create_group operation. */
  createGroup(args: CreateGroupArgs): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "create_group",
      compact({ args }),
    );
  }

/** Invoke the native remove_group operation. */
  removeGroup(id: string): Promise<ApiResponse> {
    return this.invoke<ApiResponse>("remove_group", compact({ id }));
  }

/** Invoke the native update_group_meta operation. */
  updateGroupMeta(
    args: UpdateGroupMetaArgs,
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "update_group_meta",
      compact({ args }),
    );
  }

/** Invoke the native add_contact_to_group operation. */
  addContactToGroup(
    groupId: string,
    contactId: string,
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "add_contact_to_group",
      compact({ groupId, contactId }),
    );
  }

/** Invoke the native add_contacts_to_group operation. */
  addContactsToGroup(
    groupId: string,
    contactIds: string[],
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "add_contacts_to_group",
      compact({ groupId, contactIds }),
    );
  }

/** Invoke the native remove_contact_from_group operation. */
  removeContactFromGroup(
    groupId: string,
    contactId: string,
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "remove_contact_from_group",
      compact({ groupId, contactId }),
    );
  }

/** Invoke the native move_contact_between_groups operation. */
  moveContactBetweenGroups(
    contactId: string,
    fromGroupId: string,
    toGroupId: string,
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "move_contact_between_groups",
      compact({ contactId, fromGroupId, toGroupId }),
    );
  }

/** Invoke the native add_contact_to_favorites operation. */
  addContactToFavorites(
    contactId: string,
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "add_contact_to_favorites",
      compact({ contactId }),
    );
  }

/** Invoke the native remove_contact_from_favorites operation. */
  removeContactFromFavorites(
    contactId: string,
  ): Promise<SerializedMajikContactGroup> {
    return this.invoke<SerializedMajikContactGroup>(
      "remove_contact_from_favorites",
      compact({ contactId }),
    );
  }

  /** The account must be unlocked (stamps are encrypted to its key). */
/** Invoke the native create_stamp operation. */
  createStamp(args: CreateStampArgs): Promise<StampMeta> {
    return this.invoke<StampMeta>("create_stamp", compact({ args }));
  }

/** Invoke the native list_stamps operation. */
  listStamps(kind?: StampAssetKind): Promise<StampMeta[]> {
    return this.invoke<StampMeta[]>("list_stamps", compact({ kind }));
  }

/** Invoke the native list_stamps_for_active_account operation. */
  listStampsForActiveAccount(): Promise<StampMeta[]> {
    return this.invoke<StampMeta[]>("list_stamps_for_active_account");
  }

  /** Load and decrypt the active account's stamps into memory. */
/** Invoke the native hydrate_stamps operation. */
  hydrateStamps(): Promise<SkippedItem[]> {
    return this.invoke<SkippedItem[]>("hydrate_stamps");
  }

  /** Wipe decrypted stamps from memory. */
/** Invoke the native lock_stamps operation. */
  lockStamps(): Promise<number> {
    return this.invoke<number>("lock_stamps");
  }

/** Invoke the native get_stamp operation. */
  getStamp(id: string): Promise<StampMeta | null> {
    return this.invoke<StampMeta | null>("get_stamp", compact({ id }));
  }

  /** Plaintext of a hydrated stamp; null if it is not hydrated. */
/** Invoke the native get_decrypted_stamp operation. */
  getDecryptedStamp(
    id: string,
    output?: OutputTarget,
  ): Promise<BytesOutput | null> {
    return this.invoke<BytesOutput | null>(
      "get_decrypted_stamp",
      compact({ id, output }),
    );
  }

/** Invoke the native decrypt_stamp_content operation. */
  decryptStampContent(
    id: string,
    accountId?: string,
    output?: OutputTarget,
  ): Promise<BytesOutput> {
    return this.invoke<BytesOutput>(
      "decrypt_stamp_content",
      compact({ id, accountId, output }),
    );
  }

/** Invoke the native rename_stamp operation. */
  renameStamp(id: string, name: string): Promise<StampMeta> {
    return this.invoke<StampMeta>("rename_stamp", compact({ id, name }));
  }

/** Invoke the native replace_stamp_content operation. */
  replaceStampContent(
    id: string,
    input: FileInput,
    mimeType?: string,
    accountId?: string,
  ): Promise<StampMeta> {
    return this.invoke<StampMeta>(
      "replace_stamp_content",
      compact({ id, input, mimeType, accountId }),
    );
  }

/** Invoke the native remove_stamp operation. */
  removeStamp(id: string): Promise<void> {
    return this.invoke<void>("remove_stamp", compact({ id }));
  }

/** Invoke the native inspect_stamp operation. */
  inspectStamp(
    input: FileInput,
  ): Promise<{ hasPixelRow: boolean; hasDct: boolean }> {
    return this.invoke<{ hasPixelRow: boolean; hasDct: boolean }>(
      "inspect_stamp",
      compact({ input }),
    );
  }

/** Invoke the native is_stamped operation. */
  isStamped(input: FileInput): Promise<boolean> {
    return this.invoke<boolean>("is_stamped", compact({ input }));
  }

/** Invoke the native sign_text operation. */
  signText(
    text: string,
    options?: SignTextOptions,
    ctx?: Ctx,
  ): Promise<SignTextResult> {
    return this.invoke<SignTextResult>(
      "sign_text",
      compact({ text, options, ctx }),
    );
  }




  /** Check whether an existing V2 envelope is eligible for an external chain anchor. */
  canAnchorV2File(args: CanAnchorV2FileArgs): Promise<Json> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    return this.invoke<Json>("can_anchor_v2_file", compact({ args }));
  }

  /** Register an externally confirmed V2 chain anchor in the file envelope. */
  registerV2ChainAnchor(args: RegisterV2ChainAnchorArgs): Promise<V2AnchorRegistrationResult> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    validateV2ChainAnchor(args.anchor);
    return this.invoke<V2AnchorRegistrationResult>("register_v2_chain_anchor", compact({ args }));
  }

  /** Remove V2 signature metadata while preserving the file payload. */
  stripV2Signature(args: StripV2SignatureArgs): Promise<BytesOutput> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    return this.invoke<BytesOutput>("strip_v2_signature", compact({ args }));
  }

  /** Extract V2 per-signer signature records from a file. */
  extractV2Signatures(args: ExtractV2SignaturesArgs): Promise<MajikSignatureV2RecordJson[]> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    return this.invoke<MajikSignatureV2RecordJson[]>("extract_v2_signatures", compact({ args }));
  }

  /** Verify the embedded V2 revision chain with independently trusted signer material. */
  verifyV2FileChain(args: VerifyV2FileChainArgs): Promise<V2FileChainVerificationResult> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    validateV2TrustOptions(args.expectedSigners, args.allowEmbeddedSigners, args.now);
    return this.invoke<V2FileChainVerificationResult>("verify_v2_file_chain", compact({ args }));
  }

  /** Verify a detached V2 revision chain with independently trusted signer material. */
  verifyV2DetachedChain(args: VerifyV2DetachedChainArgs): Promise<V2FileChainVerificationResult> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    validateFileInputMetadata(args.envelope, "envelope");
    validateV2TrustOptions(args.expectedSigners, args.allowEmbeddedSigners, args.now);
    return this.invoke<V2FileChainVerificationResult>("verify_v2_detached_chain", compact({ args }));
  }

  /** Verify archived V2 revisions against an embedded signature chain. */
  verifyV2FileRevisions(args: VerifyV2FileRevisionsArgs): Promise<V2RevisionSetVerificationResult> {
    validateFileInputMetadata(args.finalFile, "finalFile");
    validateV2RevisionInputs(args.revisions);
    validateV2TrustOptions(args.expectedSigners, args.allowEmbeddedSigners, args.now);
    return this.invoke<V2RevisionSetVerificationResult>("verify_v2_file_revisions", compact({ args }));
  }

  /** Verify archived V2 revisions against detached signature evidence. */
  verifyV2DetachedRevisions(args: VerifyV2DetachedRevisionsArgs): Promise<V2RevisionSetVerificationResult> {
    validateFileInputMetadata(args.finalFile, "finalFile");
    validateFileInputMetadata(args.envelope, "envelope");
    validateV2RevisionInputs(args.revisions);
    validateV2TrustOptions(args.expectedSigners, args.allowEmbeddedSigners, args.now);
    return this.invoke<V2RevisionSetVerificationResult>("verify_v2_detached_revisions", compact({ args }));
  }

  /** Verify chronological V2 signer order against an independently trusted signer sequence. */
  verifyV2FileOrder(args: VerifyV2FileOrderArgs): Promise<V2SignatureOrderResult> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    validateV2TrustOptions(args.expectedSigners, args.allowEmbeddedSigners, args.now);
    validateV2SignerList(args.expectedOrder, "expectedOrder", false);
    validateV2SignerList(args.trustedTsaSigners, "trustedTsaSigners", true);
    return this.invoke<V2SignatureOrderResult>("verify_v2_file_order", compact({ args }));
  }

  /** Verify detached V2 signer order against an independently trusted signer sequence. */
  verifyV2DetachedOrder(args: VerifyV2DetachedOrderArgs): Promise<V2SignatureOrderResult> {
    validateV2FileWorkflowInput(args.input, args.mimeType);
    validateFileInputMetadata(args.envelope, "envelope");
    validateV2TrustOptions(args.expectedSigners, args.allowEmbeddedSigners, args.now);
    validateV2SignerList(args.expectedOrder, "expectedOrder", false);
    validateV2SignerList(args.trustedTsaSigners, "trustedTsaSigners", true);
    return this.invoke<V2SignatureOrderResult>("verify_v2_detached_order", compact({ args }));
  }

  /** Read the native plugin API/command contract and supported feature set. */
  getContractInfo(): Promise<PluginContractInfo> {
    return this.invoke<PluginContractInfo>("get_contract_info");
  }

  /** Sign multiple embedded V2 files in one native batch request. */
  batchSignFilesVersioned(args: BatchEmbeddedSignArgsV2): Promise<BatchEmbeddedSignResultV2> {
    validateBatchEmbeddedSignArgs(args);
    return this.invoke<BatchEmbeddedSignResultV2>(
      "batch_sign_files_versioned",
      compact({ args }),
    );
  }

  /** Verify mixed V1/V2 embedded files independently while preserving input order. */
  batchVerifyFilesVersioned(args: MixedBatchVerifyArgsV2): Promise<MixedBatchVerifyResultV2> {
    validateMixedBatchVerifyArgs(args);
    return this.invoke<MixedBatchVerifyResultV2>(
      "batch_verify_files_versioned",
      compact({ args }),
    );
  }

  /** Sign one buffered detached V2 SignRoom participant record. */
  signSessionFileV2(args: SignSessionFileV2Args): Promise<SessionSignedV2> {
    validateFileInputMetadata(args.input, "input");
    validateSessionContext(args.sessionContext);
    validateV2SignerRefs(args.expectedSigners, "expectedSigners");
    validateOptionalV2SignerRef(args.trustedTsaSigner, "trustedTsaSigner");
    if ((args.tsa === undefined) !== (args.trustedTsaSigner === undefined)) {
      throw new TypeError("tsa and trustedTsaSigner must be supplied together for V2 session signing.");
    }
    if (args.existingEnvelope !== undefined) validateFileInputMetadata(args.existingEnvelope, "existingEnvelope");
    if (args.output?.path !== undefined) validateBoundedText(args.output.path, "output.path", 4096);
    if (args.envelopeOutput?.path !== undefined) validateBoundedText(args.envelopeOutput.path, "envelopeOutput.path", 4096);
    return this.invoke<SessionSignedV2>("sign_session_file_v2", compact({ args }));
  }

  /** Verify V2 SignRoom signatures against authoritative server-issued session contexts and signer keys. */
  verifySessionFileV2(args: VerifySessionFileV2Args): Promise<SessionFileVerificationResultV2> {
    validateFileInputMetadata(args.input, "input");
    validateFileInputMetadata(args.envelope, "envelope");
    validateSessionVerificationTrust(args);
    return this.invoke<SessionFileVerificationResultV2>(
      "verify_session_file_v2",
      compact({ args }),
    );
  }

  /** Issue a V2 TSA token with a local signing account. */
  signTsaV2(args: SignTsaV2Args): Promise<MajikTimestampV2> {
    validateTsaRequestV2(args.request);
    validateTsaIdentityV2(args.identity);
    return this.invoke<MajikTimestampV2>("sign_tsa_v2", compact({ args }));
  }

  /** Verify a V2 TSA token, optionally pinning the TSA to an independent signer reference. */
  verifyTsaV2(args: VerifyTsaV2Args): Promise<TsaVerificationResultV2> {
    validateBoundedText(args.signature, "signature", 16 * 1024 * 1024);
    if (!args.signature.trim()) throw new TypeError("signature must not be empty.");
    validateOptionalV2SignerRef(args.trustedTsaSigner, "trustedTsaSigner");
    return this.invoke<TsaVerificationResultV2>("verify_tsa_v2", compact({ args }));
  }

  /** Sign detached files into one V2 MJKSMAP manifest or individual MJKSIG sidecars. */
  signBatchDetachedV2(args: SignBatchDetachedV2Args): Promise<SignBatchDetachedV2Result> {
    validateSignBatchDetachedV2Args(args);
    return this.invoke<SignBatchDetachedV2Result>("sign_batch_detached_v2", compact({ args }));
  }

  /** Verify supplied files against a validated V2 MJKSMAP manifest. */
  verifyFilesFromV2MjksMap(args: VerifyFilesFromV2MjksMapArgs): Promise<VerifyFilesFromV2MjksMapResult> {
    validateVerifyFilesFromV2MjksMapArgs(args);
    return this.invoke<VerifyFilesFromV2MjksMapResult>(
      "verify_files_from_v2_mjksmap",
      compact({ args }),
    );
  }

  /** Inspect V2 envelope metadata, signer state, external anchors and seal integrity. */
  inspectV2File(args: InspectV2FileArgs): Promise<VersionedV2FileInspection> {
    validateFileInputMetadata(args.input, "input");
    if (args.mimeType !== undefined) validateBoundedText(args.mimeType, "mimeType", 255);
    return this.invoke<VersionedV2FileInspection>("inspect_v2_file", compact({ args }));
  }

  /** Add a V2 integrity seal to an existing V2 file. */
  sealV2File(args: SealV2FileArgs): Promise<SealedV2FileResult> {
    validateFileInputMetadata(args.input, "input");
    validateBoundedText(args.sealedBy, "sealedBy", 256);
    if (!args.sealedBy.trim()) throw new TypeError("sealedBy must not be empty.");
    if (args.timestamp !== undefined) validateBoundedText(args.timestamp, "timestamp", 128);
    if (args.mimeType !== undefined) validateBoundedText(args.mimeType, "mimeType", 255);
    if (args.hashAlgorithm !== undefined) validateBoundedText(args.hashAlgorithm, "hashAlgorithm", 128);
    if (args.forceFallback !== undefined && typeof args.forceFallback !== "boolean") {
      throw new TypeError("forceFallback must be a boolean.");
    }
    return this.invoke<SealedV2FileResult>("seal_v2_file", compact({ args }));
  }

  /** Parse a raw JSON or canonical Base64 V1/V2 record without authenticating it. */
  parseVersionedSignature(input: string): Promise<VersionedSignatureRecordResult> {
    if (!input?.trim()) throw new TypeError("input must be a non-empty signature record.");
    validateBoundedText(input, "input", 16 * 1024 * 1024);
    return this.invoke<VersionedSignatureRecordResult>(
      "parse_versioned_signature",
      compact({ input }),
    );
  }

  /** Parse the canonical Base64 serialization of a V1/V2 record. */
  deserializeVersionedSignature(serialized: string): Promise<VersionedSignatureRecordResult> {
    if (!serialized?.trim()) throw new TypeError("serialized must be a non-empty signature record.");
    validateBoundedText(serialized, "serialized", 16 * 1024 * 1024);
    return this.invoke<VersionedSignatureRecordResult>(
      "deserialize_versioned_signature",
      compact({ serialized }),
    );
  }

  /** Parse a bounded CBOR record from a path or small inline FileInput. */
  parseVersionedSignatureCbor(input: FileInput): Promise<VersionedSignatureRecordResult> {
    if (!input || typeof input !== "object") {
      throw new TypeError("input must be a FileInput object.");
    }
    return this.invoke<VersionedSignatureRecordResult>(
      "parse_versioned_signature_cbor",
      compact({ input }),
    );
  }

  /** Verify original content bytes using independently trusted expected-signer material. */
  verifyVersionedSignature(
    args: VerifyVersionedSignatureArgs,
  ): Promise<VersionedRecordVerificationResult> {
    validateVersionedRecordVerificationArgs(args.signature, args.expectedSigner, args.now);
    if (!args.content || typeof args.content !== "object") {
      throw new TypeError("content must be a FileInput object.");
    }
    return this.invoke<VersionedRecordVerificationResult>(
      "verify_versioned_signature",
      compact({ args }),
    );
  }

  /** Verify the signed commitment only; this does not verify original content bytes. */
  verifyVersionedCommitment(
    args: VerifyVersionedCommitmentArgs,
  ): Promise<VersionedCommitmentVerificationResult> {
    validateVersionedRecordVerificationArgs(args.signature, args.expectedSigner, args.now);
    return this.invoke<VersionedCommitmentVerificationResult>(
      "verify_versioned_commitment",
      compact({ args }),
    );
  }

  /** Verify a digest independently established by the caller against a signed commitment. */
  verifyVersionedDigest(
    args: VerifyVersionedDigestArgs,
  ): Promise<VersionedDigestVerificationResult> {
    validateVersionedRecordVerificationArgs(args.signature, args.expectedSigner, args.now);
    if (typeof args.expectedDigest !== "string" &&
      (!args.expectedDigest || typeof args.expectedDigest !== "object" ||
        typeof args.expectedDigest.alg !== "string" ||
        typeof args.expectedDigest.hash !== "string")) {
      throw new TypeError("expectedDigest must be a Base64 digest or tagged { alg, hash } value.");
    }
    if (args.expectedSessionContextHash !== undefined) {
      validateBoundedText(args.expectedSessionContextHash, "expectedSessionContextHash", 256);
    }
    return this.invoke<VersionedDigestVerificationResult>(
      "verify_versioned_digest",
      compact({ args }),
    );
  }

/** Sign text using V2 by default or an explicit V1 compatibility override. */
  signTextVersioned(args: VersionedSignTextArgs): Promise<VersionedSignTextResult> {
    validateVersionedSignTextArgs(args);
    return this.invoke<VersionedSignTextResult>(
      "sign_text_versioned",
      compact({ args }),
    );
  }

/** Invoke the native verify_text operation. */
  verifyText(args: VerifyTextArgs): Promise<VerifyResult> {
    return this.invoke<VerifyResult>("verify_text", compact({ args }));
  }

/** Verify a V1 or V2 text record while preserving its protocol-specific result. */
  verifyTextVersioned(args: VersionedVerifyTextArgs): Promise<VersionedVerifyTextResult> {
    validateVersionedVerifyTextArgs(args);
    return this.invoke<VersionedVerifyTextResult>(
      "verify_text_versioned",
      compact({ args }),
    );
  }

/** Invoke the native get_signature_metadata operation. */
  getSignatureMetadata(serialized: string): Promise<SignatureMetadata> {
    return this.invoke<SignatureMetadata>(
      "get_signature_metadata",
      compact({ serialized }),
    );
  }

  /** Stream-sign a native file path and atomically publish the embedded output. */
/** Invoke the native sign_file_embedded_stream operation. */
  signFileEmbeddedStream(
    args: StreamingEmbeddedSignArgs,
  ): Promise<StreamingSignResult> {
    validateStreamingSignArgs(args);
    return this.invoke<StreamingSignResult>(
      "sign_file_embedded_stream",
      compact({ args }),
    );
  }

  /** Stream-sign a native file path and atomically publish a detached .mjksig envelope. */
/** Invoke the native sign_file_detached_stream operation. */
  signFileDetachedStream(
    args: StreamingDetachedSignArgs,
  ): Promise<StreamingSignResult> {
    validateStreamingSignArgs(args);
    return this.invoke<StreamingSignResult>(
      "sign_file_detached_stream",
      compact({ args }),
    );
  }

  /** Stream-sign an embedded revision using a native path to the prior signed file. */
/** Invoke the native sign_file_embedded_stream_with_prior operation. */
  signFileEmbeddedStreamWithPrior(
    args: StreamingEmbeddedRevisionArgs,
  ): Promise<StreamingSignResult> {
    validateStreamingSignArgs(args, args.priorFilePath);
    return this.invoke<StreamingSignResult>(
      "sign_file_embedded_stream_with_prior",
      compact({ args }),
    );
  }

  /** Stream-sign a detached revision using a native path to the prior signed file. */
/** Invoke the native sign_file_detached_stream_with_prior operation. */
  signFileDetachedStreamWithPrior(
    args: StreamingDetachedRevisionArgs,
  ): Promise<StreamingSignResult> {
    validateStreamingSignArgs(args, args.priorFilePath);
    return this.invoke<StreamingSignResult>(
      "sign_file_detached_stream_with_prior",
      compact({ args }),
    );
  }

  /** Stream-sign an embedded V2 revision using the prior signed file's native path. */
  signFileEmbeddedStreamWithPriorV2(
    args: StreamingEmbeddedRevisionV2Args,
  ): Promise<StreamingSignResult> {
    validateStreamingSignArgs(args, args.priorFilePath);
    return this.invoke<StreamingSignResult>(
      "sign_file_embedded_stream_with_prior_v2",
      compact({ args }),
    );
  }

  /** Stream-sign a detached V2 revision using its prior source path and V2 MJKSIG sidecar. */
  signFileDetachedStreamWithPriorV2(
    args: StreamingDetachedRevisionV2Args,
  ): Promise<StreamingSignResult> {
    validateStreamingSignArgs(args, args.priorFilePath);
    if (!args.v2?.existingEnvelope) {
      throw new TypeError("V2 detached prior-path revision requires v2.existingEnvelope.");
    }
    if (args.options && args.options.expectedSigners?.length) {
      throw new TypeError("V2 signer references must be supplied through v2.expectedSigners.");
    }
    if (args.options?.existingEnvelope || args.options?.tsa) {
      throw new TypeError("V2 detached prior-path options must use v2.existingEnvelope; legacy envelope and TSA options are not accepted.");
    }
    if (args.v2.tsa || args.v2.trustedTsaSigner) {
      throw new TypeError("The V2 prior-path revision API does not accept TSA attachment options.");
    }
    return this.invoke<StreamingSignResult>(
      "sign_file_detached_stream_with_prior_v2",
      compact({ args }),
    );
  }

  /** Verify an embedded signature directly from a native file path. */
/** Invoke the native verify_file_embedded_stream operation. */
  verifyFileEmbeddedStream(args: StreamingVerifyArgs): Promise<StreamingVerifyResult> {
    validateOperationId(args.operationId);
    validateNativePath(args.inputPath, "inputPath");
    validateStreamingOptions(args.streaming);
    validateVerificationTarget(args.target);
    validateStreamingProtocolVersion(args.protocolVersion, args.v2);
    if ((args.protocolVersion ?? 2) === 2) {
      validateStreamingV2VerifyOptions(args.v2, args.target);
    }
    return this.invoke<StreamingVerifyResult>(
      "verify_file_embedded_stream",
      compact({ args }),
    );
  }

  /** Verify a native file against a detached envelope path. */
/** Invoke the native verify_file_detached_stream operation. */
  verifyFileDetachedStream(
    args: StreamingDetachedVerifyArgs,
  ): Promise<StreamingVerifyResult> {
    validateOperationId(args.operationId);
    validateNativePath(args.inputPath, "inputPath");
    validateNativePath(args.envelopePath, "envelopePath");
    validateStreamingOptions(args.streaming);
    validateVerificationTarget(args.target);
    validateStreamingProtocolVersion(args.protocolVersion, args.v2);
    if ((args.protocolVersion ?? 2) === 2) {
      validateStreamingV2VerifyOptions(args.v2, args.target);
    }
    return this.invoke<StreamingVerifyResult>(
      "verify_file_detached_stream",
      compact({ args }),
    );
  }


  /**
   * Sign native paths as one MJKSMAP or a set of detached sidecars.
   *
   * Input metadata is validated before IPC; the Rust client opens and streams each source file.
   */
  signBatchDetachedPathsStream(
    args: StreamingBatchSignArgs,
  ): Promise<StreamingBatchSignResult> {
    validateOperationId(args.operationId);
    validateStreamingBatchInputs(args.inputs);
    validateBatchStreamingOptions(args.streaming);
    validateSigningMetadata(args.options);
    if (args.ctx?.accountId !== undefined) validateBoundedText(args.ctx.accountId, "accountId", 256);

    switch (args.options?.mode ?? "map") {
      case "map":
        validateNativePath(args.mapOutputPath ?? "", "mapOutputPath");
        break;
      case "separate":
        validateNativePath(args.outputDir ?? "", "outputDir");
        break;
      default:
        throw new TypeError("options.mode must be 'map' or 'separate'.");
    }

    return this.invoke<StreamingBatchSignResult>(
      "sign_batch_detached_paths_stream",
      compact({ args }),
    );
  }

  /**
   * Verify native file paths against an MJKSMAP using a trusted signer key.
   *
   * The Rust verifier requires an account, contact or address; it does not use self-reported keys.
   */
  verifyMjksMapPathsStream(
    args: StreamingBatchVerifyArgs,
  ): Promise<MapVerify> {
    validateOperationId(args.operationId);
    validateNativePath(args.mapPath, "mapPath");
    validateStreamingBatchInputs(args.inputs);
    validateBatchStreamingOptions(args.streaming);
    validateVerificationTarget(args.target, true);
    return this.invoke<MapVerify>(
      "verify_mjks_map_paths_stream",
      compact({ args }),
    );
  }

  /**
   * Sign native paths into a V2 MJKSMAP or V2 detached sidecars.
   * Supports crypto-agile algorithms, signer policies and format fallback.
   */
  signBatchDetachedPathsStreamV2(
    args: StreamingBatchSignV2Args,
  ): Promise<StreamingBatchSignResult> {
    validateOperationId(args.operationId);
    validateStreamingBatchInputs(args.inputs);
    validateBatchStreamingOptions(args.streaming);
    validateStreamingBatchV2SignOptions(args.options);
    if (args.ctx?.accountId !== undefined) validateBoundedText(args.ctx.accountId, "accountId", 256);

    switch (args.options?.mode ?? "map") {
      case "map":
        validateNativePath(args.mapOutputPath ?? "", "mapOutputPath");
        break;
      case "separate":
        validateNativePath(args.outputDir ?? "", "outputDir");
        break;
      default:
        throw new TypeError("options.mode must be 'map' or 'separate'.");
    }

    return this.invoke<StreamingBatchSignResult>(
      "sign_batch_detached_paths_stream_v2",
      compact({ args }),
    );
  }

  /**
   * Verify native files against a V2 MJKSMAP. Use independent algorithm-indexed keys
   * whenever signer identity must be established; embedded-key verification is opt-in.
   */
  verifyV2MjksMapPathsStream(
    args: StreamingBatchVerifyV2Args,
  ): Promise<MapVerifyV2> {
    validateOperationId(args.operationId);
    validateNativePath(args.mapPath, "mapPath");
    validateStreamingBatchInputs(args.inputs);
    validateBatchStreamingOptions(args.streaming);
    validateStreamingBatchV2VerifyOptions(args.v2);
    if (args.ctx?.accountId !== undefined) validateBoundedText(args.ctx.accountId, "accountId", 256);
    return this.invoke<MapVerifyV2>(
      "verify_v2_mjks_map_paths_stream",
      compact({ args }),
    );
  }

  /** Inspect current RAM availability, CPU concurrency and platform information. */
/** Invoke the native get_system_profile operation. */
  getSystemProfile(): Promise<SystemProfile> {
    return this.invoke<SystemProfile>("get_system_profile");
  }

  /** Retrieve the native plugin's current adaptive streaming recommendation. */
/** Invoke the native get_recommended_streaming_config operation. */
  getRecommendedStreamingConfig(): Promise<RecommendedStreamingConfig> {
    return this.invoke<RecommendedStreamingConfig>("get_recommended_streaming_config");
  }

  /** Request cancellation; resolves true only when the operation ID was active. */
/** Invoke the native cancel_stream operation. */
  cancelStream(operationId: string): Promise<boolean> {
    validateOperationId(operationId);
    return this.invoke<boolean>("cancel_stream", compact({ operationId }));
  }

  /** Sign `input` and embed the signature. Writes to `output.path`, or returns bytes inline. */
/** Invoke the native sign_file operation. */
  signFile(args: SignFileArgs): Promise<SignedFile> {
    return this.invoke<SignedFile>("sign_file", compact({ args }));
  }

  /** Sign `input` and produce a separate `.mjksig` envelope. */
/** Invoke the native sign_file_detached operation. */
  signFileDetached(args: SignDetachedArgs): Promise<DetachedSigned> {
    return this.invoke<DetachedSigned>("sign_file_detached", compact({ args }));
  }

/** Sign a buffered file using V2 by default or an explicit V1 override. */
  signFileVersioned(args: VersionedSignFileArgs): Promise<VersionedSignedFile> {
    validateVersionedFileSignArgs(args);
    const v2Options = args.options?.v2;
    if (v2Options?.tsa !== undefined || v2Options?.trustedTsaSigner !== undefined) {
      throw new TypeError("TSA attachment is supported only for detached V2 signing.");
    }
    if (v2Options?.sessionContextHash !== undefined) {
      if (args.options?.protocolVersion === 1 || args.options?.v1 !== undefined) {
        throw new TypeError("sessionContextHash is supported only for V2 embedded signing.");
      }
      return this.invoke<VersionedSignedFile>(
        "sign_file_versioned_with_session_context",
        compact({
          args: {
            input: args.input,
            output: args.output,
            options: v2Options,
            context: args.ctx,
          },
        }),
      );
    }
    return this.invoke<VersionedSignedFile>("sign_file_versioned", compact({ args }));
  }

/** Sign a buffered file into a detached V1/V2 MJKSIG envelope. V2 is the default. */
  signFileDetachedVersioned(args: VersionedSignDetachedFileArgs): Promise<VersionedDetachedSignedFile> {
    validateVersionedFileSignArgs(args);
    const requestedVersion = args.options?.protocolVersion ?? (args.options?.v1 ? 1 : 2);
    const v2Options = args.options?.v2;
    if (v2Options?.tsa !== undefined || v2Options?.sessionContextHash !== undefined) {
      if (requestedVersion !== 2 || args.options?.v1 !== undefined) {
        throw new TypeError("V2 TSA tokens can only be attached to V2 detached signatures.");
      }
      if (v2Options.tsa !== undefined && v2Options.trustedTsaSigner === undefined) {
        throw new TypeError("trustedTsaSigner is required when a V2 TSA token is attached.");
      }
      if (v2Options.tsa === undefined && v2Options.trustedTsaSigner !== undefined) {
        throw new TypeError("A trusted TSA signer cannot be supplied without a V2 TSA token.");
      }
      const { tsa, trustedTsaSigner, ...options } = v2Options;
      return this.invoke<VersionedDetachedSignedFile>(
        "sign_file_detached_versioned_with_tsa",
        compact({
          args: {
            input: args.input,
            output: args.output,
            strippedOutput: args.strippedOutput,
            options,
            tsa,
            trustedTsaSigner,
            context: args.ctx,
          },
        }),
      );
    }
    return this.invoke<VersionedDetachedSignedFile>(
      "sign_file_detached_versioned",
      compact({ args }),
    );
  }

  /** Sign a SignRoom document using the issued challenge and revision-chain commitment. */
/** Invoke the native sign_session_file operation. */
  signSessionFile(args: SignSessionFileArgs): Promise<SessionSigned> {
    return this.invoke<SessionSigned>("sign_session_file", compact({ args }));
  }

  /** Encrypt a SignRoom source with the owner's public key and pinned recipients. */
/** Invoke the native encrypt_sign_room_file operation. */
  encryptSignRoomFile(args: EncryptSignRoomFileArgs): Promise<EncryptSignRoomFileResult> {
    return this.invoke<EncryptSignRoomFileResult>(
      "encrypt_signroom_file",
      compact({ args }),
    );
  }

  /** Decrypt and verify a SignRoom MJKB with the selected local Majik Key. */
/** Invoke the native decrypt_sign_room_file operation. */
  decryptSignRoomFile(args: DecryptSignRoomFileArgs): Promise<DecryptSignRoomFileResult> {
    return this.invoke<DecryptSignRoomFileResult>(
      "decrypt_signroom_file",
      compact({ args }),
    );
  }

/** Invoke the native resign_file operation. */
  resignFile(args: ResignArgs): Promise<SignedFile> {
    return this.invoke<SignedFile>("resign_file", compact({ args }));
  }

/** Invoke the native batch_sign_files operation. */
  batchSignFiles(args: BatchSignFilesArgs): Promise<BatchSignOutcome[]> {
    return this.invoke<BatchSignOutcome[]>(
      "batch_sign_files",
      compact({ args }),
    );
  }

  /** Step 1 of a timestamped signature: sign, then POST `tsaRequest` to the TSA. */
/** Invoke the native begin_sign_file_with_tsa operation. */
  beginSignFileWithTsa(args: SignFileArgs): Promise<TsaBegin> {
    return this.invoke<TsaBegin>("begin_sign_file_with_tsa", compact({ args }));
  }

  /** Step 2: attach the TSA's timestamp and re-embed. */
/** Invoke the native complete_sign_file_with_tsa operation. */
  completeSignFileWithTsa(
    token: string,
    timestamp: MajikTimestamp,
    output?: OutputTarget,
  ): Promise<SignedFile> {
    return this.invoke<SignedFile>(
      "complete_sign_file_with_tsa",
      compact({ token, timestamp, output }),
    );
  }

/** Invoke the native begin_sign_file_detached_with_tsa operation. */
  beginSignFileDetachedWithTsa(args: SignDetachedArgs): Promise<TsaBegin> {
    return this.invoke<TsaBegin>(
      "begin_sign_file_detached_with_tsa",
      compact({ args }),
    );
  }

/** Invoke the native complete_sign_file_detached_with_tsa operation. */
  completeSignFileDetachedWithTsa(
    token: string,
    timestamp: MajikTimestamp,
    output?: OutputTarget,
  ): Promise<DetachedSigned> {
    return this.invoke<DetachedSigned>(
      "complete_sign_file_detached_with_tsa",
      compact({ token, timestamp, output }),
    );
  }

  /** Drop a pending signature (e.g. the TSA request failed). */
/** Invoke the native cancel_pending_tsa operation. */
  cancelPendingTsa(token: string): Promise<void> {
    return this.invoke<void>("cancel_pending_tsa", compact({ token }));
  }

/** Invoke the native verify_file operation. */
  verifyFile(args: VerifyFileArgs): Promise<VerifyResult> {
    return this.invoke<VerifyResult>("verify_file", compact({ args }));
  }

/** Invoke the native verify_file_all_signatures operation. */
  verifyFileAllSignatures(args: VerifyFileArgs): Promise<VerifyResult[]> {
    return this.invoke<VerifyResult[]>(
      "verify_file_all_signatures",
      compact({ args }),
    );
  }

/** Invoke the native verify_file_detached operation. */
  verifyFileDetached(args: VerifyDetachedArgs): Promise<VerifyResult> {
    return this.invoke<VerifyResult>("verify_file_detached", compact({ args }));
  }

/** Invoke the native verify_file_detached_all_signatures operation. */
  verifyFileDetachedAllSignatures(
    args: VerifyDetachedArgs,
  ): Promise<VerifyResult[]> {
    return this.invoke<VerifyResult[]>(
      "verify_file_detached_all_signatures",
      compact({ args }),
    );
  }

/** Verify embedded V1/V2 files or detached envelopes without flattening V2 integrity data. */
  verifyFileVersioned(args: VersionedVerifyFileArgs): Promise<VersionedFileVerifyResult> {
    validateVersionedVerifyFileArgs(args);
    return this.invoke<VersionedFileVerifyResult>(
      "verify_file_versioned",
      compact({ args }),
    );
  }

/** Invoke the native verify_file_chain operation. */
  verifyFileChain(input: FileInput, now?: string): Promise<FileChain> {
    return this.invoke<FileChain>("verify_file_chain", compact({ input, now }));
  }

/** Invoke the native verify_file_detached_chain operation. */
  verifyFileDetachedChain(
    input: FileInput,
    envelope: FileInput,
    now?: string,
  ): Promise<FileChain> {
    return this.invoke<FileChain>(
      "verify_file_detached_chain",
      compact({ input, envelope, now }),
    );
  }

/** Invoke the native verify_file_revisions operation. */
  verifyFileRevisions(
    finalFile: FileInput,
    revisions: FileInput[],
  ): Promise<RevisionSet> {
    return this.invoke<RevisionSet>(
      "verify_file_revisions",
      compact({ finalFile, revisions }),
    );
  }

/** Invoke the native verify_file_revisions_detached operation. */
  verifyFileRevisionsDetached(
    finalFile: FileInput,
    revisions: FileInput[],
    envelope: FileInput,
  ): Promise<RevisionSet> {
    return this.invoke<RevisionSet>(
      "verify_file_revisions_detached",
      compact({ finalFile, revisions, envelope }),
    );
  }

/** Invoke the native extract_signatures operation. */
  extractSignatures(input: FileInput): Promise<MajikSignatureJSON[]> {
    return this.invoke<MajikSignatureJSON[]>(
      "extract_signatures",
      compact({ input }),
    );
  }

/** Invoke the native strip_signature operation. */
  stripSignature(
    input: FileInput,
    output?: OutputTarget,
  ): Promise<BytesOutput> {
    return this.invoke<BytesOutput>(
      "strip_signature",
      compact({ input, output }),
    );
  }

/** Invoke the native is_file_signed operation. */
  isFileSigned(input: FileInput): Promise<boolean> {
    return this.invoke<boolean>("is_file_signed", compact({ input }));
  }

/** Invoke the native get_allowlist operation. */
  getAllowlist(input: FileInput): Promise<ExpectedSigner[] | null> {
    return this.invoke<ExpectedSigner[] | null>(
      "get_allowlist",
      compact({ input }),
    );
  }

/** Invoke the native can_sign operation. */
  canSign(input: FileInput, accountId?: string): Promise<Permit> {
    return this.invoke<Permit>("can_sign", compact({ input, accountId }));
  }

/** Invoke the native is_multi_sig operation. */
  isMultiSig(input: FileInput): Promise<boolean> {
    return this.invoke<boolean>("is_multi_sig", compact({ input }));
  }

/** Invoke the native get_signatories operation. */
  getSignatories(
    input: FileInput,
    filter?: SignatoriesFilter,
  ): Promise<Json | null> {
    return this.invoke<Json | null>(
      "get_signatories",
      compact({ input, filter }),
    );
  }

/** Invoke the native get_issuer operation. */
  getIssuer(input: FileInput): Promise<Json | null> {
    return this.invoke<Json | null>("get_issuer", compact({ input }));
  }

/** Invoke the native get_envelope_info operation. */
  getEnvelopeInfo(input: FileInput): Promise<Json | null> {
    return this.invoke<Json | null>("get_envelope_info", compact({ input }));
  }

/** Invoke the native get_file_signature_info operation. */
  getFileSignatureInfo(input: FileInput): Promise<FileSignatureInfo> {
    return this.invoke<FileSignatureInfo>(
      "get_file_signature_info",
      compact({ input }),
    );
  }

  /** Seal a file: no further signatures can be added. */
/** Invoke the native seal operation. */
  seal(
    input: FileInput,
    output?: OutputTarget,
    ctx?: Ctx,
  ): Promise<SealedFile> {
    return this.invoke<SealedFile>("seal", compact({ input, output, ctx }));
  }

/** Invoke the native verify_seal operation. */
  verifySeal(input: FileInput): Promise<Json> {
    return this.invoke<Json>("verify_seal", compact({ input }));
  }

/** Invoke the native get_seal_info operation. */
  getSealInfo(input: FileInput): Promise<Json | null> {
    return this.invoke<Json | null>("get_seal_info", compact({ input }));
  }

/** Invoke the native is_sealed operation. */
  isSealed(input: FileInput): Promise<boolean> {
    return this.invoke<boolean>("is_sealed", compact({ input }));
  }

  /** Whether the file may be anchored on-chain (it must be sealed). Local check. */
/** Invoke the native can_anchor operation. */
  canAnchor(input: FileInput): Promise<Permit> {
    return this.invoke<Permit>("can_anchor", compact({ input }));
  }

  /** Embed a confirmed anchor into the file. Local, no network. */
/** Invoke the native register_chain_anchor operation. */
  registerChainAnchor(
    input: FileInput,
    anchor: MajikChainAnchor,
    output?: OutputTarget,
  ): Promise<BytesOutput> {
    return this.invoke<BytesOutput>(
      "register_chain_anchor",
      compact({ input, anchor, output }),
    );
  }

/** Invoke the native describe_mjks_map operation. */
  describeMjksMap(input: FileInput): Promise<MapFileInfo[]> {
    return this.invoke<MapFileInfo[]>("describe_mjks_map", compact({ input }));
  }

/** Invoke the native is_mjks_map operation. */
  isMjksMap(input: FileInput): Promise<boolean> {
    return this.invoke<boolean>("is_mjks_map", compact({ input }));
  }

/** Invoke the native sign_batch_detached operation. */
  signBatchDetached(args: BatchDetachedArgs): Promise<BatchDetached> {
    return this.invoke<BatchDetached>("sign_batch_detached", compact({ args }));
  }

/** Invoke the native cosign_mjks_map operation. */
  cosignMjksMap(args: CosignArgs): Promise<Cosign> {
    return this.invoke<Cosign>("cosign_mjks_map", compact({ args }));
  }

/** Invoke the native verify_mjks_map operation. */
  verifyMjksMap(args: VerifyMapArgs): Promise<MapVerify> {
    return this.invoke<MapVerify>("verify_mjks_map", compact({ args }));
  }

  /** Check signing order (pass `envelope` for a detached signature). */
/** Invoke the native verify_file_order operation. */
  verifyFileOrder(args: OrderArgs): Promise<Json> {
    return this.invoke<Json>("verify_file_order", compact({ args }));
  }

/** Invoke the native verify_mjks_map_order operation. */
  verifyMjksMapOrder(
    map: FileInput,
    files: FileInput[],
    expected: SignerRef[],
    strict?: boolean,
    source?: HistorySource,
  ): Promise<MapOrder[]> {
    return this.invoke<MapOrder[]>(
      "verify_mjks_map_order",
      compact({ map, files, expected, strict, source }),
    );
  }

/** Invoke the native backup_contacts operation. */
  backupContacts(output?: OutputTarget): Promise<BytesOutput> {
    return this.invoke<BytesOutput>("backup_contacts", compact({ output }));
  }

/** Invoke the native backup_stamps operation. */
  backupStamps(output?: OutputTarget): Promise<BytesOutput> {
    return this.invoke<BytesOutput>("backup_stamps", compact({ output }));
  }

/** Invoke the native backup_app_data operation. */
  backupAppData(output?: OutputTarget): Promise<BytesOutput> {
    return this.invoke<BytesOutput>("backup_app_data", compact({ output }));
  }

/** Invoke the native probe_backup_type operation. */
  probeBackupType(input: FileInput): Promise<BackupType> {
    return this.invoke<BackupType>("probe_backup_type", compact({ input }));
  }

/** Invoke the native read_app_data_backup operation. */
  readAppDataBackup(input: FileInput): Promise<AppDataSummary> {
    return this.invoke<AppDataSummary>(
      "read_app_data_backup",
      compact({ input }),
    );
  }

/** Invoke the native restore_contacts operation. */
  restoreContacts(
    input: FileInput,
    overwriteContacts?: boolean,
    includeGroups?: boolean,
  ): Promise<{ contacts: number; groups: number }> {
    return this.invoke<{ contacts: number; groups: number }>(
      "restore_contacts",
      compact({ input, overwriteContacts, includeGroups }),
    );
  }

/** Invoke the native restore_stamps operation. */
  restoreStamps(input: FileInput): Promise<number> {
    return this.invoke<number>("restore_stamps", compact({ input }));
  }

/** Invoke the native restore_app_data operation. */
  restoreAppData(
    input: FileInput,
  ): Promise<{ contacts: number; groups: number; stamps: number }> {
    return this.invoke<{ contacts: number; groups: number; stamps: number }>(
      "restore_app_data",
      compact({ input }),
    );
  }

/** Invoke the native restore_app_data_selective operation. */
  restoreAppDataSelective(
    input: FileInput,
    options?: SelectiveRestoreOptions,
  ): Promise<{
    contacts: number;
    groups: number;
    stamps: number;
    preferences: boolean;
  }> {
    return this.invoke<{
      contacts: number;
      groups: number;
      stamps: number;
      preferences: boolean;
    }>("restore_app_data_selective", compact({ input, options }));
  }
}
