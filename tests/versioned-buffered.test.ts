import { describe, expect, it } from "vitest";

import { MajikSignatureClientTauri, type Transport } from "../src/index.js";

class FakeTransport implements Transport {
  calls: Array<{ command: string; args: Record<string, unknown> | undefined }> = [];

  constructor(
    private readonly contractInfo = {
      apiVersion: "2.3.2",
      contractVersion: "2.3.2",
      commandCount: 198,
      features: [
        "versioned-record-parse-verify",
        "v2-inspection-seal",
        "v2-chain-revision-order",
        "v2-buffered-batch-sign-verify",
        "v2-signroom-session",
        "v2-tsa-sign-verify",
        "v2-detached-mjksmap",
        "v2-detached-tsa-attachment",
        "v2-buffered-session-context",
      ],
    },
  ) {}

  async invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
    this.calls.push({ command, args });
    if (command === "open_session") {
      return {
        report: null,
        snapshot: { accounts: [], activeAccountId: null, status: [] },
      } as T;
    }
    if (command === "get_contract_info") return this.contractInfo as T;
    return undefined as T;
  }

  async listen<T>(_event: string, _handler: (payload: T) => void): Promise<() => void> {
    return () => undefined;
  }
}

describe("version-aware buffered signing facade", () => {
  it("maps all V1/V2 buffered operations to the 2.3.2 native IPC commands", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });

    const signText = {
      text: "versioned text",
      options: {
        v2: {
          algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          hashAlgorithm: "hash:sha-512",
        },
      },
      ctx: { accountId: "local-account", source: "gui" as const },
    };
    const verifyText = {
      text: "versioned text",
      signature: "eyJ2ZXJzaW9uIjoyfQ==",
      target: { accountId: "trusted-account" },
    };
    const signFile = {
      input: { path: "/tmp/source.pdf" },
      output: { path: "/tmp/signed.pdf" },
      options: {
        v2: {
          algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          hashAlgorithm: "hash:sha-512",
          expectedSigners: [{ accountId: "local-account" }],
          saveHistoryPayload: false,
        },
      },
    };
    const signDetached = {
      input: { path: "/tmp/source.pdf" },
      output: { path: "/tmp/source.mjksig" },
      options: {
        v2: {
          algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          existingEnvelope: { path: "/tmp/prior.mjksig" },
        },
      },
    };
    const verifyFile = {
      input: { path: "/tmp/signed.pdf" },
      options: {
        v2: {
          expectedSigners: [{ accountId: "trusted-account" }],
          allowEmbeddedSigners: false,
          algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
        },
      },
    };

    await client.signTextVersioned(signText);
    await client.verifyTextVersioned(verifyText);
    await client.signFileVersioned(signFile);
    await client.signFileDetachedVersioned(signDetached);
    await client.verifyFileVersioned(verifyFile);

    expect(transport.calls.filter(({ command }) => command !== "open_session" && command !== "get_contract_info")).toEqual([
      { command: "sign_text_versioned", args: { args: signText } },
      { command: "verify_text_versioned", args: { args: verifyText } },
      { command: "sign_file_versioned", args: { args: signFile } },
      { command: "sign_file_detached_versioned", args: { args: signDetached } },
      { command: "verify_file_versioned", args: { args: verifyFile } },
    ]);

    await client.dispose();
  });

  it("rejects conflicting V1/V2 requests and detached verification without a selected protocol before IPC", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.signTextVersioned({
      text: "mixed protocol",
      options: { v1: {}, v2: { algorithms: ["classic:ed25519"] } },
    })).toThrow(/both V1 and V2 options/i);

    expect(() => client.signFileVersioned({
      input: { path: "/tmp/source.pdf" },
      options: { protocolVersion: 1, v2: { algorithms: ["classic:ed25519"] } },
    })).toThrow(/V2 options require protocolVersion: 2/i);

    expect(() => client.verifyFileVersioned({
      input: { path: "/tmp/source.pdf" },
      envelope: { path: "/tmp/source.mjksig" },
    })).toThrow(/Detached verification requires protocolVersion/i);

    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });

  it("requires explicit protocol selection for detached verification but permits embedded auto-detection", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });

    const embedded = { input: { path: "/tmp/signed.pdf" } };
    const detached = {
      input: { path: "/tmp/source.pdf" },
      envelope: { path: "/tmp/source.mjksig" },
      options: { protocolVersion: 2 as const, v2: { allowEmbeddedSigners: true } },
    };

    await client.verifyFileVersioned(embedded);
    await client.verifyFileVersioned(detached);

    expect(transport.calls.slice(-2)).toEqual([
      { command: "verify_file_versioned", args: { args: embedded } },
      { command: "verify_file_versioned", args: { args: detached } },
    ]);
    await client.dispose();
  });


  it("maps versioned signature parsing and trust-explicit verification to native record commands", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });

    const signature = '{"version":2,"payloadVersion":2}';
    const expectedSigner = {
      signerId: "trusted-signer",
      keys: [{ id: "classic:ed25519", publicKey: "AA==" }],
    };

    await client.parseVersionedSignature(signature);
    await client.deserializeVersionedSignature("eyJ2ZXJzaW9uIjoyfQ==");
    await client.parseVersionedSignatureCbor({ data: "oWV2ZXJzaW9uAg==" });
    await client.verifyVersionedSignature({
      content: { path: "/tmp/source.pdf" },
      signature,
      expectedSigner,
    });
    await client.verifyVersionedCommitment({ signature, expectedSigner });
    await client.verifyVersionedDigest({
      signature,
      expectedSigner,
      expectedDigest: { alg: "hash:sha-512", hash: "AA==" },
    });

    expect(transport.calls.filter(({ command }) => command !== "open_session" && command !== "get_contract_info")).toEqual([
      { command: "parse_versioned_signature", args: { input: signature } },
      { command: "deserialize_versioned_signature", args: { serialized: "eyJ2ZXJzaW9uIjoyfQ==" } },
      { command: "parse_versioned_signature_cbor", args: { input: { data: "oWV2ZXJzaW9uAg==" } } },
      {
        command: "verify_versioned_signature",
        args: { args: { content: { path: "/tmp/source.pdf" }, signature, expectedSigner } },
      },
      {
        command: "verify_versioned_commitment",
        args: { args: { signature, expectedSigner } },
      },
      {
        command: "verify_versioned_digest",
        args: { args: { signature, expectedSigner, expectedDigest: { alg: "hash:sha-512", hash: "AA==" } } },
      },
    ]);

    await client.dispose();
  });

  it("rejects empty records and trustless verification requests before IPC", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.parseVersionedSignature("  ")).toThrow(/non-empty signature record/);
    expect(() => client.verifyVersionedCommitment({
      signature: "{}",
      expectedSigner: {} as never,
    })).toThrow(/independently trusted signer material/);
    expect(() => client.verifyVersionedDigest({
      signature: "{}",
      expectedSigner: { signerId: "trusted", keys: [{ id: "classic:ed25519", publicKey: "AA==" }] },
      expectedDigest: 123 as never,
    })).toThrow(/expectedDigest/);

    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });


  it("maps V2 inspection and sealing to their dedicated native commands", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const inspectArgs = {
      input: { path: "/tmp/signed-v2.pdf" },
      mimeType: "application/pdf",
      forceFallback: true,
    };
    const sealArgs = {
      input: { path: "/tmp/signed-v2.pdf" },
      sealedBy: "trusted-operator",
      hashAlgorithm: "hash:sha-512",
      output: { path: "/tmp/sealed-v2.pdf", overwrite: true },
    };

    await client.inspectV2File(inspectArgs);
    await client.sealV2File(sealArgs);

    expect(transport.calls.slice(-2)).toEqual([
      { command: "inspect_v2_file", args: { args: inspectArgs } },
      { command: "seal_v2_file", args: { args: sealArgs } },
    ]);
    await client.dispose();
  });

  it("rejects invalid V2 sealer metadata before IPC", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.sealV2File({
      input: { path: "/tmp/signed-v2.pdf" },
      sealedBy: " ",
    })).toThrow(/sealedBy/);

    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });


  it("maps the V2 chain, revision, order, extraction and anchor commands", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const signer = { signerId: "trusted", keys: [{ id: "classic:ed25519", publicKey: "AA==" }] };
    const input = { path: "/tmp/final-v2.pdf" };

    await client.canAnchorV2File({ input });
    await client.extractV2Signatures({ input });
    await client.stripV2Signature({ input, output: { path: "/tmp/clean.pdf" } });
    await client.verifyV2FileChain({ input, expectedSigners: [signer] });
    await client.verifyV2DetachedChain({
      input, envelope: { path: "/tmp/file.mjksig" }, expectedSigners: [signer],
    });
    await client.verifyV2FileRevisions({
      finalFile: input, revisions: [{ path: "/tmp/revision-1.pdf" }], expectedSigners: [signer],
    });
    await client.verifyV2DetachedRevisions({
      finalFile: input, envelope: { path: "/tmp/file.mjksig" },
      revisions: [{ path: "/tmp/revision-1.pdf" }], expectedSigners: [signer],
    });
    await client.verifyV2FileOrder({
      input, expectedOrder: [signer], expectedSigners: [signer],
    });
    await client.verifyV2DetachedOrder({
      input, envelope: { path: "/tmp/file.mjksig" },
      expectedOrder: [signer], expectedSigners: [signer],
    });

    expect(transport.calls.slice(-9).map(({ command }) => command)).toEqual([
      "can_anchor_v2_file",
      "extract_v2_signatures",
      "strip_v2_signature",
      "verify_v2_file_chain",
      "verify_v2_detached_chain",
      "verify_v2_file_revisions",
      "verify_v2_detached_revisions",
      "verify_v2_file_order",
      "verify_v2_detached_order",
    ]);
    await client.dispose();
  });

  it("requires explicit signer trust for V2 chain verification", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.verifyV2FileChain({ input: { path: "/tmp/final-v2.pdf" } }))
      .toThrow(/expectedSigners/);
    expect(() => client.verifyV2FileOrder({
      input: { path: "/tmp/final-v2.pdf" },
      expectedOrder: [],
      allowEmbeddedSigners: true,
    })).toThrow(/expectedOrder/);
    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });


  it("routes buffered detached V2 TSA tokens through the lossless native command", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const token = {
      version: 2,
      payloadVersion: 2,
      id: "tsa-token",
      payload: {
        digest: { alg: "hash:sha-512", hash: "ab".repeat(64), scope: "content" as const },
        nonce: "nonce-1",
        timestamp: "2026-12-16T10:00:00Z",
        tsa: { id: "trusted-tsa", signerFingerprint: "tsa-fingerprint" },
      },
      signature: {
        version: 2,
        payloadVersion: 2,
        signerId: "tsa-fingerprint",
        keys: [{ id: "classic:ed25519", publicKey: "AA==" }],
        contentHash: { alg: "hash:sha-512", hash: "cd".repeat(64) },
        timestamp: "2026-12-16T10:00:00Z",
        signatures: [{ alg: "classic:ed25519", signature: "AA==" }],
      },
    };
    const tsaSigner = { accountId: "tsa-account" };
    const args = {
      input: { path: "/tmp/source.pdf" },
      output: { path: "/tmp/source.mjksig" },
      strippedOutput: { path: "/tmp/source.clean.pdf" },
      options: {
        v2: {
          algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          tsa: token,
          trustedTsaSigner: tsaSigner,
        },
      },
      ctx: { accountId: "signing-account", source: "gui" as const },
    };

    await client.signFileDetachedVersioned(args);
    const call = transport.calls.at(-1)!;
    expect(call.command).toBe("sign_file_detached_versioned_with_tsa");
    const payload = call.args?.args as Record<string, unknown>;
    expect(payload).toMatchObject({
      input: args.input,
      output: args.output,
      strippedOutput: args.strippedOutput,
      tsa: token,
      trustedTsaSigner: tsaSigner,
      context: args.ctx,
      options: { algorithms: args.options.v2.algorithms },
    });
    await client.dispose();
  });

  it("requires a trusted TSA signer when attaching a V2 detached timestamp", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.signFileDetachedVersioned({
      input: { path: "/tmp/source.pdf" },
      options: { v2: { tsa: { version: 2 } as never } },
    })).toThrow(/trustedTsaSigner/);
    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });

  it("maps V2 embedded batch signing and mixed V1/V2 batch verification", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const signerV2 = {
      accountId: "trusted-v2-account",
    };
    const signArgs = {
      files: [{
        input: { path: "/tmp/one.pdf" },
        output: { path: "/tmp/one.signed.pdf" },
        options: {
          algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          expectedSigners: [signerV2],
          saveHistoryPayload: false,
        },
      }],
      context: { accountId: "signing-account", source: "gui" as const },
    };
    const verifyArgs = {
      files: [
        { input: { path: "/tmp/legacy-v1.pdf" }, mimeType: "application/pdf" },
        { input: { path: "/tmp/signed-v2.pdf" }, mimeType: "application/pdf" },
      ],
      expectedSignerV1: {
        signerId: "trusted-v1",
        edPublicKey: "AA==",
        mlDsaPublicKey: "AA==",
      },
      expectedSignersV2: [signerV2],
      allowEmbeddedSigners: false,
    };

    await client.batchSignFilesVersioned(signArgs);
    await client.batchVerifyFilesVersioned(verifyArgs);

    expect(transport.calls.slice(-2)).toEqual([
      { command: "batch_sign_files_versioned", args: { args: signArgs } },
      { command: "batch_verify_files_versioned", args: { args: verifyArgs } },
    ]);
    await client.dispose();
  });

  it("maps V2 SignRoom session signing and authoritative verification", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const context = {
      sessionId: "session-1",
      challengeId: "challenge-1",
      policyHash: "policy-hash-1",
    };
    const signer = { accountId: "participant-account" };
    const signArgs = {
      input: { path: "/tmp/signroom.pdf" },
      output: { path: "/tmp/signroom.signed.pdf" },
      envelopeOutput: { path: "/tmp/signroom.mjksig" },
      sessionContext: context,
      expectedSigners: [signer],
      context: { accountId: "participant-account", source: "api" as const },
    };
    const verifyArgs = {
      input: { path: "/tmp/signroom.pdf" },
      envelope: { path: "/tmp/signroom.mjksig" },
      expectedSessionContexts: { "participant-1": context },
      expectedSignerPublicKeys: { "participant-1": signer },
      requireTsa: true,
    };

    await client.signSessionFileV2(signArgs);
    await client.verifySessionFileV2(verifyArgs);

    expect(transport.calls.slice(-2)).toEqual([
      { command: "sign_session_file_v2", args: { args: signArgs } },
      { command: "verify_session_file_v2", args: { args: verifyArgs } },
    ]);
    await client.dispose();
  });

  it("maps V2 TSA issuance and verification", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const signArgs = {
      request: {
        digest: { alg: "hash:sha-512", hash: "aa".repeat(64), scope: "content" as const },
      },
      identity: { id: "timestamp-authority", signerFingerprint: "tsa-account-fingerprint" },
      options: { nonce: "request-nonce", hashAlgorithm: "hash:sha-512" },
      context: { accountId: "tsa-account", source: "api" as const },
    };
    const verifyArgs = {
      signature: '{"version":2,"payloadVersion":2}',
      trustedTsaSigner: { accountId: "tsa-account" },
    };

    await client.signTsaV2(signArgs);
    await client.verifyTsaV2(verifyArgs);

    expect(transport.calls.slice(-2)).toEqual([
      { command: "sign_tsa_v2", args: { args: signArgs } },
      { command: "verify_tsa_v2", args: { args: verifyArgs } },
    ]);
    await client.dispose();
  });

  it("maps V2 MJKSMAP detached signing and verification", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const map = {
      version: 2 as const,
      createdAt: "2026-12-16T10:00:00Z",
      entries: [],
      hash: { alg: "hash:sha-512", hash: "ef".repeat(64) },
    };
    const signArgs = {
      files: [{ path: "contracts/one.pdf", input: { path: "/tmp/one.pdf" } }],
      options: { mode: "map" as const, algorithms: ["classic:ed25519", "pq:ml-dsa-87"] },
      mapOutput: { path: "/tmp/contracts.mjksmap" },
    };
    const verifyArgs = {
      map,
      files: [{ path: "contracts/one.pdf", input: { path: "/tmp/one.pdf" } }],
      expectedSigners: [{ accountId: "trusted-account" }],
      allowEmbeddedSigners: false,
    };

    await client.signBatchDetachedV2(signArgs);
    await client.verifyFilesFromV2MjksMap(verifyArgs);

    expect(transport.calls.slice(-2)).toEqual([
      { command: "sign_batch_detached_v2", args: { args: signArgs } },
      { command: "verify_files_from_v2_mjksmap", args: { args: verifyArgs } },
    ]);
    await client.dispose();
  });


  it("rejects older or incomplete native plugin contracts during initialization", async () => {
    const oldTransport = new FakeTransport({
      apiVersion: "2.3.2",
      contractVersion: "2.3.2",
      commandCount: 187,
      features: ["versioned-record-parse-verify"],
    });

    await expect(MajikSignatureClientTauri.open({ transport: oldTransport }))
      .rejects.toThrow(/Incompatible Majik Signature native plugin/);
  });

  it("checks the native plugin contract during initialization", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    expect(await client.getContractInfo()).toMatchObject({
      apiVersion: "2.3.2",
      contractVersion: "2.3.2",
      commandCount: 198,
    });
    await client.dispose();
  });


  it("routes buffered embedded V2 signing with a session-context digest through the lossless command", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const input = { path: "/tmp/session-bound.pdf" };
    const output = { path: "/tmp/session-bound.signed.pdf" };
    const options = {
      algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
      sessionContextHash: { alg: "hash:sha-512", hash: "ab".repeat(64) },
      saveHistoryPayload: false,
    };

    await client.signFileVersioned({
      input,
      output,
      options: { v2: options },
    });

    expect(transport.calls.at(-1)).toEqual({
      command: "sign_file_versioned_with_session_context",
      args: { args: { input, output, options } },
    });
    await client.dispose();
  });

  it("does not allow detached-only TSA attachment options on embedded V2 signing", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.signFileVersioned({
      input: { path: "/tmp/embedded.pdf" },
      options: {
        v2: {
          tsa: { version: 2 } as never,
          trustedTsaSigner: { accountId: "tsa-account" },
        },
      },
    })).toThrow(/TSA attachment is supported only for detached V2 signing/);
    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });




  it("rejects detached-only TSA options in embedded V2 batch signing at runtime", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.batchSignFilesVersioned({
      files: [{
        input: { path: "/tmp/embedded-batch.pdf" },
        options: {
          tsa: { version: 2 } as never,
          trustedTsaSigner: { accountId: "tsa-account" },
        } as never,
      }],
    })).toThrow(/TSA attachment is supported only for detached V2 signing/);

    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });

});
