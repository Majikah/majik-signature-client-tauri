import { describe, expect, it } from "vitest";

import {
  MajikSignatureClientTauri,
  type Transport,
} from "../src/index.js";

type Listener<T> = (payload: T) => void;

class FakeTransport implements Transport {
  calls: Array<{ command: string; args: Record<string, unknown> | undefined }> = [];

  async invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
    this.calls.push({ command, args });

    switch (command) {
      case "open_session":
        return {
          report: null,
          snapshot: { accounts: [], activeAccountId: null, status: [] },
        } as T;
      case "get_snapshot":
        return { accounts: [], activeAccountId: null, status: [] } as T;
      case "supported_key_ids":
        return ["pq:ml-dsa-87", "pq:slh-dsa-256s"] as T;
      case "list_account_keys":
        return [{
          id: "pq:ml-dsa-87",
          family: "pq",
          purpose: "signature",
          kind: "stored",
          status: "stable",
          publicKeyBase64: "cHVibGljLWtleQ==",
        }] as T;
      case "has_account_key":
      case "has_account_keys":
        return true as T;
      case "add_account_keys":
        return ["pq:slh-dsa-256s"] as T;
      case "export_account_mjkkey":
        return [0x4d, 0x4a, 0x4b, 0x4b] as T;
      case "import_account_mjkkey":
        return { id: "restored-account", fingerprint: "fingerprint" } as T;
      default:
        return undefined as T;
    }
  }

  async listen<T>(_event: string, _handler: Listener<T>): Promise<() => void> {
    return () => {};
  }
}

describe("crypto-agile key registry and MJKKEY facade", () => {
  it("maps registry and encrypted-account methods to the signature plugin IPC namespace", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });

    const id = "local-account";
    const keyIds = ["pq:ml-dsa-87", "pq:slh-dsa-256s"];

    await expect(client.getSupportedKeyIds()).resolves.toEqual(keyIds);
    await expect(client.listAccountKeys(id)).resolves.toEqual([{
      id: "pq:ml-dsa-87",
      family: "pq",
      purpose: "signature",
      kind: "stored",
      status: "stable",
      publicKeyBase64: "cHVibGljLWtleQ==",
    }]);
    await expect(client.hasAccountKey(id, "pq:ml-dsa-87")).resolves.toBe(true);
    await expect(client.hasAccountKeys(id, keyIds)).resolves.toBe(true);

    await expect(client.addAccountKeys({
      id,
      keyIds: ["pq:slh-dsa-256s"],
      mnemonic: "example mnemonic supplied only to the native call",
      passphrase: "example passphrase",
    })).resolves.toEqual(["pq:slh-dsa-256s"]);

    const backup = await client.exportAccountMJKKEY(id);
    expect(backup).toEqual([0x4d, 0x4a, 0x4b, 0x4b]);

    await expect(client.importAccountMJKKEY(
      Uint8Array.from(backup),
      { label: "Restored account" },
    )).resolves.toEqual({
      id: "restored-account",
      fingerprint: "fingerprint",
    });

    expect(transport.calls.filter(({ command }) =>
      command !== "open_session" && command !== "get_snapshot"
    )).toEqual([
      { command: "supported_key_ids", args: undefined },
      { command: "list_account_keys", args: { id } },
      { command: "has_account_key", args: { id, keyId: "pq:ml-dsa-87" } },
      { command: "has_account_keys", args: { id, keyIds } },
      {
        command: "add_account_keys",
        args: {
          args: {
            id,
            keyIds: ["pq:slh-dsa-256s"],
            mnemonic: "example mnemonic supplied only to the native call",
            passphrase: "example passphrase",
          },
        },
      },
      { command: "export_account_mjkkey", args: { id } },
      {
        command: "import_account_mjkkey",
        args: {
          args: {
            input: [0x4d, 0x4a, 0x4b, 0x4b],
            meta: { label: "Restored account" },
          },
        },
      },
    ]);

    // Add-key, export and import each refresh the inherited synchronous account read-model.
    expect(transport.calls.filter(({ command }) => command === "get_snapshot")).toHaveLength(3);

    await client.dispose();
  });

  it("accepts readonly byte arrays for MJKKEY import", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });

    await client.importAccountMJKKEY([0x4d, 0x4a, 0x4b], { label: "Array import" });

    expect(transport.calls.find(({ command }) => command === "import_account_mjkkey")).toEqual({
      command: "import_account_mjkkey",
      args: {
        args: {
          input: [0x4d, 0x4a, 0x4b],
          meta: { label: "Array import" },
        },
      },
    });

    await client.dispose();
  });
});
