import { describe, expect, it } from "vitest";

import {
  MajikSignatureClientTauri,
  type Transport,
} from "../src/index.js";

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
      case "get_contract_info":
        return {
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
        } as T;
      case "get_snapshot":
        return { accounts: [], activeAccountId: null, status: [] } as T;
      case "create_account":
        return { id: "created-account", fingerprint: "fingerprint", backup: "backup" } as T;
      case "import_account_from_mnemonic_backup":
      case "replace_account_from_mnemonic_backup":
        return { id: "restored-account", fingerprint: "fingerprint" } as T;
      case "replace_passphrase":
        return "restored-account" as T;
      case "supported_key_ids":
        return ["pq:ml-dsa-87"] as T;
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
        return ["pq:ml-dsa-65"] as T;
      case "export_account_mjkkey":
        return [77, 74, 75, 75, 69, 89] as T;
      case "import_account_mjkkey":
        return { id: "imported-account", fingerprint: "fingerprint" } as T;
      default:
        return undefined as T;
    }
  }

  async listen<T>(_event: string, _handler: (payload: T) => void): Promise<() => void> {
    return () => undefined;
  }
}

describe("crypto-agile key registry facade", () => {
  it("maps registry queries and mutations to the signature plugin IPC contract", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });

    const selectedKeys = ["pq:ml-kem-1024", "pq:ml-dsa-65"];
    const createOptions = {
      mnemonic: "test mnemonic",
      passphrase: "test passphrase",
      label: "Main",
      keys: selectedKeys,
    };
    await client.createAccount(createOptions);

    const backupOptions = {
      backup: "encrypted-backup",
      mnemonic: "test mnemonic",
      passphrase: "test passphrase",
      keys: selectedKeys,
    };
    await client.importAccountFromMnemonicBackup(backupOptions);
    await client.replaceAccountFromMnemonicBackup(backupOptions);

    const replaceOptions = {
      backup: "encrypted-backup",
      mnemonic: "test mnemonic",
      newPassphrase: "new passphrase",
      id: "account-1",
      keys: selectedKeys,
    };
    await client.replacePassphrase(replaceOptions);

    expect(await client.getSupportedKeyIds()).toEqual(["pq:ml-dsa-87"]);
    expect(await client.listAccountKeys("account-1")).toMatchObject([
      { id: "pq:ml-dsa-87", family: "pq", purpose: "signature", status: "stable" },
    ]);
    expect(await client.hasAccountKey("account-1", "pq:ml-dsa-87")).toBe(true);
    expect(await client.hasAccountKeys("account-1", ["pq:ml-dsa-87"])).toBe(true);

    expect(await client.addAccountKeys({
      id: "account-1",
      keyIds: ["pq:ml-dsa-65"],
      mnemonic: "test mnemonic",
      passphrase: "test passphrase",
    })).toEqual(["pq:ml-dsa-65"]);

    expect(await client.exportAccountMJKKEY("account-1")).toEqual([77, 74, 75, 75, 69, 89]);
    expect(await client.importAccountMJKKEY(
      Uint8Array.of(77, 74, 75, 75, 69, 89),
      { label: "Imported account" },
    )).toEqual({ id: "imported-account", fingerprint: "fingerprint" });

    const nativeCalls = transport.calls.filter(
      ({ command }) => command !== "open_session" && command !== "get_snapshot" && command !== "get_contract_info",
    );
    expect(nativeCalls).toEqual([
      {
        command: "create_account",
        args: { args: {
          mnemonic: "test mnemonic",
          passphrase: "test passphrase",
          label: "Main",
          keys: ["pq:ml-kem-1024", "pq:ml-dsa-65"],
        } },
      },
      {
        command: "import_account_from_mnemonic_backup",
        args: { args: {
          backup: "encrypted-backup",
          mnemonic: "test mnemonic",
          passphrase: "test passphrase",
          keys: ["pq:ml-kem-1024", "pq:ml-dsa-65"],
        } },
      },
      {
        command: "replace_account_from_mnemonic_backup",
        args: { args: {
          backup: "encrypted-backup",
          mnemonic: "test mnemonic",
          passphrase: "test passphrase",
          keys: ["pq:ml-kem-1024", "pq:ml-dsa-65"],
        } },
      },
      {
        command: "replace_passphrase",
        args: { args: {
          backup: "encrypted-backup",
          mnemonic: "test mnemonic",
          newPassphrase: "new passphrase",
          id: "account-1",
          keys: ["pq:ml-kem-1024", "pq:ml-dsa-65"],
        } },
      },
      { command: "supported_key_ids", args: undefined },
      { command: "list_account_keys", args: { id: "account-1" } },
      { command: "has_account_key", args: { id: "account-1", keyId: "pq:ml-dsa-87" } },
      { command: "has_account_keys", args: { id: "account-1", keyIds: ["pq:ml-dsa-87"] } },
      {
        command: "add_account_keys",
        args: {
          args: {
            id: "account-1",
            keyIds: ["pq:ml-dsa-65"],
            mnemonic: "test mnemonic",
            passphrase: "test passphrase",
          },
        },
      },
      { command: "export_account_mjkkey", args: { id: "account-1" } },
      {
        command: "import_account_mjkkey",
        args: { args: { input: [77, 74, 75, 75, 69, 89], meta: { label: "Imported account" } } },
      },
    ]);

    // Every mutation refreshes the inherited account read-model.
    expect(transport.calls.filter(({ command }) => command === "get_snapshot")).toHaveLength(7);
    await client.dispose();
  });

  it("rejects malformed identifiers, duplicate key requests and invalid MJKKEY bytes before IPC", async () => {
    const transport = new FakeTransport();
    const client = await MajikSignatureClientTauri.open({ transport });
    const initialCalls = transport.calls.length;

    expect(() => client.listAccountKeys("")).toThrow();
    expect(() => client.hasAccountKey("account-1", "")).toThrow();
    expect(() => client.createAccount({
      mnemonic: "test mnemonic",
      passphrase: "test passphrase",
      keys: ["pq:ml-dsa-65", "pq:ml-dsa-65"],
    })).toThrow(/duplicates/);
    expect(() => client.addAccountKeys({
      id: "account-1",
      keyIds: ["pq:ml-dsa-65", "pq:ml-dsa-65"],
      mnemonic: "test mnemonic",
      passphrase: "test passphrase",
    })).toThrow(/duplicates/);
    expect(() => client.importAccountMJKKEY([])).toThrow(/must not be empty/);
    expect(() => client.importAccountMJKKEY([77, 256])).toThrow(/invalid byte/);

    expect(transport.calls).toHaveLength(initialCalls);
    await client.dispose();
  });
});
