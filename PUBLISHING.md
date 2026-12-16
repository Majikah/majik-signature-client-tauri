# Publishing @majikah/majik-signature-client-tauri

This package is the TypeScript facade for tauri-plugin-majik-signature-client.
Version 2.3.2 requires the matching native plugin contract and the published
majik-signature-client Rust crate.

## Release prerequisites

- The majik-signature-client 2.3.2 crate is published.
- The native Tauri plugin 2.3.2 release is published and its contract reports
  API/contract version 2.3.2, command count 198, and all required feature flags.
- package.json remains at version 2.3.2. Do not bump the version as part of
  validation or create a tag from a feature branch.
- The companion README and changelog describe the V2-default version-aware methods,
  explicit V1 compatibility, trust requirements, 1 GiB buffered limit and
  native-path streaming recommendations.
- CI, package build, package dry-run and the consuming-app smoke test have passed.

## Validate before publishing

Run these commands from the facade repository root:

    npm ci
    npm run typecheck
    npm test
    npm run build
    npm pack --dry-run
    npm publish --dry-run

The package script is intentionally non-destructive: it runs the build and
npm pack --dry-run. It must not increment package.json, push commits, create tags
or publish a package. prepublishOnly runs type checking, tests and a production
build before an actual npm publish.

## Consuming-app smoke test

Before the release owner publishes npm, validate the facade against a consuming
Tauri application using the released native plugin:

1. Initialize MajikSignatureClientTauri and confirm the startup contract handshake
   accepts version 2.3.2, command count 198 and all required features.
2. Sign and verify a V2 text payload and a V2 file using an independently trusted
   account/contact key.
3. Verify that an explicit V1 compatibility request still works where the host
   application requires legacy format support.
4. Exercise one detached-signature workflow and confirm the generated envelope
   can be read by the corresponding verification method.
5. Confirm the host app grants only the required command permissions and that
   large inputs use native-path streaming rather than buffered FileInput APIs.

The automated native test uses Tauri MockRuntime to invoke the registered plugin
handler through the IPC request path. That test covers command registration,
argument decoding and serialization, but does not launch an OS-native WebView.
The consuming-app smoke test above is therefore a separate release-owner gate.

## Release sequence

1. Publish the native plugin 2.3.2 after its crates.io release checks pass.
2. Confirm the npm package name and version 2.3.2 are not already published.
3. Merge the reviewed facade PR and confirm its final CI run is green.
4. Run the validation and dry-run commands above against the merge commit.
5. Publish version 2.3.2 from the release commit. Do not run a script that silently
   increments the version to 2.3.3.

No npm publish, git tag, version bump or release workflow is triggered by this PR.
