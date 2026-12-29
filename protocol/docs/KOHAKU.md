# Fit with the current Kohaku host

Checked on 29 December 2026.

- Docs: https://ethereum.github.io/kohaku/host/ and https://ethereum.github.io/kohaku/getting-started/
- Source: https://github.com/ethereum/kohaku/blob/master/packages/plugins/src/host/index.ts
- Commit: `80ab3b587178514f931dc367f341c73da928410b` (24 November 2026). `master` still points at that commit.

Current `Host`:

```ts
type Host = {
  network: Network;
  storage: Storage;
  keystore: Keystore;
  provider: EthereumProvider;
  externalSyncProvider?: ExternalSyncProvider;
};

type Keystore = {
  deriveAt(path: string): Promise<Hex>; // private key as hex
};
```

`scopeKeystore` returns an object that only has `deriveAt`. Some privacy plugins still ask the host for note secrets.

This prototype does not change those fields. It adds `approvals` and gives plugins that opt in a frozen facade and a `deriveAt` that throws. Existing Kohaku plugins can keep using `deriveAt`. New privacy plugins can request a one-operation approval instead.

The addition is a proposal. Kohaku may define a different approval method. The request format is small on purpose.
