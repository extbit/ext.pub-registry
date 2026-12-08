# ext.pub — ExtBit Package & Shell Registry

Official cryptographic trust chain, channel indexes, and `@protoui:v1` package manifests served at **`https://ext.pub`** (primary) and **`https://cdn.pub.extbit.com`** (failover).

This repository tracks **signed metadata and bootstrap scripts only**. Compiled native binaries (`/releases/`) and OS installers (`/installers/`) live in immutable object storage and are pinned by SHA-256 and multi-scheme signatures inside versioned `.pui` manifests.

---

## Quick Install & Verification

Inspect and verify `install` against its published SHA-256 digest before execution:

```sh
curl -fsSL https://ext.pub/install -o install
curl -fsSL https://ext.pub/install.sha256 -o install.sha256
shasum -a 256 -c install.sha256
sh ./install
```

One-line bootstrap (pre-alpha):

```sh
curl -fsSL https://ext.pub/install | sh
```

*(A backwards-compatible alias is also served at `https://ext.pub/install.sh`.)*

On first launch, the thin `extbit` host verifies `https://ext.pub/trust.pui` and `https://ext.pub/index.pui`, then automatically installs and activates the core bootstrap trio in order:
1. `extbit:logx` — Real-time universal log sink
2. `extbit:settings` — Local SQLite configuration daemon
3. `extbit:shell.default` — Declarative `@protoui:v1` workspace shell

All heavy protocol and execution daemons (`vaultx`, `rpcx`, `netx`, `utxox`, `evmx`, `agx`, `bizx`, `wasmx`) are fetched, verified, and spawned on demand.

---

## Pinned Tier-0 Root Trust Anchors (`trust_seq=1`)

The `extbit` host binary embeds the three Tier-0 Root public keys below and enforces a **`2-of-3` (`quorum=2`)** threshold across distinct curves (`Ed25519` + Bitcoin Taproot `BIP-340` x-only) for any root delegation update (`pub/trust.pui`).

| Key ID | Scheme | Public Key (Hex) | Storage Profile |
| :--- | :--- | :--- | :--- |
| `root-a` | `ed25519` | `f51cf70fc0b73b8ddedc2af6edc5211ba304f834e4dbf688cd9034a024ae3ba3` | Primary Cold Key |
| `root-b` | `bip340` | `302c78a91cad0116f9faa77bb8241dc952dbaedf327eca13f6d7d8e025c697ba` | Hardware Wallet Root |
| `root-c` | `ed25519` | `ad1ba839b44411fca16bd09130ec1203e4f1cf44cece6b5fc53023d290e116f8` | Offline Recovery Key |

---

## 4-Tier Operational Key Hierarchy

Root keys never sign daily builds or channel indexes. Instead, `pub/trust.pui` delegates narrow operational roles with explicit expiration timestamps and an append-only `@revoked` list:

| Tier | Role (`@role`) | Quorum | Scheme(s) | Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `root` | `2-of-3` | `ed25519`, `bip340` | Signs `pub/trust/<seq>.pui` role delegations and revocations |
| **Tier 1** | `release` | `1-of-2` | `ed25519`, `bip340` | Signs `core` and `certified` package/host/shell manifests |
| **Tier 2** | `certifier` | `2-of-N` | `bls12381` | Aggregated multi-auditor `webfact_seal` attestations (verified by `vaultx` / `agx`) |
| **Tier 3** | `index` | `1-of-1` | `ed25519` | Signs `channels/*/index.pui` monotonic `seq` and short freshness windows |

### Replay & Freeze Protection
- **Monotonic Sequence Numbers:** Every update to `trust.pui` (`seq`) and `channels/<channel>/index.pui` (`seq`, pinned to `trust_seq`) strictly increments. Clients reject any rollback below their highest observed `seq`.
- **Bounded Freshness Windows:** Channel indexes carry explicit `updated` and `expires` timestamps signed by the Tier-3 `index` key (`idx-ci-01`) on publish (preventing indefinite freeze attacks). Every signed release and index update is mirrored to `main` and automatically verified against live `https://ext.pub` artifacts by GitHub Actions.

---

## Repository Layout

```text
ext.pub-registry/
├── policy/
│   ├── default-channel         # Active channel aliased to /index.pui ("alpha")
│   └── certification.md        # Tier, capability, and billing rules
├── pub/                        # 1:1 mirror of text metadata served at https://ext.pub/
│   ├── trust.pui               # Latest active root delegation
│   ├── trust/<seq>.pui         # Immutable historical trust chain archive
│   ├── index.pui               # Alias of channels/<default-channel>/index.pui
│   ├── install                 # Telemetry-free POSIX bootstrapper (also mirrored to /install.sh)
│   ├── install.sha256          # SHA-256 checksum for install
│   ├── channels/
│   │   ├── alpha/index.pui     # Bleeding-edge index (5-day expiry)
│   │   ├── beta/index.pui      # Pre-release index (7-day expiry)
│   │   └── stable/index.pui    # Production index (14-day expiry)
│   ├── extbit/<ver>.pui        # Host binary self-update manifests
│   ├── apps/<name>/<ver>.pui   # Native daemon & community app manifests
│   └── shells/<name>/<ver>.pui # External declarative @protoui:v1 shell manifests
└── tools/
    ├── verify_registry.py      # PR gate: immutability, hashes, expiry, remote artifact check
    └── refresh_index.py        # (Optional) Bumps channel seq/timestamps & invokes canonical @seals signer
```

---

## Publishing a New Release

Versioned manifests (`<ver>.pui`) and archived trust delegations (`pub/trust/<seq>.pui`) are **strictly immutable** once published to `main`.

1. Upload release binaries to object storage under `/releases/<pkg>/<ver>/` with `Cache-Control: public, max-age=31536000, immutable`.
2. Generate and sign `pub/apps/<pkg>/<ver>.pui` with an active Tier-1 `release` key (and optional Tier-2 `certifier` quorum seal).
3. Update the target channel catalog (`pub/channels/<channel>/index.pui`), increment `seq`, refresh `updated`/`expires`, and sign `@seals` with the Tier-3 `index` key (`tools/refresh_index.py`).
4. Deploy the signed manifests and refreshed channel indexes to `https://ext.pub`.
5. Push the mirrored metadata (`pub/`) to `main` (or open a Pull Request)—`verify-pr.yml` automatically validates manifest immutability, SHA-256 digests, key expiry windows, and live artifact reachability.

---

## Package Submission & Audit Requests (BizX)

Third-party developers can submit packages for inclusion in `ext.pub` and request Tier-2 (`bls12381` `webfact_seal`) certification through **BizX (`extbit:bizx`)** inside ExtBit Console or via Pull Request:

| Request Type | Scope | ExtBit Credit Cost |
| :--- | :--- | :--- |
| **Open-Source Registry Request** | Public OSI-licensed source repo with reproducible build steps | **0 Credits (Free)** |
| **Commercial / Priority Audit Request** | Closed-source binaries, enterprise B2B modules, or expedited security review | **Metered via BizX** *(one-way ExtBit Credits)* |

1. Open **BizX** (`Cmd+K` and type `BizX` to search and install, `Cmd+8` in ExtBit Console) and submit an Audit Request referencing your package manifest, artifact SHA-256 digests, and source repository (if open-source).
2. Open-source registry requests enter the standard community review queue at zero cost. Commercial or priority audit requests consume ExtBit Credits one-way upon request acceptance.
3. Once verified by the audit quorum, the resulting Tier-2 `certifier` (`bls12381`) attestation is appended to the package manifest `@seals` block and published to the target channel index.

---

## License

Registry manifests, tooling, and bootstrap scripts in this repository are licensed under the [Apache License 2.0](LICENSE). Individual packages listed in the catalog carry their own SPDX license declarations inside their `@package` manifest.
