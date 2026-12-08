# ext.pub Package Tiers & Certification Policy

## 1. Package Tiers (`tier=`)
* **`core`**: Mandatory or baseline ExtBit infrastructure (`logx`, `settings`, `agx`, `shell.default`). Signed by Tier-1 `release` keys.
* **`certified`**: First-party or audited protocol/execution engines (`extbit`, `vaultx`, `rpcx`, `netx`, `utxox`, `evmx`, `bizx`, `wasmx`). Signed by Tier-1 `release` keys and eligible for Tier-2 `bls12381` auditor quorum seals.
* **`community`**: SDK demos, test harnesses (`demo`, `testx`), external shells, and third-party WASI/native tools. Untrusted bytecode must target `extbit:wasmx` process isolation.

## 2. Immutability Rule
Once `pub/apps/<name>/<ver>.pui`, `pub/extbit/<ver>.pui`, `pub/shells/<name>/<ver>.pui`, or `pub/trust/<seq>.pui` merges to `main`, it must never be edited or deleted. Bug fixes and key rotations require a new semantic version or incremented `seq`.

## 3. Capabilities & Isolation
Every package manifest must declare explicit `@capabilities` (`fs`, `net`, `hardware`). Packages omitting `@cap net` default to no network access under host supervision.

## 4. Service Metering (`@billing`)
Packages consuming **ExtBit Credits** must use strictly one-way host consumption intents (`consume_credit`). Peer-to-peer credit transfers, wagering/betting mechanics, randomized credit multipliers, and cash-out paths are prohibited.

## 5. Audit Requests & Fees (BizX)
* **Open-Source Submissions (0 Credits):** Registry listing and baseline security verification are free for packages published under an OSI-approved open-source license with verifiable build instructions.
* **Commercial & Expedited Audits (ExtBit Credits):** Closed-source packages, custom B2B protocol integrations, and priority security audits are requested through `extbit:bizx` and billed via one-way ExtBit Credit consumption (`consume_credit`).
* **Attestation Output:** Approved audits receive a multi-party Tier-2 `bls12381` `webfact_seal` recorded in the immutable versioned `.pui` manifest. Payment of audit credits covers review resources only and does not guarantee certification if security or capability checks fail.
