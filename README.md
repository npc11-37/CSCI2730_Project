# Rule-Based Smart Contract Auditor with On-Chain Audit Report Recording

A practical command-line security auditing tool for Solidity smart contracts that combines **Slither** static analysis with a **custom rule-based analyzer**, generates a structured console and JSON report, and anchors the canonical Keccak-256 report hash and severity summary on a local Ethereum blockchain via the **`AuditRegistry`** smart contract.

---

## Architecture

```
+-----------------------+        +--------------------------+
| Solidity Contract(s)  | -----> |  Python Analysis Engine  |
|   (.sol / directory)  |        |  - Slither Runner        |
+-----------------------+        |  - Custom Rule Engine    |
                                 +------------+-------------+
                                              |
                                              v
                                 +--------------------------+
                                 | Structured Audit Report  |
                                 | - Console Summary        |
                                 | - Canonical JSON File    |
                                 | - Keccak-256 Report Hash |
                                 +------------+-------------+
                                              |
                                  --record / --dry-run / verify
                                              |
                                              v
                                 +--------------------------+
                                 |   AuditRegistry.sol      |
                                 | (Local Hardhat / Ganache)|
                                 | - Immutable AuditRecord  |
                                 | - AuditRecorded Event    |
                                 +--------------------------+
```

---

## Features

- **Hybrid Static Analysis**: Invokes [Slither](https://github.com/crytic/slither) (`--json -`) and supplements it with 8 custom, comment/string-aware Solidity rules covering reentrancy, `tx.origin`, unchecked low-level calls, missing access control, integer overflow/underflow (`<0.8.0` and `unchecked` blocks), `selfdestruct`, `block.timestamp` dependence, and floating pragmas.
- **Canonical Cryptographic Hashing**: Computes a deterministic Keccak-256 (`bytes32`) digest over sorted report fields (`contract_id`, `summary`, `findings`, etc.), excluding volatile on-chain receipt metadata so the JSON file can store its own transaction receipt without altering the verified hash.
- **On-Chain Audit Registry (`contracts/AuditRegistry.sol`)**: Stores `reportHash`, `timestamp`, `auditor`, `contractId`, and severity counts (`high`, `medium`, `low`, `info`), rejects duplicate or invalid submissions with custom errors, and emits `AuditRecorded`.
- **Single-Command Workflow & Dry-Run Mode**: Run `scan <target> --record` to analyze and anchor on-chain in one step, or use `--dry-run` to inspect the transaction arguments and estimated gas without mutating chain state.
- **Tamper Verification & History**: Run `verify <report.json>` to confirm local JSON integrity and match against the on-chain `AuditRegistry` record, or `history <contract_id>` to list all recorded audits for a contract.

---

## Project Structure

```text
.
├── auditor/
│   ├── __init__.py
│   ├── __main__.py
│   ├── blockchain.py        # Web3 client for record, verify, dry-run, and history
│   ├── cli.py               # CLI entrypoint (`scan`, `record`, `verify`, `history`)
│   ├── custom_rules.py      # Comment-aware custom Solidity vulnerability rules
│   ├── models.py            # Severity normalization, Finding, AuditReport, Keccak-256 hash
│   ├── report.py            # Console formatter and JSON serialization/loading
│   ├── scanner.py           # Orchestrates Slither + custom rules
│   └── slither_runner.py    # Subprocess wrapper for Slither with solc version detection
├── contracts/
│   └── AuditRegistry.sol    # Solidity smart contract for immutable audit records
├── scripts/
│   └── deploy.js            # Hardhat deployment script (writes deployments/local.json)
├── test/
│   └── AuditRegistry.test.js # Hardhat unit tests for AuditRegistry
├── sample_contracts/
│   ├── clean/
│   │   └── SecureVault.sol
│   └── vulnerable/
│       ├── InsecureBank.sol
│       ├── LegacyOverflowToken.sol
│       └── ReentrancyVault.sol
├── tests/
│   ├── test_custom_rules.py
│   ├── test_report_and_cli.py
│   └── test_slither_and_blockchain.py
├── hardhat.config.js
├── package.json
├── pyproject.toml
└── requirements.txt
```

---

## Installation

### 1. Python Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Install Solidity compilers for Slither via `solc-select`:

```bash
solc-select install 0.8.20
solc-select use 0.8.20
```

> **Note (Apple Silicon / ARM64 macOS):** `solc` 0.8.5+ has native ARM64 support. Older compilers (such as `0.7.6` for `LegacyOverflowToken.sol`) require Rosetta 2; if `solc 0.7.6` is unavailable, the auditor automatically falls back to its custom rule engine so pre-0.8.0 integer overflow patterns are still reported.

### 2. Node.js & Hardhat Setup

```bash
npm install
npx hardhat compile
```

---

## Quickstart (End-to-End Workflow)

### Terminal 1 — Start Local Hardhat Blockchain

```bash
npx hardhat node
```

### Terminal 2 — Deploy `AuditRegistry` and Run Audits

1. **Deploy the smart contract** (saves address & ABI to `deployments/local.json`):

```bash
npx hardhat run scripts/deploy.js --network localhost
```

2. **Preview a scan + on-chain submission with `--dry-run`**:

```bash
python -m auditor scan sample_contracts/vulnerable/ReentrancyVault.sol --dry-run
```

3. **Scan and record on-chain in a single command**:

```bash
python -m auditor scan sample_contracts/vulnerable/ReentrancyVault.sol --record -o reports/reentrancy.audit.json
```

4. **Verify local report integrity against the blockchain**:

```bash
python -m auditor verify reports/reentrancy.audit.json
```

5. **Inspect on-chain audit history for a contract**:

```bash
python -m auditor history sample_contracts/vulnerable/ReentrancyVault.sol
```

6. **Scan the clean reference contract**:

```bash
python -m auditor scan sample_contracts/clean/SecureVault.sol --record -o reports/secure_vault.audit.json
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `python -m auditor scan <target>` | Scan a `.sol` file or directory with Slither + custom rules |
| `python -m auditor scan <target> --record -o <out.json>` | Scan, export JSON, and record hash + summary on-chain |
| `python -m auditor scan <target> --dry-run` | Scan and simulate on-chain `recordAudit` without sending a tx |
| `python -m auditor scan <target> --no-slither` | Run custom rules only |
| `python -m auditor record <report.json>` | Record an existing JSON report on-chain (`--dry-run` supported) |
| `python -m auditor verify <report.json>` | Recompute local hash and verify against `AuditRegistry` |
| `python -m auditor history <contract_id>` | Query all on-chain audit hashes recorded for `contract_id` |

Common blockchain flags: `--rpc-url` (default `http://127.0.0.1:8545`), `--deployment` (default `deployments/local.json`), `--contract-address`, `--private-key` (or `AUDITOR_PRIVATE_KEY` env var).

---

## Custom Rules Summary

| Rule ID | Severity | Pattern Checked |
| --- | --- | --- |
| `CUSTOM-REENTRANCY-CEI` | High | External value transfer preceding state modification without a reentrancy guard |
| `CUSTOM-TX-ORIGIN` | High | Authorization relying on `tx.origin` |
| `CUSTOM-ACCESS-CONTROL` | High | Sensitive `public`/`external` functions lacking access modifiers or `msg.sender` checks |
| `CUSTOM-INTEGER-OVERFLOW` | High | Solidity `<0.8.0` arithmetic without `SafeMath` |
| `CUSTOM-SELFDESTRUCT` | High | Usage of `selfdestruct` / `suicide` |
| `CUSTOM-UNCHECKED-ARITHMETIC` | Medium | Arithmetic inside Solidity `0.8+` `unchecked { ... }` blocks |
| `CUSTOM-UNCHECKED-CALL` | Medium | Unchecked return value from `.call`, `.delegatecall`, `.staticcall`, or `.send` |
| `CUSTOM-TIMESTAMP-DEPENDENCE` | Low | `block.timestamp` / `now` used in conditional or modulo logic |
| `CUSTOM-FLOATING-PRAGMA` | Low | Unpinned compiler pragma (`^`, `>=`, etc.) |

---

## Running Tests

### Smart Contract Tests (Hardhat)

```bash
npx hardhat test
```

### Python Unit & Integration Tests (`pytest`)

```bash
.venv/bin/pytest -v
```
