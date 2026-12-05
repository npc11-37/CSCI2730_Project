"""Web3 client for anchoring and verifying audit reports on AuditRegistry."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from web3 import Web3
from web3.exceptions import ContractLogicError, Web3Exception

from .models import AuditReport

DEFAULT_RPC_URL = "http://127.0.0.1:8545"
DEFAULT_DEPLOYMENT_PATH = Path("deployments/local.json")


class BlockchainError(RuntimeError):
    """Raised when connecting to, submitting to, or querying AuditRegistry fails."""


@dataclass
class DeploymentConfig:
    """Loaded AuditRegistry contract deployment metadata."""

    address: str
    abi: List[Dict[str, Any]]
    network: str = "local"
    chain_id: Optional[int] = None


def load_deployment(
    deployment_path: Path = DEFAULT_DEPLOYMENT_PATH,
    contract_address: Optional[str] = None,
) -> DeploymentConfig:
    """Load AuditRegistry address and ABI from deployment JSON (with optional address override)."""
    if not deployment_path.exists():
        raise BlockchainError(
            f"Deployment metadata not found at '{deployment_path}'. "
            "Run `npx hardhat run scripts/deploy.js --network localhost` first, "
            "or pass --deployment <path>."
        )

    try:
        data = json.loads(deployment_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BlockchainError(f"Invalid JSON in deployment file '{deployment_path}': {exc}") from exc

    abi = data.get("abi")
    address = contract_address or data.get("address")
    if not abi or not address:
        raise BlockchainError(
            f"Deployment file '{deployment_path}' must contain 'address' and 'abi'."
        )

    if not Web3.is_address(address):
        raise BlockchainError(f"Invalid AuditRegistry contract address: '{address}'.")

    return DeploymentConfig(
        address=Web3.to_checksum_address(address),
        abi=abi,
        network=str(data.get("network", "local")),
        chain_id=data.get("chainId"),
    )


def _connect(rpc_url: str) -> Web3:
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
    if not w3.is_connected():
        raise BlockchainError(
            f"Unable to connect to Ethereum RPC node at '{rpc_url}'. "
            "Start a local node (e.g., `npx hardhat node`) or specify --rpc-url."
        )
    return w3


def _hex32_to_bytes(report_hash: str) -> bytes:
    cleaned = report_hash.lower().removeprefix("0x")
    if len(cleaned) != 64:
        raise BlockchainError(f"Expected 32-byte hex hash, got '{report_hash}'.")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise BlockchainError(f"Invalid hex report hash '{report_hash}': {exc}") from exc


def _resolve_sender(w3: Web3, private_key: Optional[str]) -> tuple[str, Optional[str]]:
    resolved_key = private_key or os.environ.get("AUDITOR_PRIVATE_KEY")
    if resolved_key:
        account = w3.eth.account.from_key(resolved_key)
        return account.address, resolved_key

    try:
        accounts = w3.eth.accounts
    except Web3Exception as exc:
        raise BlockchainError(f"Failed to query unlocked accounts from node: {exc}") from exc

    if not accounts:
        raise BlockchainError(
            "No unlocked accounts found on RPC node and no --private-key / AUDITOR_PRIVATE_KEY provided."
        )
    return Web3.to_checksum_address(accounts[0]), None


def record_audit_on_chain(
    report: AuditReport,
    rpc_url: str = DEFAULT_RPC_URL,
    deployment_path: Path = DEFAULT_DEPLOYMENT_PATH,
    contract_address: Optional[str] = None,
    private_key: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Submit an AuditReport hash and summary metadata to AuditRegistry (or preview in dry-run mode)."""
    deployment = load_deployment(deployment_path, contract_address=contract_address)
    report_hash_hex = report.report_hash
    report_hash_bytes = _hex32_to_bytes(report_hash_hex)
    summary = report.summary

    payload_preview: Dict[str, Any] = {
        "dry_run": dry_run,
        "rpc_url": rpc_url,
        "network": deployment.network,
        "contract_address": deployment.address,
        "method": "recordAudit",
        "args": {
            "reportHash": report_hash_hex,
            "contractId": report.contract_id,
            "highCount": summary.high,
            "mediumCount": summary.medium,
            "lowCount": summary.low,
            "infoCount": summary.info,
        },
    }

    if dry_run:
        try:
            w3 = _connect(rpc_url)
            contract = w3.eth.contract(address=deployment.address, abi=deployment.abi)
            sender, _ = _resolve_sender(w3, private_key)
            tx_fn = contract.functions.recordAudit(
                report_hash_bytes,
                report.contract_id,
                summary.high,
                summary.medium,
                summary.low,
                summary.info,
            )
            estimated_gas = tx_fn.estimate_gas({"from": sender})
            payload_preview["rpc_connected"] = True
            payload_preview["sender"] = sender
            payload_preview["estimated_gas"] = int(estimated_gas)
            payload_preview["chain_id"] = int(w3.eth.chain_id)
        except BlockchainError as exc:
            payload_preview["rpc_connected"] = False
            payload_preview["rpc_note"] = str(exc)
        except ContractLogicError as exc:
            raise BlockchainError(f"Dry-run simulation reverted: {exc}") from exc
        return payload_preview

    w3 = _connect(rpc_url)
    contract = w3.eth.contract(address=deployment.address, abi=deployment.abi)
    sender, resolved_key = _resolve_sender(w3, private_key)

    tx_fn = contract.functions.recordAudit(
        report_hash_bytes,
        report.contract_id,
        summary.high,
        summary.medium,
        summary.low,
        summary.info,
    )

    try:
        if resolved_key:
            nonce = w3.eth.get_transaction_count(sender)
            gas_estimate = tx_fn.estimate_gas({"from": sender})
            tx_dict = tx_fn.build_transaction(
                {
                    "from": sender,
                    "nonce": nonce,
                    "gas": int(gas_estimate * 1.2),
                    "gasPrice": w3.eth.gas_price,
                    "chainId": w3.eth.chain_id,
                }
            )
            signed = w3.eth.account.sign_transaction(tx_dict, private_key=resolved_key)
            tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
        else:
            tx_hash = tx_fn.transact({"from": sender})

        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
    except ContractLogicError as exc:
        raise BlockchainError(f"Smart contract rejected recordAudit transaction: {exc}") from exc
    except Web3Exception as exc:
        raise BlockchainError(f"Failed to submit transaction: {exc}") from exc

    if receipt["status"] != 1:
        raise BlockchainError(f"Transaction reverted on-chain (tx={tx_hash.hex()}).")

    block = w3.eth.get_block(receipt["blockNumber"])
    return {
        "dry_run": False,
        "rpc_url": rpc_url,
        "network": deployment.network,
        "chain_id": int(w3.eth.chain_id),
        "contract_address": deployment.address,
        "tx_hash": receipt["transactionHash"].hex()
        if hasattr(receipt["transactionHash"], "hex")
        else str(receipt["transactionHash"]),
        "block_number": int(receipt["blockNumber"]),
        "block_timestamp": int(block["timestamp"]),
        "gas_used": int(receipt["gasUsed"]),
        "auditor": sender,
        "report_hash": report_hash_hex,
    }


def verify_audit_on_chain(
    report: AuditReport,
    stored_hash: Optional[str] = None,
    rpc_url: str = DEFAULT_RPC_URL,
    deployment_path: Path = DEFAULT_DEPLOYMENT_PATH,
    contract_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify local report integrity and compare against the AuditRegistry on-chain record."""
    computed_hash = report.report_hash
    local_integrity_ok = stored_hash is None or stored_hash.lower() == computed_hash.lower()

    deployment = load_deployment(deployment_path, contract_address=contract_address)
    w3 = _connect(rpc_url)
    contract = w3.eth.contract(address=deployment.address, abi=deployment.abi)

    try:
        exists, timestamp, auditor, contract_id, high, medium, low, info = (
            contract.functions.verifyAudit(_hex32_to_bytes(computed_hash)).call()
        )
    except Web3Exception as exc:
        raise BlockchainError(f"Failed to query AuditRegistry.verifyAudit: {exc}") from exc

    summary = report.summary
    metadata_matches = bool(
        exists
        and contract_id == report.contract_id
        and int(high) == summary.high
        and int(medium) == summary.medium
        and int(low) == summary.low
        and int(info) == summary.info
    )

    return {
        "local_integrity_ok": local_integrity_ok,
        "stored_hash": stored_hash,
        "computed_hash": computed_hash,
        "exists_on_chain": bool(exists),
        "metadata_matches": metadata_matches,
        "verified": bool(local_integrity_ok and exists and metadata_matches),
        "on_chain": {
            "contract_address": deployment.address,
            "timestamp": int(timestamp),
            "auditor": auditor,
            "contract_id": contract_id,
            "high": int(high),
            "medium": int(medium),
            "low": int(low),
            "info": int(info),
        }
        if exists
        else None,
    }


def fetch_contract_history(
    contract_id: str,
    rpc_url: str = DEFAULT_RPC_URL,
    deployment_path: Path = DEFAULT_DEPLOYMENT_PATH,
    contract_address: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch all on-chain audit records associated with a contract identifier."""
    deployment = load_deployment(deployment_path, contract_address=contract_address)
    w3 = _connect(rpc_url)
    contract = w3.eth.contract(address=deployment.address, abi=deployment.abi)

    try:
        hashes = contract.functions.getAuditsByContract(contract_id).call()
        records: List[Dict[str, Any]] = []
        for raw_hash in hashes:
            exists, timestamp, auditor, rec_id, high, medium, low, info = (
                contract.functions.verifyAudit(raw_hash).call()
            )
            if exists:
                hex_hash = "0x" + (raw_hash.hex() if hasattr(raw_hash, "hex") else bytes(raw_hash).hex())
                records.append(
                    {
                        "report_hash": hex_hash,
                        "timestamp": int(timestamp),
                        "auditor": auditor,
                        "contract_id": rec_id,
                        "summary": {
                            "high": int(high),
                            "medium": int(medium),
                            "low": int(low),
                            "info": int(info),
                        },
                    }
                )
        return records
    except Web3Exception as exc:
        raise BlockchainError(f"Failed to query audit history: {exc}") from exc
