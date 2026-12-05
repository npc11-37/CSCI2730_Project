const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("AuditRegistry", function () {
  async function deployFixture() {
    const [auditor, otherAuditor] = await ethers.getSigners();
    const AuditRegistry = await ethers.getContractFactory("AuditRegistry");
    const registry = await AuditRegistry.deploy();
    await registry.waitForDeployment();
    return { registry, auditor, otherAuditor };
  }

  it("records an audit report hash and emits AuditRecorded", async function () {
    const { registry, auditor } = await deployFixture();
    const reportHash = ethers.keccak256(ethers.toUtf8Bytes("sample-report-v1"));
    const contractId = "sample_contracts/vulnerable/ReentrancyVault.sol";

    const tx = await registry.recordAudit(reportHash, contractId, 2, 1, 1, 0);
    const receipt = await tx.wait();
    const block = await ethers.provider.getBlock(receipt.blockNumber);

    await expect(tx)
      .to.emit(registry, "AuditRecorded")
      .withArgs(
        reportHash,
        auditor.address,
        ethers.keccak256(ethers.toUtf8Bytes(contractId)),
        contractId,
        block.timestamp,
        2,
        1,
        1,
        0
      );

    expect(await registry.getAuditCount()).to.equal(1);
    expect(await registry.getAuditHashAt(0)).to.equal(reportHash);

    const [exists, timestamp, recordedAuditor, recordedId, high, med, low, info] =
      await registry.verifyAudit(reportHash);

    expect(exists).to.equal(true);
    expect(timestamp).to.equal(block.timestamp);
    expect(recordedAuditor).to.equal(auditor.address);
    expect(recordedId).to.equal(contractId);
    expect(high).to.equal(2);
    expect(med).to.equal(1);
    expect(low).to.equal(1);
    expect(info).to.equal(0);
  });

  it("returns exists=false for unrecorded report hashes", async function () {
    const { registry } = await deployFixture();
    const missingHash = ethers.keccak256(ethers.toUtf8Bytes("non-existent"));

    const [exists, timestamp, auditor, contractId] = await registry.verifyAudit(missingHash);
    expect(exists).to.equal(false);
    expect(timestamp).to.equal(0);
    expect(auditor).to.equal(ethers.ZeroAddress);
    expect(contractId).to.equal("");

    await expect(registry.getAudit(missingHash)).to.be.revertedWithCustomError(
      registry,
      "AuditNotFound"
    );
  });

  it("rejects duplicate report hashes and invalid inputs", async function () {
    const { registry } = await deployFixture();
    const reportHash = ethers.keccak256(ethers.toUtf8Bytes("unique-report"));

    await expect(
      registry.recordAudit(ethers.ZeroHash, "Vault.sol", 0, 0, 0, 0)
    ).to.be.revertedWithCustomError(registry, "InvalidReportHash");

    await expect(
      registry.recordAudit(reportHash, "", 0, 0, 0, 0)
    ).to.be.revertedWithCustomError(registry, "EmptyContractId");

    await registry.recordAudit(reportHash, "Vault.sol", 1, 0, 0, 0);

    await expect(
      registry.recordAudit(reportHash, "Vault.sol", 1, 0, 0, 0)
    ).to.be.revertedWithCustomError(registry, "AuditAlreadyRecorded");
  });

  it("tracks audit history per contractId", async function () {
    const { registry, otherAuditor } = await deployFixture();
    const contractId = "Vault.sol";
    const hash1 = ethers.keccak256(ethers.toUtf8Bytes("vault-audit-1"));
    const hash2 = ethers.keccak256(ethers.toUtf8Bytes("vault-audit-2"));

    await registry.recordAudit(hash1, contractId, 3, 1, 0, 0);
    await registry.connect(otherAuditor).recordAudit(hash2, contractId, 0, 0, 0, 0);

    const history = await registry.getAuditsByContract(contractId);
    expect(history).to.deep.equal([hash1, hash2]);

    await expect(registry.getAuditHashAt(2)).to.be.revertedWithCustomError(
      registry,
      "IndexOutOfBounds"
    );
  });
});
