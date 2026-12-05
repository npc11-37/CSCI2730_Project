const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  const network = await hre.ethers.provider.getNetwork();

  const AuditRegistry = await hre.ethers.getContractFactory("AuditRegistry");
  const registry = await AuditRegistry.deploy();
  await registry.waitForDeployment();

  const address = await registry.getAddress();
  const artifact = await hre.artifacts.readArtifact("AuditRegistry");

  const deploymentsDir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(deploymentsDir, { recursive: true });

  const deploymentInfo = {
    contractName: "AuditRegistry",
    address,
    network: hre.network.name,
    chainId: Number(network.chainId),
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    abi: artifact.abi,
  };

  const outPath = path.join(deploymentsDir, "local.json");
  fs.writeFileSync(outPath, JSON.stringify(deploymentInfo, null, 2) + "\n", "utf8");

  console.log(`AuditRegistry deployed to: ${address}`);
  console.log(`Network: ${hre.network.name} (chainId=${network.chainId})`);
  console.log(`Deployer: ${deployer.address}`);
  console.log(`Deployment metadata saved to: ${outPath}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
