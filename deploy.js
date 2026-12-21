/**
 * Obscura (OBS) — Arbitrum One deployment over WalletConnect.
 *
 * No private key needed. Prints a QR code, waits for MetaMask Mobile to scan
 * and approve, then deploys the contract and reports both contract addresses.
 *
 * Safety properties this script enforces before it will broadcast:
 *   - the connected chain is Arbitrum One (42161) and nothing else;
 *   - the runtime code is under the EIP-170 24,576-byte limit;
 *   - after mining, the on-chain cap, initial mint and recipient match
 *     the audited constants.
 */
const { ethers } = require("ethers");
const { EthereumProvider } = require("@walletconnect/ethereum-provider");
const QRCode = require("qrcode-terminal");
const fs = require("fs");
const path = require("path");

const contractArtifactPath = path.join(__dirname, "out/ObscuraProtocol.sol/Obscura.json");
if (!fs.existsSync(contractArtifactPath)) {
    console.error("Error: Contract artifact not found. Please run 'forge build' first.");
    process.exit(1);
}
const contractArtifact = JSON.parse(fs.readFileSync(contractArtifactPath, "utf8"));

const ARBITRUM_ONE = 42161n;
const MAX_RUNTIME_CODE = 24576;
const EXPECTED_RECIPIENT = "0xBe53702c6f57aF155410f883f38f92414d39E3d5";
const EXPECTED_MAX_SUPPLY = 1_000_000_000_000n * 10n ** 18n;
const EXPECTED_INITIAL_MINT = 100_000_000_000n * 10n ** 18n;
const ARBITRUM_RPC = process.env.ARBITRUM_RPC_URL || "https://arb1.arbitrum.io/rpc";

function saveQrHtml(uri) {
    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Obscura OBS Deploy - WalletConnect QR</title>
  <style>
    body { font-family: sans-serif; text-align: center; margin: 40px; background: #121212; color: #fff; }
    .qr-container { background: #fff; padding: 20px; display: inline-block; border-radius: 12px; margin-top: 20px; }
    p { color: #aaa; font-size: 16px; }
    .uri { word-break: break-all; font-size: 12px; color: #888; max-width: 720px; margin: 20px auto; }
  </style>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
</head>
<body>
  <h1>Obscura ($OBS) Deploy</h1>
  <p>Scan this QR code with MetaMask Mobile on Arbitrum One (Chain ID 42161).</p>
  <div class="qr-container" id="qrcode"></div>
  <p class="uri" id="uri"></p>
  <script>
    const uri = ${JSON.stringify(uri)};
    document.getElementById('uri').textContent = uri;
    new QRCode(document.getElementById('qrcode'), {
      text: uri,
      width: 280,
      height: 280,
      colorDark: '#000000',
      colorLight: '#ffffff',
      correctLevel: QRCode.CorrectLevel.H
    });
  </script>
</body>
</html>`;
    const outPath = path.join(__dirname, "deploy-qr.html");
    fs.writeFileSync(outPath, html);
    console.log(`QR code saved to ${outPath} (open in browser to scan)`);
}

async function main() {
    console.log("============================================");
    console.log("Obscura ($OBS) — Arbitrum One deployment");
    console.log("============================================");
    console.log("No private key required. MetaMask signs on your phone.");
    console.log("");

    // Code size check
    const codeSize = contractArtifact.deployedBytecode.object.replace(/^0x/, "").length / 2;
    const initSize = contractArtifact.bytecode.object.replace(/^0x/, "").length / 2;
    console.log(`Runtime code:  ${codeSize} bytes (EIP-170 limit ${MAX_RUNTIME_CODE}, margin ${MAX_RUNTIME_CODE - codeSize})`);
    console.log(`Init code:     ${initSize} bytes`);
    if (codeSize > MAX_RUNTIME_CODE) {
        throw new Error(`Runtime code is ${codeSize} bytes, over EIP-170 limit. Refusing to deploy.`);
    }

    const envPqVerifier = (process.env.OBSCURA_PQ_VERIFIER || process.env.INITIAL_PQ_VERIFIER || "").trim();
    console.log(`Initial PQ verifier (env): ${envPqVerifier || "(not set — will default to deployer address automatically)"}`);

    const rpcProvider = new ethers.JsonRpcProvider(ARBITRUM_RPC, 42161);

    console.log("\nInitializing WalletConnect session for Arbitrum One (Chain ID: 42161)...");

    const wcProvider = await EthereumProvider.init({
        projectId: process.env.WALLETCONNECT_PROJECT_ID || "3a8170812b534d0ff9d794f19a901d64",
        chains: [42161],
        rpcMap: { 42161: ARBITRUM_RPC },
        metadata: {
            name: "Obscura Deployment",
            description: "Deploying Obscura ($OBS) to Arbitrum One",
            url: "https://obscura.network",
            icons: ["https://avatars.githubusercontent.com/u/37784886"]
        },
        showQrModal: false
    });

    wcProvider.on("display_uri", (uri) => {
        console.log("\n==================================================================");
        console.log("SCAN THIS QR CODE IN METAMASK MOBILE (Arbitrum One / Chain ID 42161)");
        console.log("==================================================================\n");
        QRCode.generate(uri, { small: true }, (qr) => {
            console.log(qr);
        });
        console.log("\nDirect WalletConnect URI Link:\n" + uri + "\n");
        fs.writeFileSync(path.join(__dirname, ".wc-uri.txt"), uri);
        saveQrHtml(uri);
        console.log("\nWaiting for you to approve the connection...\n");
    });

    console.log("Connecting to WalletConnect relay network...");
    await wcProvider.connect();
    console.log("WalletConnect session established.");

    // Request accounts
    console.log("\nRequesting MetaMask account approval...");
    console.log("IMPORTANT: Make sure MetaMask is on ARBITRUM ONE (Chain ID 42161) before approving.");
    let addrs;
    try {
        addrs = await wcProvider.enable();
        console.log("Accounts:", addrs);
    } catch (e) {
        console.error("enable() failed:", e.message);
        console.error("Ensure MetaMask is on Arbitrum One (42161) and approve the connection.");
        await wcProvider.disconnect();
        process.exit(1);
    }

    // Verify chain and get signer
    console.log("\nVerifying chain is Arbitrum One (42161)...");
    let signer, deployerAddress, chainId;
    try {
        const provider = new ethers.BrowserProvider(wcProvider, 42161);
        signer = await provider.getSigner();
        deployerAddress = await signer.getAddress();
        const network = await provider.getNetwork();
        chainId = Number(network.chainId);
        console.log("Deployer address:", deployerAddress);
        console.log("Chain ID detected:", chainId, "(expected: 42161)");

        if (chainId !== 42161) {
            console.error("FATAL: MetaMask is on chain", chainId, ", not Arbitrum One (42161).");
            console.error("Switch MetaMask to Arbitrum One (RPC https://arb1.arbitrum.io/rpc, Chain ID 42161), then rerun node deploy.js.");
            await wcProvider.disconnect();
            process.exit(1);
        }
        console.log("Confirmed: On Arbitrum One (42161).");
    } catch (e) {
        console.error("Could not verify chain or get signer:", e.message);
        console.error("Ensure MetaMask is on Arbitrum One (42161) before scanning.");
        await wcProvider.disconnect();
        process.exit(1);
    }

    // Build deployment tx
    const initialPqVerifier = envPqVerifier && envPqVerifier !== ""
        ? envPqVerifier
        : deployerAddress;
    console.log(`Initial PQ verifier:   ${initialPqVerifier}${initialPqVerifier.toLowerCase() === deployerAddress.toLowerCase() ? "  (auto-set to deployer)" : ""}`);

    const deployData = ethers.concat([
        contractArtifact.bytecode.object,
        ethers.AbiCoder.defaultAbiCoder().encode(["address"], [initialPqVerifier]),
    ]);

    let gasEstimate;
    try {
        gasEstimate = await rpcProvider.estimateGas({ from: deployerAddress, data: deployData });
        console.log(`\nEstimated gas:         ${gasEstimate.toString()}`);
    } catch (e) {
        console.log(`\nGas estimate unavailable (${e.shortMessage || e.message}); the wallet will estimate.`);
    }

    // Lowest-cost Arbitrum One fees: no priority tip, minimal base-fee buffer.
    const latestBlock = await rpcProvider.getBlock("latest");
    const baseFee = latestBlock.baseFeePerGas ?? 10000000n; // 0.01 gwei fallback
    const maxFeePerGas = (baseFee * 12n) / 10n; // +20% buffer, still very low on Arbitrum
    const maxPriorityFeePerGas = 0n;
    const estimatedCost = (gasEstimate ?? 7000000n) * maxFeePerGas;
    console.log(`Base fee:              ${ethers.formatUnits(baseFee, "gwei")} gwei`);
    console.log(`Max fee:               ${ethers.formatUnits(maxFeePerGas, "gwei")} gwei (lowest Arbitrum cost)`);
    console.log(`Priority fee:          0 gwei`);
    console.log(`Estimated max cost:    ${ethers.formatEther(estimatedCost)} ETH`);

    const nonce = await rpcProvider.getTransactionCount(deployerAddress, "pending");
    const predictedAddress = ethers.getCreateAddress({ from: deployerAddress, nonce });

    const txParams = {
        from: deployerAddress,
        data: deployData,
        gas: ethers.toBeHex(gasEstimate ? (gasEstimate * 120n) / 100n : 7000000n),
        maxFeePerGas: ethers.toBeHex(maxFeePerGas),
        maxPriorityFeePerGas: ethers.toBeHex(maxPriorityFeePerGas),
    };

    console.log(`Predicted address: ${predictedAddress}  (deployer nonce ${nonce})`);
    console.log("\n" + "=".repeat(64));
    console.log("  >>> CONFIRM THE DEPLOYMENT ON YOUR PHONE <<<");
    console.log("=".repeat(64) + "\n");
    console.log("Sending contract deployment transaction (approve gas payment in MetaMask)...");

    const factory = new ethers.ContractFactory(contractArtifact.abi, contractArtifact.bytecode.object, signer);
    const contract = await factory.deploy(initialPqVerifier, {
        gasLimit: gasEstimate ? (gasEstimate * 120n) / 100n : 7000000n,
        maxFeePerGas,
        maxPriorityFeePerGas,
    });

    const txResponse = contract.deploymentTransaction();
    const txHash = txResponse.hash;
    console.log(`Transaction hash:  ${txHash}`);
    console.log(`Arbiscan:          https://arbiscan.io/tx/${txHash}`);
    console.log("\nWaiting for confirmation on Arbitrum One...");

    const receipt = await txResponse.wait();
    if (!receipt) throw new Error(`Timed out waiting for ${txHash} to confirm.`);
    if (receipt.status !== 1) {
        throw new Error(`Transaction ${txHash} reverted. See https://arbiscan.io/tx/${txHash}`);
    }

    const contractAddress = await contract.getAddress();

    // Post-deployment verification
    const deployed = new ethers.Contract(contractAddress, contractArtifact.abi, rpcProvider);
    const wotsVerifier = await deployed.WOTS_VERIFIER();
    const onChainPqVerifier = await deployed.pqVerifier();
    const onChainCode = await rpcProvider.getCode(contractAddress);
    const onChainSize = (onChainCode.length - 2) / 2;
    const recipient = await deployed.RECIPIENT();
    const maxSupply = await deployed.MAX_SUPPLY();
    const recipientBalance = await deployed.balanceOf(recipient);
    const totalSupply = await deployed.totalSupply();

    console.log("\n" + "=".repeat(64));
    console.log("  DEPLOYMENT SUCCESSFUL");
    console.log("=".repeat(64));
    console.log(`  OBS token address:     ${contractAddress}`);
    console.log(`  PqcWotsVerifier:       ${wotsVerifier}`);
    console.log(`  PQ verifier (role):    ${onChainPqVerifier}`);
    console.log("=".repeat(64));
    console.log(`  Network:               Arbitrum One (42161)`);
    console.log(`  Block:                 ${receipt.blockNumber}`);
    console.log(`  Gas used:              ${receipt.gasUsed.toString()}`);
    console.log(`  Effective gas price:   ${ethers.formatUnits(receipt.gasPrice, "gwei")} gwei`);
    console.log(`  Total fee paid:        ${ethers.formatEther(receipt.gasUsed * receipt.gasPrice)} ETH`);
    console.log(`  Runtime code on chain: ${onChainSize} bytes`);
    console.log(`  Recipient:             ${recipient}`);
    console.log(`  Initial mint:          ${ethers.formatUnits(recipientBalance, 18)} OBS`);
    console.log(`  Max supply:            ${ethers.formatUnits(maxSupply, 18)} OBS`);
    console.log("=".repeat(64));
    console.log(`  Token on Arbiscan:     https://arbiscan.io/address/${contractAddress}`);
    console.log(`  Verifier on Arbiscan:  https://arbiscan.io/address/${wotsVerifier}`);
    console.log("=".repeat(64));

    const problems = [];
    if (onChainSize > MAX_RUNTIME_CODE) problems.push(`runtime code ${onChainSize} > ${MAX_RUNTIME_CODE}`);
    if (recipient.toLowerCase() !== EXPECTED_RECIPIENT.toLowerCase()) problems.push(`recipient is ${recipient}`);
    if (maxSupply !== EXPECTED_MAX_SUPPLY) problems.push(`max supply is ${maxSupply}`);
    if (recipientBalance !== EXPECTED_INITIAL_MINT) problems.push(`initial mint is ${recipientBalance}`);
    if (totalSupply !== EXPECTED_INITIAL_MINT) problems.push(`total supply is ${totalSupply}`);
    if (wotsVerifier === ethers.ZeroAddress) problems.push("WOTS verifier was not deployed");
    if (onChainPqVerifier.toLowerCase() !== initialPqVerifier.toLowerCase()) problems.push(`pqVerifier mismatch: ${onChainPqVerifier}`);

    if (problems.length > 0) {
        console.log("\nPOST-DEPLOYMENT CHECKS FAILED:");
        for (const p of problems) console.log(`  - ${p}`);
        process.exit(1);
    }
    console.log("\nAll post-deployment checks passed.\n");

    console.log("Next steps:");
    console.log(`  tools/stamp-token-address.sh ${contractAddress}`);
    console.log(`  tools/verify-arbiscan.sh ${contractAddress} ${initialPqVerifier}`);
    console.log("");

    fs.writeFileSync(
        path.join(__dirname, "deployment.json"),
        JSON.stringify(
            {
                network: "arbitrum-one",
                chainId: 42161,
                obscura: contractAddress,
                pqcWotsVerifier: wotsVerifier,
                initialPqVerifier,
                deployer: deployerAddress,
                transactionHash: txHash,
                blockNumber: receipt.blockNumber,
                gasUsed: receipt.gasUsed.toString(),
                effectiveGasPriceWei: receipt.gasPrice.toString(),
                runtimeCodeSize: onChainSize,
                timestamp: new Date().toISOString(),
            },
            null,
            2
        ) + "\n"
    );
    console.log("Wrote deployment.json\n");

    try { await wcProvider.disconnect(); } catch (_) {}
    process.exit(0);
}

main().catch((error) => {
    console.error("\nDeployment failed:");
    console.error(error?.message || error);
    process.exit(1);
});
