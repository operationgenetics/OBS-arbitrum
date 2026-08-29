const { ethers } = require("ethers");
const { EthereumProvider } = require("@walletconnect/ethereum-provider");
const QRCode = require("qrcode-terminal");
const fs = require("fs");
const path = require("path");

const tokenArtifactPath = path.join(__dirname, "out/ObscuraProtocol.sol/Obscura.json");
const tokenArtifact = JSON.parse(fs.readFileSync(tokenArtifactPath, "utf8"));

async function main() {
    console.log("Initializing WalletConnect session...");

    const wcProvider = await EthereumProvider.init({
        projectId: "3a8170812b534d0ff9d794f19a901d64",
        chains: [42161],
        optionalChains: [42161, 1],
        rpcMap: {
            42161: "https://arb1.arbitrum.io/rpc"
        },
        metadata: {
            name: "Obscura Deployment",
            description: "Deploying Obscura ($OBS) Smart Contract",
            url: "https://obscura.network",
            icons: ["https://avatars.githubusercontent.com/u/37784886"]
        },
        showQrModal: false
    });

    wcProvider.on("display_uri", (uri) => {
        console.log("\nScan this QR code in MetaMask Mobile (Scan icon at top right):\n");
        QRCode.generate(uri, { small: true }, (qr) => {
            console.log(qr);
        });
        console.log(`\nDirect URI Link:\n${uri}\n`);
    });

    console.log("Connecting to WalletConnect relay...");
    await wcProvider.connect();

    const provider = new ethers.BrowserProvider(wcProvider);
    const signer = await provider.getSigner();
    const deployerAddress = await signer.getAddress();

    console.log(`\nConnected Wallet: ${deployerAddress}`);
    console.log("Preparing deployment transaction for Obscura ($OBS)...");

    const factory = new ethers.ContractFactory(
        tokenArtifact.abi,
        tokenArtifact.bytecode.object,
        signer
    );

    console.log("\nBroadcasting contract deployment... Confirm on your phone.");
    // Optional initial PQ verifier, taken from the OBSCURA_PQ_VERIFIER env
    // var.  When omitted (or empty), the constructor argument is
    // address(0) and the contract remains in the deliberate
    // fail-closed posture until a verifier is rotated in via the
    // 7-day time-lock.
    const initialPqVerifier =
        process.env.OBSCURA_PQ_VERIFIER && process.env.OBSCURA_PQ_VERIFIER !== ""
            ? process.env.OBSCURA_PQ_VERIFIER
            : ethers.ZeroAddress;
    const contract = await factory.deploy(initialPqVerifier);

    const deploymentTx = contract.deploymentTransaction();
    console.log(`Transaction Hash: ${deploymentTx.hash}`);

    await contract.waitForDeployment();
    const contractAddress = await contract.getAddress();

    console.log(`\n==========================================`);
    console.log(`Deployment Successful!`);
    console.log(`Obscura ($OBS) Address: ${contractAddress}`);
    console.log(`==========================================\n`);

    process.exit(0);
}

main().catch((error) => {
    console.error("Deployment failed:", error);
    process.exit(1);
});
