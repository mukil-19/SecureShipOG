const AdmZip = require("adm-zip");
const path = require("path");
const fs = require("fs");
const os = require("os");
const { scanText } = require("./secretScanner");
const {scanIacText} = require("./iacScanner");
const { scanDockerK8s } = require("./dockerK8sScanner");
const { scanDependencies } = require("./dependencyScanner");
const allowedExtensions = new Set([
    ".js", ".ts", ".jsx", ".tsx",
    ".py", ".java", ".go", ".rb",
    ".php", ".json", ".yaml", ".yml",
    ".env", ".txt", ".sh", ".tf"
]);

const ignoredFolders = new Set([
    "node_modules", ".git", "vendor",
    "dist", "build"
]);

async function scanZip(buffer) {
    const zip = new AdmZip(buffer);
     const tempDir = fs.mkdtempSync(
    path.join(os.tmpdir(), "secureship-zip-")
);
    const entries = zip.getEntries();
    zip.extractAllTo(tempDir, true);

    if (entries.length > 500) {
        throw new Error("ZIP contains too many files.");
    }

    const findings = [];
   
    let scannedFiles = 0;
    let totalExpandedSize = 0;

    for (const entry of entries) {
        if (entry.isDirectory) continue;

        const fileName = entry.entryName;
        const parts = fileName.split(/[\\/]/);

        if (parts.some(part => ignoredFolders.has(part))) {
            continue;
        }

        const baseName = parts[parts.length - 1];
        const extension = path.extname(baseName).toLowerCase();

        const isEnvFile = baseName === ".env";
        const isDockerfile = baseName === "Dockerfile";

        if (
            !allowedExtensions.has(extension) &&
            !isEnvFile &&
            !isDockerfile
        ) {
            continue;
        }

        const fileSize = entry.header.size;

        if (fileSize > 1024 * 1024) continue;

        totalExpandedSize += fileSize;

        if (totalExpandedSize > 20 * 1024 * 1024) {
            throw new Error("ZIP expanded size exceeds the scan limit.");
        }

        const content = entry.getData().toString("utf8");

        scannedFiles++;

       const fileFindings = scanText(content, fileName);
const iacFindings = scanIacText(content, fileName);
const dockerK8sFindings = scanDockerK8s(content, fileName);

findings.push(
    ...fileFindings,
    ...iacFindings,
    ...dockerK8sFindings
);

       
    }
const dependencyResult = await scanDependencies(tempDir);

findings.push(...dependencyResult.findings);
    const severityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0
};

findings.forEach((finding) => {
    if (severityCounts[finding.severity] !== undefined) {
        severityCounts[finding.severity]++;
    }
});

const weights = {
    Critical: 25,
    High: 15,
    Medium: 8,
    Low: 3
};

const totalRisk = findings.reduce((total, finding) => {
    return total + (weights[finding.severity] || 0);
}, 0);

const securityScore = Math.round(
    100 / (1 + totalRisk / 100)
);

let securityRating;

if (securityScore >= 90) {
    securityRating = "Excellent";
} else if (securityScore >= 75) {
    securityRating = "Good";
} else if (securityScore >= 50) {
    securityRating = "Needs Improvement";
} else {
    securityRating = "Critical";
}
fs.rmSync(tempDir, {
    recursive: true,
    force: true
});
return {
    success: true,
    scannedFiles,
    totalFindings: findings.length,
    severityCounts,
    securityScore,
    securityRating,
    findings
};
}

module.exports = { scanZip };