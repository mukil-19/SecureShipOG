
const fs = require("fs");
const path = require("path");
const os = require("os");
const { simpleGit } = require("simple-git");
const { scanText } = require("./secretScanner");
const { scanIacText } = require("./iacScanner");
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

async function scanRepository(repoURL) {
    const tempDir = fs.mkdtempSync(
        path.join(os.tmpdir(), "secureship-")
    );

    try {
        // Clone only the latest commit.
        await simpleGit().clone(
            repoURL,
            tempDir,
            ["--depth", "1", "--no-recurse-submodules"]
        );

        const findings = [];
        let scannedFiles = 0;
        const MAX_FILES = 500;
        const MAX_FILE_SIZE = 1024 * 1024;

        function scanFolder(folder) {
            if (scannedFiles >= MAX_FILES) return;

            const entries = fs.readdirSync(folder, {
                withFileTypes: true
            });

            for (const entry of entries) {
                if (scannedFiles >= MAX_FILES) break;

                const fullPath = path.join(folder, entry.name);

                if (entry.isDirectory()) {
                    if (!ignoredFolders.has(entry.name)) {
                        scanFolder(fullPath);
                    }
                    continue;
                }

                if (!entry.isFile()) continue;

                const extension = path.extname(entry.name).toLowerCase();

                const isEnvFile = entry.name === ".env";
                const isDockerfile = entry.name === "Dockerfile";

                if (
                    !allowedExtensions.has(extension) &&
                    !isEnvFile &&
                    !isDockerfile
                ) {
                    continue;
                }

                const stats = fs.statSync(fullPath);

                if (stats.size > MAX_FILE_SIZE) continue;

                const content = fs.readFileSync(fullPath, "utf8");

                scannedFiles++;

           const relativePath = path.relative(tempDir, fullPath);

const fileFindings = scanText(content, relativePath);
const iacFindings = scanIacText(content, relativePath);
const dockerK8sFindings = scanDockerK8s(content, relativePath);

findings.push(
    ...fileFindings,
    ...iacFindings,
    ...dockerK8sFindings
);
            }
        }

        scanFolder(tempDir);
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

return {
    success: true,
    scannedFiles,
    totalFindings: findings.length,
    severityCounts,
    securityScore,
    securityRating,
    findings
};

    } finally {
        // Remove the downloaded repository after scanning.
        fs.rmSync(tempDir, {
            recursive: true,
            force: true
        });
    }
}

module.exports = { scanRepository };
