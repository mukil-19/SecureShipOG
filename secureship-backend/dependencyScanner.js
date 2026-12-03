
const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");

function findPackageLocks(directory, results = []) {
    const ignoredFolders = [
        "node_modules",
        ".git",
        "vendor",
        "dist",
        "build"
    ];

    const entries = fs.readdirSync(directory, {
        withFileTypes: true
    });

    if (entries.some(entry =>
        entry.isFile() && entry.name === "package-lock.json"
    )) {
        results.push(directory);
    }

    entries.forEach(entry => {
        if (
            entry.isDirectory() &&
            !ignoredFolders.includes(entry.name)
        ) {
            findPackageLocks(
                path.join(directory, entry.name),
                results
            );
        }
    });

    return results;
}

function auditProject(projectPath) {
    return new Promise((resolve) => {
        execFile(
            "cmd.exe",
["/d", "/s", "/c", "npm.cmd audit --json"],
            {
                cwd: projectPath,
                timeout: 60000,
                maxBuffer: 10 * 1024 * 1024
            },
            (error, stdout) => {
                try {
                    const auditData = JSON.parse(stdout || "{}");
                    const vulnerabilities =
                        auditData.vulnerabilities || {};

                    const findings = [];

                    Object.entries(vulnerabilities).forEach(
                        ([packageName, vulnerability]) => {
                         const severityMap = {
    info: "Low",
    low: "Low",
    moderate: "Medium",
    high: "High",
    critical: "Critical"
};

const severity =
    severityMap[
        (vulnerability.severity || "low").toLowerCase()
    ] || "Low";

                            findings.push({
                                type: "Dependency Vulnerability",
                                package: packageName,
                                severity: severity,
                                file: path.relative(
                                    projectPath,
                                    path.join(
                                        projectPath,
                                        "package-lock.json"
                                    )
                                ) || "package-lock.json",
                                line: 1,
                                message:
                                    `${packageName} has reported ` +
                                    "dependency vulnerabilities."
                            });
                        }
                    );

                    resolve(findings);
                } catch (parseError) {
                    resolve([]);
                }
            }
        );
    });
}

async function scanDependencies(projectPath) {
    try {
        const packageFolders = findPackageLocks(projectPath);

        if (packageFolders.length === 0) {
            return {
                findings: [],
                message: "No package-lock.json files found."
            };
        }

        const results = await Promise.all(
            packageFolders.map(async folder => {
                const findings = await auditProject(folder);

                return findings.map(finding => ({
                    ...finding,
                    file: path.relative(
                        projectPath,
                        path.join(folder, "package-lock.json")
                    )
                }));
            })
        );

        return {
            findings: results.flat(),
            message: "Dependency scan completed."
        };

    } catch (error) {
        return {
            findings: [],
            message: "Dependency scan failed: " + error.message
        };
    }
}

module.exports = { scanDependencies };
