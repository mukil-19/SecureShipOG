
const path = require("path");

const dockerK8sRules = [];

function scanDockerK8s(content, fileName = "unknown") {
    const findings = [];
    const lines = content.split(/\r?\n/);

    const extension = path.extname(fileName).toLowerCase();
    const baseName = path.basename(fileName).toLowerCase();

    const isDockerfile = baseName === "dockerfile";
    const isYaml = extension === ".yaml" || extension === ".yml";

    if (!isDockerfile && !isYaml) {
        return findings;
    }

    lines.forEach((line, index) => {
        const trimmedLine = line.trim();

        if (!trimmedLine || trimmedLine.startsWith("#")) {
            return;
        }

        dockerK8sRules.forEach(rule => {
            if (rule.pattern.test(line)) {
                findings.push({
                    type: rule.name,
                    severity: rule.severity,
                    file: fileName,
                    line: index + 1,
                    message: rule.message
                });
            }
        });
    });
    // Check Kubernetes resource limits
    if (isYaml && /^\s*containers\s*:/im.test(content)) {
        if (!/^\s*limits\s*:/im.test(content)) {
            findings.push({
                type: "Missing Resource Limits",
                severity: "Medium",
                file: fileName,
                line: 1,
                message: "No resource limits were found. Review CPU and memory limits."
            });
        }
    }

    // Check Dockerfile health check
    if (isDockerfile && /^\s*FROM\s+/im.test(content)) {
        if (!/^\s*HEALTHCHECK\b/im.test(content)) {
            findings.push({
                type: "Missing Health Check",
                severity: "Low",
                file: fileName,
                line: 1,
                message: "No Docker HEALTHCHECK instruction was found."
            });
        }
    }
    return findings;
}

module.exports = { scanDockerK8s };
