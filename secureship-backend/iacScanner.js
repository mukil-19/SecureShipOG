
const path = require("path");

const iacPatterns = [
    {
        name: "Privileged Container",
        pattern: /^\s*privileged\s*:\s*true\b/i,
        severity: "Critical",
        message: "Container is configured with privileged access."
    },
    {
        name: "Privilege Escalation Allowed",
        pattern: /^\s*allowPrivilegeEscalation\s*:\s*true\b/i,
        severity: "High",
        message: "Container may allow privilege escalation."
    },
    {
        name: "Root User Configuration",
        pattern: /^\s*(?:USER\s+root|USER\s+0|runAsUser\s*:\s*0)\b/i,
        severity: "High",
        message: "Container or workload may run as root."
    },
    {
        name: "Public Network Access",
        pattern: /0\.0\.0\.0\/0/,
        severity: "High",
        message: "Configuration contains a rule allowing access from any IPv4 address. Review its context."
    },
    {
        name: "Public Storage Access",
        pattern: /(?:acl\s*=\s*["']public-read|publicly_accessible\s*=\s*true|allow_blob_public_access\s*=\s*true)/i,
        severity: "High",
        message: "Storage or service may allow public access."
    },
    {
        name: "Latest Docker Image",
        pattern: /^\s*FROM\s+\S+:latest\b/i,
        severity: "Medium",
        message: "Docker image uses the mutable latest tag."
    },
    {
        name: "Host Network Enabled",
        pattern: /^\s*hostNetwork\s*:\s*true\b/i,
        severity: "High",
        message: "Kubernetes workload uses the host network."
    },
    {
        name: "Host PID Enabled",
        pattern: /^\s*hostPID\s*:\s*true\b/i,
        severity: "High",
        message: "Kubernetes workload shares the host process namespace."
    }
];

function scanIacText(content, fileName = "unknown") {
    const findings = [];
    const lines = content.split(/\r?\n/);

    const extension = path.extname(fileName).toLowerCase();
    const baseName = path.basename(fileName);

    const isDockerfile = baseName.toLowerCase() === "dockerfile";
    const isTerraform = extension === ".tf";
    const isYaml = extension === ".yaml" || extension === ".yml";

    if (!isDockerfile && !isTerraform && !isYaml) {
        return findings;
    }

    lines.forEach((line, index) => {
        const trimmedLine = line.trim();

        if (!trimmedLine || trimmedLine.startsWith("#")) {
            return;
        }

        iacPatterns.forEach(rule => {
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

    return findings;
}

module.exports = { scanIacText };
