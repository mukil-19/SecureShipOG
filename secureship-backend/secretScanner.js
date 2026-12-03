
const secretPatterns = [
    {
        name: "AWS Access Key",
        pattern: /\bAKIA[0-9A-Z]{16}\b/,
        severity: "Critical"
    },
    {
        name: "GitHub Personal Access Token",
        pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
        severity: "Critical"
    },
    {
        name: "Hardcoded Password",
        pattern: /(?:password|passwd)\s*[:=]\s*["'][^"']{4,}["']/i,
        severity: "High"
    },
    {
        name: "Possible API Key",
        pattern: /(?:api_key|apikey|api-key)\s*[:=]\s*["'][^"']{8,}["']/i,
        severity: "High"
    },
    {
        name: "Private Key",
        pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
        severity: "Critical"
    }
];

function scanText(content, fileName = "unknown") {
    const findings = [];
    const lines = content.split(/\r?\n/);

    lines.forEach((line, index) => {
        secretPatterns.forEach((item) => {
            if (item.pattern.test(line)) {
                findings.push({
                    type: item.name,
                    severity: item.severity,
                    file: fileName,
                    line: index + 1,
                    message: "Possible exposed secret detected."
                });
            }
        });
    });

    return findings;
}

module.exports = { scanText };
