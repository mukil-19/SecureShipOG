
const fs = require("fs");
const { scanText } = require("./secretScanner");

const filePath = "./test-files/sample.js";

const content = fs.readFileSync(filePath, "utf8");

const findings = scanText(content, "sample.js");

console.log("SECURESHIP SECRET SCANNER");
console.log("=========================");

if (findings.length === 0) {
    console.log("No possible secrets detected.");
} else {
    console.log("Possible secrets found:");

    findings.forEach((finding) => {
        console.log("-------------------------");
        console.log("Type:", finding.type);
        console.log("Severity:", finding.severity);
        console.log("File:", finding.file);
        console.log("Line:", finding.line);
    });
}
