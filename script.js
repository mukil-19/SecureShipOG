
console.log("SecureShip JavaScript loaded!");

async function startScan() {
    const repoURL = document.getElementById("repoURL").value.trim();
    const zipFile = document.getElementById("zipFile").files[0];
    const status = document.getElementById("status");
    const resultContent = document.getElementById("resultContent");

    if (!repoURL && !zipFile) {
        status.textContent = "Please enter a GitHub URL or select a ZIP file.";
        return;
    }

    if (repoURL && zipFile) {
        status.textContent = "Please choose either a GitHub URL or a ZIP file.";
        return;
    }

   if (zipFile) {
    status.textContent = "Uploading ZIP file and scanning...";
    resultContent.textContent = "";

    try {
        const formData = new FormData();
        formData.append("zipFile", zipFile);

        const response = await fetch(
            "http://localhost:5000/api/scan-zip",
            {
                method: "POST",
                body: formData
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message || "ZIP scan failed.");
        }

        status.textContent = data.message;

      resultContent.innerHTML = `
    <div class="scan-summary">
        <h3>Scan Summary</h3>
        <p><strong>Scanner:</strong> ${data.scanner}</p>
        <p><strong>Files Scanned:</strong> ${data.scannedFiles}</p>
        <p><strong>Total Findings:</strong> ${data.totalFindings}</p>
        <p><strong>Security Rating:</strong> ${data.securityRating}</p>
    </div>

    <div class="dashboard-grid">

       <div class="dashboard-card score-card">
    <h3>Security Score</h3>
    <p>${data.securityScore}/100</p>

    <div class="score-progress">
        <div class="score-progress-fill"
             style="width: ${data.securityScore}%;">
        </div>
    </div>

    <span class="rating-label">${data.securityRating}</span>
</div>

        <div class="dashboard-card">
            <h3>Files Scanned</h3>
            <p>${data.scannedFiles}</p>
        </div>

        <div class="dashboard-card">
            <h3>Total Findings</h3>
            <p>${data.totalFindings}</p>
        </div>

        <div class="dashboard-card critical-card">
            <h3>Critical</h3>
            <p>${data.severityCounts.Critical}</p>
        </div>

        <div class="dashboard-card high-card">
            <h3>High</h3>
            <p>${data.severityCounts.High}</p>
        </div>

        <div class="dashboard-card medium-card">
            <h3>Medium</h3>
            <p>${data.severityCounts.Medium}</p>
        </div>

        <div class="dashboard-card low-card">
            <h3>Low</h3>
            <p>${data.severityCounts.Low}</p>
        </div>

    </div>

    <h3>Security Findings</h3>

    ${
        data.findings.length > 0
        ? `
            <table class="findings-table">
                <thead>
                    <tr>
                        <th>Type</th>
                        <th>Severity</th>
                        <th>File</th>
                        <th>Line</th>
                    </tr>
                </thead>
                <tbody>
                    ${data.findings.map(finding => `
                        <tr>
                            <td>${finding.type}</td>
                            <td>
                                <span class="severity-badge severity-${finding.severity.toLowerCase()}">
                                    ${finding.severity}
                                </span>
                            </td>
                            <td>${finding.file}</td>
                            <td>${finding.line}</td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        `
        : "<p>No possible secrets detected!</p>"
    }
`;

    } catch (error) {
        status.textContent = "Error: " + error.message;
    }

    return;
}

   
    status.textContent = "Connecting to SecureShip backend...";

    try {
        const response = await fetch("http://localhost:5000/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ repoURL })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message || "Something went wrong.");
        }

        console.log("Backend response:", data);
        status.textContent = data.message;

        resultContent.innerHTML = `
        <div class="scan-summary">
    <h3>Scan Summary</h3>
    <p><strong>Scanner:</strong> ${data.scanner}</p>
    <p><strong>Files Scanned:</strong> ${data.scannedFiles}</p>
    <p><strong>Total Findings:</strong> ${data.totalFindings}</p>
    <p><strong>Security Rating:</strong> ${data.securityRating}</p>
</div>
            <div class="dashboard-grid">
                <div class="dashboard-card score-card">
                 <h3>Security Score</h3>
<p>${data.securityScore}/100</p>

<div class="score-progress">
    <div class="score-progress-fill"
         style="width: ${data.securityScore}%;">
    </div>
</div>

<span class="rating-label">${data.securityRating}</span>
                </div>

                <div class="dashboard-card">
                    <h3>Files Scanned</h3>
                    <p>${data.scannedFiles}</p>
                </div>

                <div class="dashboard-card">
                    <h3>Total Findings</h3>
                    <p>${data.totalFindings}</p>
                </div>

                <div class="dashboard-card critical-card">
                    <h3>Critical</h3>
                    <p>${data.severityCounts.Critical}</p>
                </div>

                <div class="dashboard-card high-card">
                    <h3>High</h3>
                    <p>${data.severityCounts.High}</p>
                </div>

                <div class="dashboard-card medium-card">
                    <h3>Medium</h3>
                    <p>${data.severityCounts.Medium}</p>
                </div>

                <div class="dashboard-card low-card">
                    <h3>Low</h3>
                    <p>${data.severityCounts.Low}</p>
                </div>
            </div>

            <h3>Security Findings</h3>

            ${
                data.findings.length > 0
                ? `
                    <table class="findings-table">
                        <thead>
                            <tr>
                                <th>Type</th>
                                <th>Severity</th>
                                <th>File</th>
                                <th>Line</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${data.findings.map(finding => `
                                <tr>
                                    <td>${finding.type}</td>
                                    <td>
                                        <span class="severity-badge severity-${finding.severity.toLowerCase()}">
                                            ${finding.severity}
                                        </span>
                                    </td>
                                    <td>${finding.file}</td>
                                    <td>${finding.line}</td>
                                </tr>
                            `).join("")}
                        </tbody>
                    </table>
                `
                : "<p>No possible secrets detected!</p>"
            }
        `;

    } catch (error) {
        console.error("Scan error:", error);
        status.textContent = "Error: " + error.message;
    }
}


