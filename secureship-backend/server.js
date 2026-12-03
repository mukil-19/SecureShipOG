
const express = require("express");
const cors = require("cors");
const { scanRepository } = require("./repoScanner");

const app = express();
const PORT = 5000;
const multer = require("multer");
const { scanZip } = require("./zipScanner");

app.use(cors());
app.use(express.json());
const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: 10 * 1024 * 1024
    }
});

// Homepage
app.get("/", (req, res) => {
    res.send("SecureShip Backend is running!");
});

// Health check
app.get("/api/health", (req, res) => {
    res.json({
        success: true,
        message: "SecureShip API is working!"
    });
});

// Repository security scan
app.post("/api/scan", async (req, res) => {
    const { repoURL } = req.body;

    if (!repoURL) {
        return res.status(400).json({
            success: false,
            message: "Please provide a GitHub repository URL."
        });
    }

    let parts;

    try {
        const url = new URL(repoURL);

        if (
            url.protocol !== "https:" ||
            url.hostname !== "github.com" ||
            url.username ||
            url.password
        ) {
            throw new Error("Invalid GitHub URL");
        }

        parts = url.pathname.split("/").filter(Boolean);

        if (
            parts.length !== 2 ||
            !parts.every(part =>
                /^[a-zA-Z0-9._-]+$/.test(part)
            )
        ) {
            throw new Error("Invalid repository path");
        }

    } catch {
        return res.status(400).json({
            success: false,
            message: "Please enter a valid GitHub repository URL."
        });
    }

    try {
        const result = await scanRepository(
            `https://github.com/${parts[0]}/${parts[1]}.git`
        );

        res.json({
            success: true,
            message: "Repository security scan completed!",
            repository: `${parts[0]}/${parts[1]}`,
            scanner: "SecureShip Multi-Module Scanner",
            ...result
        });

    } catch (error) {
        console.error("Repository scan failed:", error.message);

        res.status(500).json({
            success: false,
            message: "Unable to scan this repository. Check that it is public and accessible."
        });
    }
});
app.post("/api/scan-zip", async (req, res) => {
    upload.single("zipFile")(req, res, async (err) => {

        if (err) {
            return res.status(400).json({
                success: false,
                message: err.message
            });
        }

        if (!req.file) {
            return res.status(400).json({
                success: false,
                message: "Please upload a ZIP file."
            });
        }

        if (!req.file.originalname.toLowerCase().endsWith(".zip")) {
            return res.status(400).json({
                success: false,
                message: "Only ZIP files are allowed."
            });
        }

        try {
           const result = await scanZip(req.file.buffer);

            res.json({
                success: true,
                message: "ZIP security scan completed!",
                repository: req.file.originalname,
                scanner: "SecureShip Multi-Module Scanner",
                ...result
            });

        } catch (error) {
            console.error("ZIP scan failed:", error.message);

            res.status(400).json({
                success: false,
                message: "Unable to scan this ZIP file."
            });
        }
    });
});
// Start server
app.listen(PORT, () => {
    console.log(
        `SecureShip server running at http://localhost:${PORT}`
    );
});
