
const API_URL = "http://127.0.0.1:8000/predict";

const currentUrlElement = document.getElementById("current-url");
const resultCard = document.getElementById("result-card");
const statusIcon = document.getElementById("status-icon");
const predictionElement = document.getElementById("prediction");
const statusMessage = document.getElementById("status-message");
const probabilityElement = document.getElementById("probability");

const scanButton = document.getElementById("scan-button");
const manualScanButton = document.getElementById("manual-scan-button");
const manualUrlInput = document.getElementById("manual-url");

function updateStatus(type, title, message, probability = "--") {
    resultCard.classList.remove("safe", "danger", "error");

    if (type !== "neutral") {
        resultCard.classList.add(type);
    }

    const icons = {
        safe: "✅",
        danger: "⚠️",
        error: "❌",
        neutral: "🔍"
    };

    statusIcon.textContent = icons[type] || icons.neutral;
    predictionElement.textContent = title;
    statusMessage.textContent = message;
    probabilityElement.textContent = probability;
}


async function analyzeURL(url) {
    scanButton.disabled = true;
    manualScanButton.disabled = true;

    updateStatus("neutral", "Scanning...", "Analyzing URL.");

    try {
        url = url.trim();

        if (!url) {
            throw new Error("Please enter a URL.");
        }

        // Add HTTPS if no scheme is provided.
        // Preserve the original domain spelling and www.
        if (!/^https?:\/\//i.test(url)) {
            if (/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) {
                throw new Error("Only HTTP and HTTPS URLs are supported.");
            }
            url = "https://" + url;
        }

        let parsed;

        try {
            parsed = new URL(url);
        } catch {
            throw new Error(
                "Invalid URL. Try www.example.com without spaces or backslashes."
            );
        }

        if (!["http:", "https:"].includes(parsed.protocol)) {
            throw new Error("Only HTTP and HTTPS URLs are supported.");
        }

        if (!parsed.hostname || parsed.hostname.includes("\\")) {
            throw new Error("Invalid hostname.");
        }

        currentUrlElement.textContent = url;

        const response = await fetch(API_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        if (!response.ok) {
            throw new Error(`Backend error: ${response.status}`);
        }

        const result = await response.json();

        if (!["PHISHING", "LEGITIMATE"].includes(result.result)) {
            throw new Error("Invalid prediction response.");
        }

        const probability = Number(result.phishing_probability);

        if (!Number.isFinite(probability) ||
            probability < 0 ||
            probability > 1) {
            throw new Error("Invalid probability returned.");
        }

        const probabilityText =
            (probability * 100).toFixed(2) + "%";

        if (result.result === "PHISHING") {
            updateStatus(
                "danger",
                "PHISHING DETECTED",
                "Warning: This URL may be dangerous.",
                probabilityText
            );
        } else {
            updateStatus(
                "safe",
                "LEGITIMATE",
                "The model did not flag this URL as phishing.",
                probabilityText
            );
        }

    } catch (error) {
        updateStatus(
            "error",
            "Scan Unavailable",
            error.message
        );

    } finally {
        scanButton.disabled = false;
        manualScanButton.disabled = false;
    }
}

async function scanCurrentWebsite() {
    try {
        const [tab] = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        if (!tab || !tab.url) {
            throw new Error("Cannot read the current tab.");
        }

        await analyzeURL(tab.url);

    } catch (error) {
        updateStatus("error", "Scan Unavailable", error.message);
    }
}

scanButton.addEventListener("click", scanCurrentWebsite);

manualScanButton.addEventListener("click", () => {
    const url = manualUrlInput.value.trim();

    if (!url) {
        updateStatus(
            "error",
            "URL Required",
            "Please enter a URL before scanning."
        );
        return;
    }

    analyzeURL(url);
});

manualUrlInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
        manualScanButton.click();
    }
});

document.addEventListener("DOMContentLoaded", scanCurrentWebsite);
