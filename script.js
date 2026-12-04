/* =====================================
   SCAMSHIELD - MAIN JAVASCRIPT
===================================== */

// =====================================
// API REQUEST HELPER
// =====================================

async function sendRequest(url, data) {

    const response = await fetch(url, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(data)
    });

    const result = await response.json();

    if (!response.ok) {
        throw new Error(result.error || "Request failed.");
    }

    return result;
}


// =====================================
// HTML SAFETY HELPER
// =====================================

function escapeHTML(text) {

    return String(text).replace(/[&<>"']/g, function (character) {

        const replacements = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        };

        return replacements[character];
    });
}


// =====================================
// SMS SCAM DETECTOR
// =====================================

async function detectScam() {

    const messageInput = document.getElementById("message");
    const resultBox = document.getElementById("result");

    const message = messageInput.value.trim();

    if (!message) {
        resultBox.textContent = "⚠️ Please enter a message.";
        return;
    }

    resultBox.textContent = "⏳ Analysing message...";

    try {

        const data = await sendRequest("/detect", {
            message: message
        });

        if (data.status === "spam") {

            resultBox.innerHTML = `
                <div class="result-danger">
                    <h3>⚠️ ${escapeHTML(data.result)}</h3>
                    <p><strong>Category:</strong>
                    ${escapeHTML(data.category)}</p>
                    <p>Be careful. Do not click unknown links
                    or share sensitive information.</p>
                </div>
            `;

        } else {

            resultBox.innerHTML = `
                <div class="result-safe">
                    <h3>✅ ${escapeHTML(data.result)}</h3>
                    <p>This message was not classified as spam
                    by the model. Always remain cautious.</p>
                </div>
            `;
        }

    } catch (error) {

        resultBox.textContent =
            "❌ " + error.message;
    }
}


// =====================================
// URL SCANNER
// =====================================

async function scanURL() {

    const urlInput = document.getElementById("urlInput");
    const resultBox = document.getElementById("urlResult");

    const url = urlInput.value.trim();

    if (!url) {
        resultBox.textContent = "⚠️ Please enter a URL.";
        return;
    }

    resultBox.textContent = "⏳ Scanning URL...";

    try {

        const data = await sendRequest("/scan-url", {
            url: url
        });

        let warningHTML = "";

        if (data.warnings && data.warnings.length > 0) {

            warningHTML = `
                <ul>
                    ${data.warnings.map(w =>
                        `<li>${escapeHTML(w)}</li>`
                    ).join("")}
                </ul>
            `;

        } else {

            warningHTML = `
                <p>No obvious suspicious indicators were found.</p>
            `;
        }

        resultBox.innerHTML = `
            <div class="url-result-card">
                <h3>${escapeHTML(data.status)}</h3>

                <p>
                    <strong>Domain:</strong>
                    ${escapeHTML(data.domain)}
                </p>

                ${warningHTML}

                <p class="result-note">
                    ${escapeHTML(data.note)}
                </p>
            </div>
        `;

    } catch (error) {

        resultBox.textContent =
            "❌ " + error.message;
    }
}


// =====================================
// CHATBOT
// =====================================

const chatInput = document.getElementById("chatInput");
const chatMessages = document.getElementById("chatMessages");

let conversation = [];
let isSending = false;


// =====================================
// DISPLAY CHAT MESSAGE
// =====================================

function displayMessage(message, sender) {

    const messageDiv = document.createElement("div");

    messageDiv.className =
        sender === "user" ? "user-message" : "bot-message";

    messageDiv.textContent = message;

    chatMessages.appendChild(messageDiv);

    chatMessages.scrollTop = chatMessages.scrollHeight;

    return messageDiv;
}


// =====================================
// QUICK ANSWERS
// =====================================

function getQuickAnswer(message) {

    const text = message.toLowerCase();

    if (/\b(hi|hello|hey|good morning|good evening)\b/.test(text)) {

        return "Hello! 👋 I am ScamShield AI. I can help you identify online scams, fake messages and suspicious links. What would you like to know?";
    }

    if (text.includes("otp")) {

        return "Never share your OTP with anyone, even if they claim to be bank employees. If you have shared your OTP, contact your bank immediately and secure your account.";
    }

    if (text.includes("bank")) {

        return "Be cautious of messages claiming that your bank account will be blocked. Never share your OTP, PIN or password. Check messages through your bank's official application or website.";
    }

    if (text.includes("phishing") || text.includes("suspicious link")) {

        return "Phishing is a scam in which criminals use fake messages or websites to steal personal information. Avoid unknown links and never enter your passwords or OTPs on suspicious websites.";
    }

    if (text.includes("fake job") || text.includes("job scam")) {

        return "Fake job scams often promise easy earnings and ask for registration fees or personal details. Verify the company through its official website and never pay unknown recruiters.";
    }

    if (text.includes("lottery") || text.includes("prize")) {

        return "Unexpected prize or lottery messages can be scams. Never pay a fee to claim a prize you did not legitimately win.";
    }

    if (text.includes("investment") || text.includes("trading")) {

        return "Be careful of investments promising guaranteed profits or unusually high returns. Verify the company and never transfer money based only on social-media messages.";
    }

    if (text.includes("upi")) {

        return "Never enter your UPI PIN to receive money. A UPI PIN is generally required to authorize payments, not to receive money. Verify payment requests before approving them.";
    }

    if (text.includes("report scam") || text.includes("report fraud") || text.includes("cybercrime")) {

        return "If you are in India and have experienced online financial fraud, contact your bank immediately and call 1930 promptly. You can also report it at cybercrime.gov.in. Save transaction details and screenshots.";
    }

    if (text.includes("password") || text.includes("hacked")) {

        return "If your account may be compromised, change your password using the official website, enable two-factor authentication, sign out of unknown sessions and contact the service provider.";
    }

    return null;
}


// =====================================
// SEND CHAT MESSAGE
// =====================================

async function sendMessage() {

    if (isSending) return;

    const message = chatInput.value.trim();

    if (!message) return;

    displayMessage(message, "user");

    chatInput.value = "";

    conversation.push({
        role: "user",
        content: message
    });

    const quickAnswer = getQuickAnswer(message);

    if (quickAnswer) {

        displayMessage(quickAnswer, "bot");

        conversation.push({
            role: "assistant",
            content: quickAnswer
        });

        return;
    }

    isSending = true;

    const loadingMessage = displayMessage(
        "⏳ ScamShield is thinking...",
        "bot"
    );

    try {

        const data = await sendRequest("/chat", {
            messages: conversation
        });

        loadingMessage.textContent = data.reply;

        conversation.push({
            role: "assistant",
            content: data.reply
        });

    } catch (error) {

        loadingMessage.textContent =
            "Sorry, I could not connect right now. Please try again.";

        console.error("Chat error:", error);

    } finally {

        isSending = false;
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }
}


// =====================================
// ENTER KEY TO SEND
// =====================================

chatInput.addEventListener("keydown", function (event) {

    if (event.key === "Enter") {
        event.preventDefault();
        sendMessage();
    }
});


// =====================================
// VOICE RECORDING
// =====================================

const micButton = document.getElementById("micButton");
const voiceStatus = document.getElementById("voiceStatus");

let mediaRecorder = null;
let audioChunks = [];
let isRecording = false;
let microphoneStream = null;


// =====================================
// SUPPORTED AUDIO FORMAT
// =====================================

function getSupportedAudioType() {

    if (!window.MediaRecorder) {
        return "";
    }

    const types = [
        "audio/webm;codecs=opus",
        "audio/webm",
        "audio/mp4",
        "audio/ogg;codecs=opus",
        "audio/ogg"
    ];

    for (const type of types) {

        if (MediaRecorder.isTypeSupported(type)) {
            return type;
        }
    }

    return "";
}


// =====================================
// MIC BUTTON
// =====================================

micButton.addEventListener("click", async function () {

    if (isRecording) {

        if (mediaRecorder && mediaRecorder.state !== "inactive") {
            mediaRecorder.stop();
        }

        return;
    }

    await startRecording();
});


// =====================================
// START RECORDING
// =====================================

async function startRecording() {

    if (!navigator.mediaDevices ||
        !navigator.mediaDevices.getUserMedia) {

        voiceStatus.textContent =
            "❌ Audio recording is not supported in this browser.";

        return;
    }

    if (!window.MediaRecorder) {

        voiceStatus.textContent =
            "❌ MediaRecorder is not supported in this browser.";

        return;
    }

    try {

        microphoneStream =
            await navigator.mediaDevices.getUserMedia({
                audio: {
                    echoCancellation: true,
                    noiseSuppression: true,
                    autoGainControl: true
                }
            });

        const mimeType = getSupportedAudioType();

        mediaRecorder = mimeType
            ? new MediaRecorder(microphoneStream, {
                mimeType: mimeType
            })
            : new MediaRecorder(microphoneStream);

        audioChunks = [];

        mediaRecorder.ondataavailable = function (event) {

            if (event.data && event.data.size > 0) {
                audioChunks.push(event.data);
            }
        };

        mediaRecorder.onstart = function () {

            isRecording = true;

            micButton.textContent = "⏹️";
            micButton.classList.add("recording");

            voiceStatus.textContent =
                "🎙️ Recording... Speak now. Click the mic again to stop.";
        };

        mediaRecorder.onstop = async function () {

            isRecording = false;

            micButton.textContent = "🎤";
            micButton.classList.remove("recording");

            if (microphoneStream) {

                microphoneStream.getTracks().forEach(track => {
                    track.stop();
                });

                microphoneStream = null;
            }

            if (audioChunks.length === 0) {

                voiceStatus.textContent =
                    "⚠️ No audio recorded. Please try again.";

                return;
            }

            const audioBlob = new Blob(audioChunks, {
                type: mediaRecorder.mimeType || "audio/webm"
            });

            if (!audioBlob.size) {

                voiceStatus.textContent =
                    "⚠️ Empty recording. Please try again.";

                return;
            }

            voiceStatus.textContent =
                "⏳ Transcribing locally with Whisper...";

            await transcribeAudio(audioBlob);
        };

        mediaRecorder.onerror = function (event) {

            console.error("MediaRecorder error:", event.error);

            voiceStatus.textContent =
                "❌ Recording failed. Please try again.";
        };

        mediaRecorder.start();

    } catch (error) {

        console.error("Microphone error:", error);

        voiceStatus.textContent =
            "❌ Microphone access failed. Allow microphone permission in Chrome.";
    }
}


// =====================================
// TRANSCRIBE AUDIO USING LOCAL WHISPER
// =====================================

async function transcribeAudio(audioBlob) {

    try {

        const formData = new FormData();

        let extension = "webm";

        if (audioBlob.type.includes("mp4")) {
            extension = "mp4";
        } else if (audioBlob.type.includes("ogg")) {
            extension = "ogg";
        } else if (audioBlob.type.includes("wav")) {
            extension = "wav";
        }

        formData.append(
            "audio",
            audioBlob,
            "recording." + extension
        );

        const response = await fetch("/transcribe", {
            method: "POST",
            body: formData
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Transcription failed.");
        }

        const transcript = data.transcript;

        if (!transcript || !transcript.trim()) {
            throw new Error("No speech recognized.");
        }

        chatInput.value = transcript.trim();
        chatInput.focus();

        voiceStatus.textContent =
            "✅ Speech converted to text! Review it and press Send.";

    } catch (error) {

        console.error("Transcription error:", error);

        voiceStatus.textContent =
            "❌ " + error.message;
    }
}