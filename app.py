import os
import re
import ipaddress
import base64
import joblib

from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

from google import genai
from google.genai import types


# ==========================================
# APPLICATION SETUP
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024


# ==========================================
# LOAD MACHINE LEARNING MODEL
# ==========================================

MODEL_PATH = BASE_DIR / "model" / "scam_model.pkl"

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Machine learning model not found: {MODEL_PATH}"
    )

model = joblib.load(MODEL_PATH)


# ==========================================
# GEMINI AI SETUP
# ==========================================

api_key = os.getenv("GEMINI_API_KEY")

gemini_client = (
    genai.Client(api_key=api_key)
    if api_key else None
)

GEMINI_MODEL = os.getenv(
    "GEMINI_MODEL",
    "gemini-2.5-flash"
)


# ==========================================
# SCAM CATEGORY IDENTIFICATION
# ==========================================

def identify_category(message):

    text = message.lower()

    categories = {

        "Banking Scam": [
            "bank",
            "account blocked",
            "account suspended",
            "otp",
            "credit card",
            "debit card",
            "verify your account",
            "kyc",
            "bank account"
        ],

        "Lottery Scam": [
            "lottery",
            "won a prize",
            "winner",
            "claim your prize",
            "jackpot",
            "lucky draw",
            "congratulations"
        ],

        "Job Scam": [
            "job offer",
            "work from home",
            "part time job",
            "earn money",
            "registration fee",
            "hiring"
        ],

        "Investment Scam": [
            "investment",
            "double your money",
            "guaranteed returns",
            "trading profit",
            "crypto profit",
            "high returns"
        ],

        "Phishing Scam": [
            "click here",
            "clicking this link",
            "login now",
            "verify now",
            "password",
            "update your account",
            "suspicious link"
        ]
    }

    for category, keywords in categories.items():

        if any(word in text for word in keywords):
            return category

    return "General Spam / Suspicious"


# ==========================================
# RULE-BASED SCAM DETECTION
# ==========================================

def rule_based_detection(message):

    text = message.lower()

    suspicious_phrases = [

        "account will be blocked",
        "account blocked",
        "account will be suspended",
        "account suspended",

        "update your kyc",
        "verify your kyc",
        "complete your kyc",

        "clicking this link",
        "click here to verify",
        "click the link",

        "share your otp",
        "send your otp",
        "provide your otp",

        "bank account blocked",
        "bank account suspended",

        "claim your prize",
        "won a prize",
        "pay processing fee",

        "registration fee",
        "guaranteed returns",
        "double your money",

        "urgent account verification",
        "verify your bank account"
    ]

    return any(
        phrase in text
        for phrase in suspicious_phrases
    )


# ==========================================
# MACHINE LEARNING PREDICTION
# ==========================================

def is_spam_prediction(prediction):

    value = str(prediction).strip().lower()

    if value in ["spam", "scam", "fraud", "1", "true"]:
        return True

    if value in ["ham", "not spam", "0", "false"]:
        return False

    try:
        return float(value) == 1.0

    except (ValueError, TypeError):
        return False


# ==========================================
# BUILT-IN CHATBOT FALLBACK
# ==========================================

def fallback_answer(question):

    text = question.lower()

    if any(word in text for word in [
        "hello", "hi", "hey", "how are you"
    ]):

        return (
            "Hello! I am ScamShield AI. "
            "I can help you identify online scams, "
            "fake messages and suspicious links. "
            "What would you like to know?"
        )

    if "otp" in text:

        return (
            "Never share your OTP with anyone, "
            "even if they claim to be a bank employee.\n\n"
            "If you have shared your OTP, contact your bank "
            "immediately and secure your account."
        )

    if any(word in text for word in [
        "bank", "banking", "fake bank", "kyc"
    ]):

        return (
            "Be careful of fake banking messages.\n\n"
            "1. Never share your OTP, PIN or password.\n"
            "2. Avoid clicking unknown banking links.\n"
            "3. Never share confidential banking information.\n"
            "4. Verify messages through your bank's official app.\n"
            "5. Contact your bank using its official number."
        )

    if any(word in text for word in [
        "phishing", "link", "url", "website"
    ]):

        return (
            "Phishing is a scam where criminals use fake "
            "websites or messages to steal personal information.\n\n"
            "Safety tips:\n"
            "1. Avoid unknown links.\n"
            "2. Check website domains carefully.\n"
            "3. Never enter passwords on suspicious websites.\n"
            "4. Use official websites and applications."
        )

    if any(word in text for word in [
        "lottery", "prize", "winner"
    ]):

        return (
            "Be careful of unexpected lottery or prize messages.\n\n"
            "Scammers may ask you to pay a fee to claim "
            "a fake prize. Never send money or personal "
            "details to claim an unexpected prize."
        )

    if any(word in text for word in [
        "job", "work from home", "hiring"
    ]):

        return (
            "Fake job scams may promise easy money and ask "
            "for registration fees.\n\n"
            "Verify the company through its official website. "
            "Do not pay money to unknown recruiters."
        )

    if any(word in text for word in [
        "investment", "trading", "crypto"
    ]):

        return (
            "Be cautious of investment offers promising "
            "guaranteed or unusually high returns.\n\n"
            "Verify the company and never transfer money "
            "based only on social-media messages."
        )

    if any(word in text for word in [
        "scammed",
        "cheated",
        "lost money",
        "fraud"
    ]):

        return (
            "I am sorry this happened to you.\n\n"
            "If you have lost money in an online scam:\n\n"
            "1. Contact your bank immediately.\n"
            "2. In India, call cybercrime helpline 1930 promptly.\n"
            "3. Report the incident at https://cybercrime.gov.in\n"
            "4. Save transaction IDs and screenshots.\n"
            "5. Change passwords if your account was exposed."
        )

    if any(word in text for word in [
        "upi", "qr code", "payment"
    ]):

        return (
            "Never enter your UPI PIN to receive money.\n\n"
            "Be careful with unknown payment requests and "
            "QR codes. Verify the recipient and amount "
            "before approving a payment."
        )

    return (
        "I can help you understand online scams and stay safe.\n\n"
        "Ask me about banking fraud, OTP scams, phishing links, "
        "fake job offers, lottery scams or investment fraud."
    )


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return render_template("index.html")


# ==========================================
# SMS SCAM DETECTOR
# ==========================================

@app.route("/detect", methods=["POST"])
def detect():

    data = request.get_json(silent=True) or {}

    message = data.get("message", "")

    if not isinstance(message, str) or not message.strip():

        return jsonify({
            "error": "Please enter a message."
        }), 400

    message = message.strip()

    try:

        # Machine learning prediction
        prediction = model.predict([message])[0]

        ml_spam = is_spam_prediction(prediction)

        # Rule-based prediction
        rule_spam = rule_based_detection(message)

        # Combine both detection methods
        if rule_spam or ml_spam:

            return jsonify({

                "result": "Potential Spam Detected",

                "status": "spam",

                "category": identify_category(message),

                "detection_method": (
                    "Rule-based and Machine Learning"
                    if rule_spam and ml_spam
                    else "Rule-based Detection"
                    if rule_spam
                    else "Machine Learning"
                )

            })

        return jsonify({

            "result": "No Spam Detected",

            "status": "ham",

            "category": "No spam category identified",

            "detection_method": "Machine Learning"

        })

    except Exception:

        app.logger.exception("SMS detection failed")

        return jsonify({
            "error": "SMS detection failed."
        }), 500


# ==========================================
# URL SCANNER
# ==========================================

@app.route("/scan-url", methods=["POST"])
def scan_url():

    data = request.get_json(silent=True) or {}

    url = data.get("url", "")

    if not isinstance(url, str) or not url.strip():

        return jsonify({
            "error": "Please enter a URL."
        }), 400

    url = url.strip()

    if len(url) > 2048:

        return jsonify({
            "error": "URL is too long."
        }), 400

    if "://" not in url:

        url = "https://" + url

    try:

        parsed = urlparse(url)

        hostname = parsed.hostname

        if parsed.scheme not in ["http", "https"] or not hostname:

            raise ValueError("Invalid URL")

        parsed.port

    except ValueError:

        return jsonify({
            "error": "Please enter a valid URL."
        }), 400

    warnings = []

    if parsed.scheme != "https":

        warnings.append(
            "The website does not use HTTPS."
        )

    if "@" in parsed.netloc:

        warnings.append(
            "The URL contains an unusual @ symbol."
        )

    try:

        ipaddress.ip_address(hostname)

        warnings.append(
            "The URL uses an IP address instead of a domain name."
        )

    except ValueError:
        pass

    if "xn--" in hostname.lower():

        warnings.append(
            "The domain contains encoded characters."
        )

    shortened_domains = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd"
    ]

    if hostname.lower() in shortened_domains:

        warnings.append(
            "This is a shortened URL. Its final destination is hidden."
        )

    suspicious_words = [
        "login",
        "verify",
        "bank",
        "free",
        "prize",
        "claim",
        "secure",
        "account"
    ]

    if any(word in url.lower() for word in suspicious_words):

        warnings.append(
            "The URL contains words commonly used in suspicious links."
        )

    status = (
        "Suspicious Indicators Found"
        if warnings
        else "No Obvious Warning Signs"
    )

    return jsonify({

        "status": status,

        "domain": hostname,

        "warnings": warnings,

        "note": (
            "This is a basic URL check. "
            "A clean result does not guarantee that a website is safe."
        )

    })


# ==========================================
# AUDIO TRANSCRIPTION USING GEMINI
# ==========================================

@app.route("/transcribe", methods=["POST"])
def transcribe_audio():

    if gemini_client is None:

        return jsonify({
            "error": "Gemini API key is not configured."
        }), 500

    data = request.get_json(silent=True) or {}

    audio_base64 = data.get("audio", "")

    mime_type = data.get(
        "mimeType",
        "audio/webm"
    )

    if not isinstance(audio_base64, str) or not audio_base64:

        return jsonify({
            "error": "No audio received."
        }), 400

    allowed_audio_types = [
        "audio/webm",
        "audio/mp4",
        "audio/ogg",
        "audio/wav"
    ]

    if mime_type not in allowed_audio_types:

        return jsonify({
            "error": "Unsupported audio format."
        }), 400

    try:

        audio_bytes = base64.b64decode(
            audio_base64,
            validate=True
        )

        if not audio_bytes:

            return jsonify({
                "error": "Audio recording is empty."
            }), 400

        response = gemini_client.models.generate_content(

            model=GEMINI_MODEL,

            contents=[
                (
                    "Transcribe the speech in this audio accurately. "
                    "Return only the words spoken by the user. "
                    "Do not answer the question or add explanations."
                ),

                types.Part.from_bytes(
                    data=audio_bytes,
                    mime_type=mime_type
                )
            ]
        )

        transcript = response.text

        if not transcript or not transcript.strip():

            return jsonify({
                "error": "No speech could be recognized."
            }), 500

        return jsonify({

            "text": transcript.strip()

        })

    except Exception:

        app.logger.exception(
            "Audio transcription failed"
        )

        return jsonify({
            "error": "Audio transcription failed. Check API configuration and connection."
        }), 500


# ==========================================
# GEMINI AI CHATBOT
# ==========================================

@app.route("/chat", methods=["POST"])
def chat():

    data = request.get_json(silent=True) or {}

    messages = data.get("messages", [])

    if not isinstance(messages, list) or not messages:

        return jsonify({
            "error": "Please enter a question."
        }), 400

    if len(messages) > 10:

        return jsonify({
            "error": "Please send no more than 10 messages."
        }), 400

    if not isinstance(messages[-1], dict):

        return jsonify({
            "error": "Invalid message format."
        }), 400

    last_message = messages[-1]

    if last_message.get("role") != "user":

        return jsonify({
            "error": "Please enter a valid question."
        }), 400

    last_question = last_message.get("content", "")

    if not isinstance(last_question, str) or not last_question.strip():

        return jsonify({
            "error": "Please enter a question."
        }), 400

    conversation = []

    for item in messages:

        if not isinstance(item, dict):
            continue

        role = item.get("role")

        content = item.get("content", "")

        if role not in ["user", "assistant"]:
            continue

        if not isinstance(content, str):
            continue

        content = content.strip()

        if content:

            speaker = (
                "User"
                if role == "user"
                else "ScamShield"
            )

            conversation.append(
                f"{speaker}: {content[:2000]}"
            )

    prompt = """
You are ScamShield, an online scam awareness
and cybersecurity assistant.

Answer in simple English.

Your responsibilities:

1. Explain banking and OTP scams.
2. Explain phishing and suspicious links.
3. Explain lottery and fake prize scams.
4. Explain job and investment scams.
5. Explain online shopping fraud.
6. Give practical cybersecurity safety tips.
7. Never ask users to reveal passwords, OTPs,
   PINs or card details.
8. Never claim a website is definitely safe
   without verification.
9. If someone has lost money in India,
   advise contacting their bank and calling
   cybercrime helpline 1930 promptly.

Keep answers clear, friendly and concise.

Conversation:

""" + "\n".join(conversation) + "\nScamShield:"

    # Gemini AI response

    if gemini_client is not None:

        try:

            response = gemini_client.models.generate_content(

                model=GEMINI_MODEL,

                contents=prompt

            )

            answer = response.text

            if answer and answer.strip():

                return jsonify({

                    "reply": answer.strip(),

                    "source": "gemini"

                })

        except Exception:

            app.logger.exception(
                "Gemini chatbot request failed"
            )

    # Built-in fallback response

    answer = fallback_answer(last_question)

    return jsonify({

        "reply": answer,

        "source": "built-in_fallback"

    })


# ==========================================
# ERROR HANDLERS
# ==========================================

@app.errorhandler(413)
def file_too_large(error):

    return jsonify({
        "error": "Uploaded request is too large."
    }), 413


@app.errorhandler(404)
def page_not_found(error):

    return jsonify({
        "error": "Requested page or API endpoint was not found."
    }), 404


@app.errorhandler(500)
def internal_server_error(error):

    return jsonify({
        "error": "An internal server error occurred."
    }), 500


# ==========================================
# START APPLICATION
# ==========================================

if __name__ == "__main__":

    print("===================================")
    print("   SCAMSHIELD APPLICATION STARTED  ")
    print("===================================")

    print("Open your browser:")
    print("http://127.0.0.1:5000")

    print("Gemini configured:", gemini_client is not None)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )