from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse
from datetime import datetime, timedelta
import sqlite3, re, os, json

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(__file__), "humanshield.db")

LESSONS = [
    {"title":"Urgency and fear","body":"Scammers create panic with deadlines, threats of account closure, arrest, fines or lost access. Pause and verify independently instead of acting under pressure.","tip":"A real organisation should not require you to panic or bypass its normal process."},
    {"title":"Credential and OTP theft","body":"Passwords, PINs and one-time passwords are authentication secrets. A caller or message asking you to disclose them is a serious warning sign.","tip":"Never share an OTP, password or PIN with another person, even someone claiming to be support staff."},
    {"title":"Impersonation","body":"Attackers pretend to be banks, employers, delivery companies, lecturers, friends or government agencies. They may copy logos and names.","tip":"Contact the person or organisation using a number or website you already know is genuine."},
    {"title":"Payment and prize scams","body":"Unexpected prizes, job offers or investment returns may be used to make victims pay fake processing, activation or withdrawal fees.","tip":"Do not pay to unlock an unexpected prize. Independently research the offer."},
    {"title":"Malicious links","body":"A link can use misspellings, extra subdomains, strange characters or a lookalike domain to imitate a trusted website.","tip":"Do not open an unexpected link. Navigate to the official website or app yourself."},
    {"title":"Social proof and secrecy","body":"Scammers may claim that everyone is participating, that a manager approved the request, or that you must keep it secret.","tip":"Treat unusual confidential requests and pressure to avoid checking with others as warning signs."}
]
QUIZ = [
    {"q":"A message says your account will close in 10 minutes unless you send your OTP. What is the safest response?","choices":["Send the OTP quickly","Do not share it; contact the bank through its official channel","Forward the OTP to a friend"],"answer":1,"why":"An OTP is an authentication secret. Verify the alert through a trusted channel."},
    {"q":"You receive an unexpected prize message asking for a processing fee. What should you do?","choices":["Pay the fee","Share your BVN to confirm","Treat it as suspicious and verify the offer independently"],"answer":2,"why":"Unexpected rewards combined with payment requests are a common scam pattern."},
    {"q":"A colleague messages from a new number asking you to urgently buy gift cards. What is best?","choices":["Call their known number to verify","Buy them immediately","Ask the new number for their password"],"answer":0,"why":"Verify unusual requests through a previously trusted communication channel."},
    {"q":"A message has no obvious warning signs. Does that prove it is safe?","choices":["Yes, always","No; a low score is not proof of legitimacy","Only if it has a logo"],"answer":1,"why":"Automated screening can miss sophisticated attacks. Verify unexpected requests."}
]

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            score INTEGER NOT NULL,
            level TEXT NOT NULL,
            indicators TEXT NOT NULL,
            input_type TEXT NOT NULL
        )""")

def add_indicator(items, label, points):
    items.append({"label": label, "points": points})

def analyse_text(text):
    indicators = []
    checks = [
        (r"\b(urgent|immediately|right now|act now|within \d+\s*(minutes?|hours?)|final warning|last chance)\b", "Pressure or urgency language", 16),
        (r"\b(otp|one[- ]time password|verification code|password|passcode|pin)\b", "Authentication secret mentioned or requested", 25),
        (r"\b(bvn|nin|cvv|card number|account number|date of birth)\b", "Sensitive identity or financial information mentioned", 16),
        (r"\b(blocked|suspended|terminated|arrest|fine|penalty|account will be closed)\b", "Threat or fear-based language", 12),
        (r"\b(won|winner|prize|giveaway|free money|claim reward|congratulations)\b", "Unexpected prize or reward bait", 13),
        (r"\b(click|tap here|claim now|verify here|login here|open this link)\b", "Prompt to click, claim or verify", 10),
        (r"\b(send money|processing fee|transfer|payment required|activation fee|gift card)\b", "Payment or transfer request", 18),
        (r"\b(secret|keep this confidential|don't tell anyone|do not tell anyone)\b", "Secrecy or isolation language", 12),
        (r"\b(account department|security team|bank officer|support agent|police|customs|immigration)\b", "Authority or support-role impersonation language", 7),
        (r"\b(remote access|install this app|screen sharing|anydesk|teamviewer)\b", "Remote-access or screen-sharing request", 16),
    ]
    for pattern, label, points in checks:
        if re.search(pattern, text, re.I):
            add_indicator(indicators, label, points)

    urls = re.findall(r"(?i)\b(?:https?://|www\.)[^\s<>()]+", text)
    for raw in urls:
        url = raw.rstrip(".,!?;:)]}")
        indicators.extend(analyse_url(url)["indicators"])

    score = min(100, sum(x["points"] for x in indicators))
    level = "HIGH" if score >= 55 else "CAUTION" if score >= 25 else "LOW"
    if not indicators:
        explanation = "No configured warning patterns were detected. This does not prove the message is genuine."
    elif level == "HIGH":
        explanation = "Several strong social-engineering warning signs were found. Do not act on the request until independently verified."
    elif level == "CAUTION":
        explanation = "Some warning signs were found. Slow down and verify the sender and request independently."
    else:
        explanation = "A small number of warning signs were found. Remain cautious with unexpected requests."
    return {"score": score, "level": level, "indicators": indicators, "explanation": explanation, "url_count": len(urls)}

def analyse_url(raw_url):
    indicators = []
    candidate = raw_url.strip()
    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        if not host:
            return {"indicators": []}
        if parsed.scheme == "http":
            add_indicator(indicators, "Link does not use HTTPS encryption", 5)
        if parsed.username or parsed.password:
            add_indicator(indicators, "URL contains user-information before the host", 20)
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            add_indicator(indicators, "URL uses a raw IP address instead of a normal domain", 20)
        if "xn--" in host:
            add_indicator(indicators, "Domain contains punycode, which can represent lookalike characters", 15)
        if host.count(".") >= 4:
            add_indicator(indicators, "URL has an unusually deep subdomain structure", 8)
        if len(host) > 45:
            add_indicator(indicators, "Domain name is unusually long", 6)
        if any(x in host for x in ["bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy"]):
            add_indicator(indicators, "URL uses a link-shortening service that hides the final destination", 10)
        if any(x in host for x in ["secure-login", "account-verify", "wallet-connect", "bank-update", "claim-prize"]):
            add_indicator(indicators, "Domain contains wording commonly used in deceptive login or reward links", 12)
        if host.count("-") >= 3:
            add_indicator(indicators, "Domain contains multiple hyphens", 5)
    except Exception:
        add_indicator(indicators, "URL could not be parsed normally", 8)
    return {"indicators": indicators}

def recommendation(level):
    if level == "HIGH":
        return ["Do not click links, reply, pay or share codes or personal information.",
                "Contact the organisation using its official app, website typed manually, or a known phone number.",
                "If you already shared credentials, change them through the official service and contact the provider immediately."]
    if level == "CAUTION":
        return ["Pause before responding or following the link.",
                "Verify the sender through a separate, trusted channel.",
                "Do not disclose passwords, PINs, OTPs, BVN or NIN details."]
    return ["No strong configured warning pattern was found, but this is not a safety guarantee.",
            "Be careful with unexpected requests, attachments and links.",
            "Verify financial or account-related instructions independently."]

@app.route("/")
def home():
    return render_template("index.html", lessons=LESSONS)

@app.route("/api/analyse", methods=["POST"])
def api_analyse():
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", ""))[:10000].strip()
    if not message:
        return jsonify({"error":"Enter a message or URL to analyse."}), 400
    result = analyse_text(message)
    result["recommendations"] = recommendation(result["level"])
    # Privacy by design: the original message is not saved.
    with db() as con:
        con.execute("INSERT INTO scans(created_at,score,level,indicators,input_type) VALUES(?,?,?,?,?)",
                    (datetime.utcnow().isoformat(timespec="seconds")+"Z", result["score"], result["level"],
                     json.dumps([x["label"] for x in result["indicators"]]), "URL" if re.search(r"https?://|www\.", message, re.I) else "MESSAGE"))
    return jsonify(result)

@app.route("/api/dashboard")
def api_dashboard():
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        high = con.execute("SELECT COUNT(*) FROM scans WHERE level='HIGH'").fetchone()[0]
        caution = con.execute("SELECT COUNT(*) FROM scans WHERE level='CAUTION'").fetchone()[0]
        low = con.execute("SELECT COUNT(*) FROM scans WHERE level='LOW'").fetchone()[0]
        recent = con.execute("SELECT created_at,score,level,input_type FROM scans ORDER BY id DESC LIMIT 8").fetchall()
    return jsonify({"total":total,"high":high,"caution":caution,"low":low,"recent":[dict(x) for x in recent]})

@app.route("/api/quiz", methods=["GET"])
def api_quiz():
    return jsonify([{"q":x["q"],"choices":x["choices"]} for x in QUIZ])

@app.route("/api/quiz", methods=["POST"])
def api_quiz_submit():
    data = request.get_json(silent=True) or {}
    answers = data.get("answers", [])
    score = sum(1 for i, ans in enumerate(answers[:len(QUIZ)]) if isinstance(ans, int) and ans == QUIZ[i]["answer"])
    feedback = [{"question":x["q"],"correct":x["answer"],"explanation":x["why"]} for x in QUIZ]
    return jsonify({"score":score,"total":len(QUIZ),"feedback":feedback})

@app.route("/health")
def health():
    return jsonify({"status":"ok","app":"HumanShield"})

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
