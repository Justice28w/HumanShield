# HumanShield Advanced — Social Engineering Defence MVP

HumanShield combines three project components:
1. **Detection:** explainable screening of text and URLs for common social-engineering indicators.
2. **Prevention:** actionable guidance based on the estimated warning level.
3. **Education:** short lessons and an interactive awareness quiz.

## Run locally
You need Python 3.10 or newer.

### Windows
1. Extract the ZIP.
2. Open the `HumanShield_Advanced` folder.
3. In the folder address bar, type `cmd` and press Enter.
4. Run:
   ```bash
   py -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   py app.py
   ```
5. Open `http://127.0.0.1:5000` in your browser.

### Android (Termux)
Install Python in Termux, move/extract this folder into Termux-accessible storage, then:
```bash
pkg update
pkg install python
cd HumanShield_Advanced
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` in your phone browser.

Stop the server with Ctrl+C.

## How to merge with the first prototype
This advanced package is a complete replacement for the original one-file demo, not a patch to paste into it. Keep a backup of the original folder. Extract this package into a new folder and run it as described above. The new `templates/index.html` and `static/` files form the interface; `app.py` is the backend. Do not paste the Python into the HTML file.

If you want to preserve the original prototype, copy its sample wording or design ideas into the new app, but use the advanced folder as the main project.

## Architecture
- `app.py`: Flask server, detection rules, SQLite logging, dashboard and quiz API.
- `templates/index.html`: dashboard layout.
- `static/style.css`: styling and responsive layout.
- `static/app.js`: browser interactions, scan rendering, lesson display and quiz.
- `humanshield.db`: created automatically when the app runs.

## Privacy and limitations
The original message text is not written to the database. Only the timestamp, score, risk label, indicator labels and input type are recorded for the dashboard. Do not paste real private messages or sensitive identifiers into a demo.

This is a transparent rule-based prototype, not a trained machine-learning model or a commercial threat-intelligence service. It does not visit or detonate URLs, query reputation databases, or guarantee that a message is safe. HTTPS alone does not mean a website is trustworthy. The score is an educational warning indicator, not a probability of fraud.

## Suggested project evaluation
Use fictional test messages and a consent-based questionnaire. Measure whether participants identify warning signs before and after using the education module. Do not collect passwords, OTPs, BVNs, NINs or private conversations.
