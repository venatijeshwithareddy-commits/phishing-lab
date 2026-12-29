# Look Twice: Phishing Awareness and Detection Platform

## Run (Python 3.9+)
    python -m venv venv
    source venv/bin/activate        # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000

## Structure
- app.py: Flask API, quiz grading, SQLite scores
- analyzer.py: URL and email heuristics
- templates/, static/: frontend

## API
GET/POST /api/quiz, GET /api/scores, POST /api/url, POST /api/email

## Security choices
Submitted URLs are never fetched (avoids SSRF and malware exposure). Quiz answers are
graded on the server. SQL is parameterised. Output uses textContent. CSP is set.

## Limits
Rule-based scores are teaching aids and will miss some attacks and flag some safe links.
Scores are tied to a browser session; set SECRET_KEY to keep it across restarts.
Before public hosting, add login, rate limiting and a production server.
