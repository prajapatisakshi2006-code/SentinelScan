# Architecture and safety

Streamlit owns the interface and uses the scanner, persistence and reporting modules directly. `sentinel/scanner.py` validates a hostname, resolves it once, rejects any mixed or non-public address result, and pins HTTP, TLS and TCP probes to a validated IP. HTTPS uses the submitted hostname for SNI and certificate hostname checks. Redirects are recorded but never followed. The checks send a single HTTP GET and simple TCP handshakes only.

SQLite stores one JSON snapshot per assessment. `source` separates live assessments from seeded demo examples. The report writer creates a small PDF using only the Python standard library.

This tool is intentionally a limited posture assessment. Scores summarize implemented checks and are not a statement that an asset is secure.
