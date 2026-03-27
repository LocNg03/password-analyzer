# Password Strength Analyzer

Built for the **2025 Troy University Hackathon**.

Analyzes passwords from a CSV file using Shannon entropy and scoring heuristics. Streams input row-by-row (O(1) memory) and writes a detailed assessment report.

## Features
- Shannon entropy calculation
- Scores passwords 0–6 (Weak / Moderate / Strong)
- Estimates offline crack time (configurable guesses/sec)
- Auto-detects ID and password columns
- Outputs assessed CSV with per-record feedback

## Usage
```bash
python password_analyzer.py data.csv
python password_analyzer.py data.csv --no-detail
python password_analyzer.py data.csv --guesses-per-sec 1e12 --open
```

## CSV Format
The input CSV needs at least two columns — one for user ID and one for password. Column names are auto-detected, or you can override:
```bash
python password_analyzer.py users.csv --id-column username --password-column pwd
```

## Sample Output
```
Detected columns → ID: 'user_id' | Password: 'password'
====================================================
SUMMARY
====================================================
Total assessed : 100
Average score  : 3.42 / 6
Strong         : 28
Moderate       : 41
Weak           : 31
Report written : data_assessed.csv
```

## Tech
- Python 3.10+ (dataclasses, argparse, csv)
- No external dependencies
