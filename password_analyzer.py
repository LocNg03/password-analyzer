from __future__ import annotations

import argparse
import collections
import csv
import math
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# ====== Defaults (edit if you like) ===========================================
DEFAULT_CSV = Path("data.csv")          # relative path; override with positional arg
DEFAULT_GUESSES_PER_SEC = 1e10          # toy offline cracking rate (10 billion guesses/sec)
# ==============================================================================


@dataclass
class PasswordAssessment:
    id: str
    password: str
    length: int
    entropy_bits: float
    score: int          # 0-6: ≤2 Weak, 3-4 Moderate, 5-6 Strong
    category: str
    time_to_crack_seconds: float
    feedback: str


# ---------- Helpers ----------
def _human_time(seconds: float) -> str:
    """Return a human-readable duration for a number of seconds."""
    if not math.isfinite(seconds):
        return "practically forever (>heat death of universe)"
    thresholds = [
        (3.156e7 * 1_000_000, "million years"),
        (3.156e7 * 1_000,     "thousand years"),
        (3.156e7,              "years"),
        (86_400 * 30,          "months"),
        (86_400,               "days"),
        (3_600,                "hours"),
        (60,                   "minutes"),
    ]
    for threshold, label in thresholds:
        if seconds >= threshold:
            return f"{seconds / threshold:.1f} {label}"
    return f"{seconds:.2f} seconds"


# ---------- Core math ----------
def shannon_entropy(password: str) -> float:
    """Total Shannon entropy (bits) for the whole password."""
    if not password:
        return 0.0
    freq = collections.Counter(password)
    n = len(password)
    H_per_symbol = -sum((f / n) * math.log2(f / n) for f in freq.values())
    return H_per_symbol * n  # total bits


# ---------- Scoring ----------
def assess_password(pid: str, pwd: str, guesses_per_sec: float) -> PasswordAssessment:
    # Score breakdown (max 6):
    #   length  : ≥16 chars → +2 | ≥12 chars → +1
    #   variety : ≥3 char categories → +1
    #   entropy : ≥60 bits → +2 | ≥36 bits → +1
    #   crack time: ≥1 000 000 s → +1
    pwd = "" if pwd is None else str(pwd)
    pid = "" if pid is None else str(pid)

    score = 0
    feedback_parts: list[str] = []
    length = len(pwd)

    # Length tiers — use elif so only one message fires
    if length == 0:
        feedback_parts.append("Password is empty.")
    elif length >= 16:
        score += 2
    elif length >= 12:
        score += 1
    elif length < 8:
        feedback_parts.append("Too short (<8 chars) — aim for 12 or more.")
    else:
        feedback_parts.append("Consider using 12+ characters.")

    # Character categories
    lower   = any(c.islower()                          for c in pwd)
    upper   = any(c.isupper()                          for c in pwd)
    digit   = any(c.isdigit()                          for c in pwd)
    special = any(not c.isalnum() and not c.isspace() for c in pwd)
    cat_count = sum([lower, upper, digit, special])

    if cat_count >= 3:
        score += 1
    else:
        missing = [name for name, present in [
            ("lowercase",     lower),
            ("uppercase",     upper),
            ("digits",        digit),
            ("special chars", special),
        ] if not present]
        feedback_parts.append("Add more character types: " + ", ".join(missing) + ".")

    # Entropy & cracking time
    entropy = shannon_entropy(pwd)
    if entropy >= 60:
        score += 2
    elif entropy >= 36:
        score += 1
    else:
        feedback_parts.append("Low entropy — add length and more variety.")

    time_to_crack = (math.pow(2.0, entropy) / guesses_per_sec) if entropy > 0 else 0.0

    if time_to_crack < 1_000:
        feedback_parts.append("Cracks in under 17 minutes offline — very vulnerable.")
    elif time_to_crack < 1_000_000:
        feedback_parts.append("Cracks within ~11 days offline — consider strengthening.")
    else:
        score += 1

    # Category (score 0-6)
    if score <= 2:
        category = "Weak"
    elif score <= 4:
        category = "Moderate"
    else:
        category = "Strong"

    return PasswordAssessment(
        id=pid,
        password=pwd,
        length=length,
        entropy_bits=entropy,
        score=score,
        category=category,
        time_to_crack_seconds=time_to_crack,
        feedback="; ".join(feedback_parts),
    )


def detect_columns(
    fieldnames: list[str],
    id_arg: str | None,
    pwd_arg: str | None,
) -> tuple[str, str]:
    """Auto-detect ID and password column names with sensible fallbacks."""
    lowered = [c.lower() for c in fieldnames]

    if id_arg and id_arg in fieldnames:
        id_col = id_arg
    else:
        id_candidates = ["id", "user_id", "userid", "user", "username", "email"]
        id_col = next(
            (fieldnames[lowered.index(c)] for c in id_candidates if c in lowered),
            fieldnames[0],
        )

    if pwd_arg and pwd_arg in fieldnames:
        pwd_col = pwd_arg
    else:
        pwd_col = next(
            (name for name in fieldnames if "pass" in name.lower()),
            fieldnames[1] if len(fieldnames) >= 2 else fieldnames[0],
        )

    return id_col, pwd_col


def open_in_system(file_path: Path) -> None:
    try:
        startfile = getattr(os, "startfile", None)  # only exists on Windows
        if startfile is not None:
            startfile(str(file_path))
        else:
            opener = "open" if sys.platform == "darwin" else "xdg-open"
            subprocess.run([opener, str(file_path)], check=False)
    except Exception as e:
        print(f"Could not open file automatically: {e}", file=sys.stderr)


# ---------- Streaming pipeline ----------
def process_csv(
    csv_path: Path,
    out_path: Path | None,
    id_column: str | None,
    password_column: str | None,
    guesses_per_sec: float,
    print_details: bool,
) -> Path:
    """Stream the input, write a sidecar assessed CSV, print a summary."""
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV not found: {csv_path}")

    out_path = out_path or csv_path.with_name(csv_path.stem + "_assessed.csv")

    with csv_path.open(newline="", encoding="utf-8") as f_in, \
         out_path.open("w", newline="", encoding="utf-8") as f_out:

        reader = csv.DictReader(f_in)
        if reader.fieldnames is None:
            raise ValueError("Input CSV has no header row.")

        id_col, pwd_col = detect_columns(list(reader.fieldnames), id_column, password_column)
        print(f"Detected columns → ID: '{id_col}' | Password: '{pwd_col}'")

        out_fields = [
            "id", "password", "length", "entropy_bits",
            "score", "category", "time_to_crack_seconds", "feedback",
        ]
        writer = csv.DictWriter(f_out, fieldnames=out_fields)
        writer.writeheader()

        total = weak = moderate = strong = 0
        score_sum = 0.0

        if print_details:
            print("-" * 52)

        for row in reader:
            pid = row.get(id_col, "")
            pwd = row.get(pwd_col, "")
            a = assess_password(pid, pwd, guesses_per_sec)

            writer.writerow({
                "id":                   a.id,
                "password":             a.password,
                "length":               a.length,
                "entropy_bits":         f"{a.entropy_bits:.4f}",
                "score":                a.score,
                "category":             a.category,
                "time_to_crack_seconds": (
                    f"{a.time_to_crack_seconds:.4f}"
                    if math.isfinite(a.time_to_crack_seconds) else "inf"
                ),
                "feedback":             a.feedback,
            })

            if print_details:
                print(f"ID       : {a.id}")
                print(f"Password : {a.password}")
                print(f"Score    : {a.score}/6  ({a.category})")
                print(f"Entropy  : {a.entropy_bits:.2f} bits")
                print(f"Crack est: {_human_time(a.time_to_crack_seconds)}")
                if a.feedback:
                    print("Feedback :")
                    for fb in a.feedback.split("; "):
                        print(f"  • {fb}")
                print("-" * 52)

            total += 1
            score_sum += a.score
            if a.category == "Weak":
                weak += 1
            elif a.category == "Moderate":
                moderate += 1
            else:
                strong += 1

    avg_score = score_sum / total if total else 0.0
    print(f"\n{'=' * 52}")
    print("SUMMARY")
    print(f"{'=' * 52}")
    print(f"Total assessed : {total}")
    print(f"Average score  : {avg_score:.2f} / 6")
    print(f"Strong         : {strong}")
    print(f"Moderate       : {moderate}")
    print(f"Weak           : {weak}")
    print(f"Report written : {out_path}")

    return out_path


# ---------- CLI ----------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Password Strength Analyzer — streaming, O(1) memory"
    )
    p.add_argument("csv_path", type=Path, nargs="?", default=DEFAULT_CSV,
                   help="Path to the CSV file (default: data.csv in cwd)")
    p.add_argument("--id-column",       type=str,  default=None,
                   help="Override the ID column name (auto-detected)")
    p.add_argument("--password-column", type=str,  default=None,
                   help="Override the password column name (auto-detected)")
    p.add_argument("--out",             type=Path, default=None,
                   help="Output CSV path (default: <input>_assessed.csv)")
    p.add_argument("--guesses-per-sec", type=float, default=DEFAULT_GUESSES_PER_SEC,
                   help="Offline guessing rate (default: 1e10)")
    p.add_argument("--no-detail", action="store_true",
                   help="Only show the summary, suppress per-record output")
    p.add_argument("--open", dest="open_file", action="store_true",
                   help="Open the output CSV in the system viewer after analysis")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    try:
        out_path = process_csv(
            csv_path=args.csv_path,
            out_path=args.out,
            id_column=args.id_column,
            password_column=args.password_column,
            guesses_per_sec=args.guesses_per_sec,
            print_details=not args.no_detail,
        )
        if args.open_file:
            open_in_system(out_path)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
