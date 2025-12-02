"""
Configuration and constants for the threat-intel-nlp project.
Keep simple lists and regex patterns here for reuse.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / "data" / "sample_reports.csv"
OUTPUT_FILE = ROOT / "extracted_results.json"

# Small lists of malware names and TTPs to seed spaCy's EntityRuler.
MALWARE_NAMES = [
    "EvilGopher",
    "LockCrypt",
    "LockCrypt RAT",
    "Locky",
    "BankShark",
    "Mirai-like",
    "Mirai",
]

TTP_KEYWORDS = [
    "code signing abuse",
    "supply-chain attack",
    "supply chain attack",
    "phishing",
    "phishing campaign",
    "C2",
    "command and control",
    "ransomware",
    "malicious package",
    "botnet",
]

# Additional configuration
SPACY_MODEL = "en_core_web_sm"
