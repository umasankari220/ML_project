"""
Text preprocessing utilities.
- Deobfuscate common patterns like "[.]" -> "."
- Normalize whitespace and remove excessive punctuation where appropriate.
"""
import re
from typing import List


def clean_text(text: str) -> str:
    """Clean and normalize threat report text.

    Steps:
    - Replace common obfuscations (e.g., "[.]" -> ".")
    - Remove newlines and extra whitespace
    - Normalize multiple dots
    """
    if not isinstance(text, str):
        return ""
    # Replace obfuscated dot patterns like [.] or (.) with a real dot
    text = re.sub(r"\[\.]|\(\.\)", ".", text)
    # Normalize common obfuscated URL schemes: hxxp/hxxps -> http/https
    # and remove spaces inside obfuscated domains like example[.]com
    text = re.sub(r"hxxps?:", lambda m: m.group(0).replace('hxxps', 'https').replace('hxxp', 'http'), text, flags=re.IGNORECASE)
    text = re.sub(r"hxxp[s]?://", lambda m: m.group(0).lower().replace('hxxps', 'https').replace('hxxp', 'http'), text, flags=re.IGNORECASE)
    # Normalize 'hxxp' variant without ://
    text = re.sub(r"\bhxxp\b", "http", text, flags=re.IGNORECASE)
    text = re.sub(r"\bhxxps\b", "https", text, flags=re.IGNORECASE)
    # Replace multiple newlines and tabs with single space
    text = text.replace("\n", " ").replace("\r", " ").replace("\t", " ")
    # Collapse multiple spaces
    text = re.sub(r"\s+", " ", text).strip()
    # Normalize repeated dots (e.g., .... -> .)
    text = re.sub(r"\.{2,}", ".", text)
    # Remove spaces inside obfuscated domains like 'example[.]com' handled earlier,
    # also replace any remaining '[.]' occurrences
    text = text.replace('[.]', '.')
    return text


def batch_clean(records: List[dict], field: str = "report_text") -> List[dict]:
    """Apply clean_text to a list of records in place and return them."""
    for r in records:
        r[field] = clean_text(r.get(field, ""))
    return records
