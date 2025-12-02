"""
Extract IOCs using regex patterns.
Functions return sets/lists of found IOCs.
"""
from typing import Dict, List, Set
import regex as re

# Regex patterns
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}\b")
# Basic domain pattern (doesn't validate TLDs strictly)
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
# MD5 (32 hex), SHA1 (40 hex), SHA256 (64 hex)
HASH_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
HASH_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
HASH_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


def extract_ips(text: str) -> List[str]:
    return list(set(IPV4_RE.findall(text)))


def extract_domains(text: str) -> List[str]:
    # To avoid catching parts of URLs or emails incorrectly, simple domain match is used
    domains = set(DOMAIN_RE.findall(text))
    # filter out things that look like hashes or IPv4
    return [d for d in domains if not IPV4_RE.match(d) and not HASH_MD5_RE.match(d)]


def extract_cves(text: str) -> List[str]:
    return list(set([m.upper() for m in CVE_RE.findall(text)]))


def extract_hashes(text: str) -> Dict[str, List[str]]:
    return {
        "md5": list(set(HASH_MD5_RE.findall(text))),
        "sha1": list(set(HASH_SHA1_RE.findall(text))),
        "sha256": list(set(HASH_SHA256_RE.findall(text))),
    }


def extract_all(text: str) -> Dict[str, List[str]]:
    return {
        "ips": extract_ips(text),
        "domains": extract_domains(text),
        "cves": extract_cves(text),
        "hashes": extract_hashes(text),
    }
