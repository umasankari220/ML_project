"""
Simple script to view the extracted IOCs in a readable format.
Run with: python view_results.py
"""
import json
from pathlib import Path

def print_results():
    # Load the JSON file
    results_file = Path(__file__).parent / "extracted_results.json"
    with open(results_file, "r", encoding="utf-8") as f:
        results = json.load(f)
    
    print(f"\n{'='*80}\nThreat Intelligence Extraction Results\n{'='*80}")
    
    for report in results:
        print(f"\nReport {report['id']}: {report['title']}")
        print(f"{'-'*80}")
        print(f"Text snippet: {report['text_snippet'][:200]}...")
        
        # Print IOCs
        iocs = report['iocs']
        print("\nExtracted IOCs:")
        if iocs['ips']:
            print(f"  IP Addresses: {', '.join(iocs['ips'])}")
        if iocs['domains']:
            print(f"  Domains: {', '.join(iocs['domains'])}")
        if iocs['cves']:
            print(f"  CVEs: {', '.join(iocs['cves'])}")
        if any(iocs['hashes'].values()):
            print("  Hashes:")
            for hash_type, hashes in iocs['hashes'].items():
                if hashes:
                    print(f"    {hash_type.upper()}: {', '.join(hashes)}")
        
        # Print entities (Malware names and TTPs)
        if report['entities']:
            malware = [e['text'] for e in report['entities'] if e['label'] == 'MALWARE']
            ttps = [e['text'] for e in report['entities'] if e['label'] == 'TTP']
            
            if malware:
                print("\nMalware Detected:")
                print(f"  {', '.join(malware)}")
            if ttps:
                print("\nTactics, Techniques & Procedures (TTPs):")
                print(f"  {', '.join(ttps)}")
        print(f"\n{'='*80}")

if __name__ == "__main__":
    print_results()