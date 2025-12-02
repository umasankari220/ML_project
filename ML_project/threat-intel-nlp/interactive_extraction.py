"""
Interactive Threat Intelligence Extraction Tool
Allows real-time input and extraction during presentations.
Run with: python interactive_extraction.py
"""
import json
from pathlib import Path
from src.preprocess import clean_text
from src.regex_ioc_extractor import extract_all
from src.spacy_predict import extract_entities, reset_nlp
from src.config import OUTPUT_FILE

# Import the HTML generator so we can refresh the report after adding samples
from html_report_generator import generate_html_report

# Force reload of spaCy model at startup so interactive mode uses the latest config
reset_nlp()


def display_banner():
    print("\n" + "="*80)
    print("🔍 INTERACTIVE THREAT INTELLIGENCE EXTRACTION TOOL")
    print("="*80)
    print("\nInstructions:")
    print("  1. Paste or type a threat report")
    print("  2. Press Enter twice to submit")
    print("  3. View extracted IOCs and entities")
    print("  4. Type 'exit' to quit\n")
    print("="*80 + "\n")


def get_multiline_input(prompt="Enter threat report text (press Enter twice to submit):\n"):
    """Get multiline input from user."""
    lines = []
    print(prompt)
    while True:
        try:
            line = input()
        except EOFError:
            # End input on EOF (Ctrl+Z / paste end)
            break

        # If the user enters a blank line and we already have some non-empty
        # content, treat that as the end of input. This is more reliable
        # than requiring two blank lines.
        if line == "":
            if any(l.strip() for l in lines):
                break
            else:
                # ignore leading blank lines
                continue

        lines.append(line)
    return "\n".join(lines)


def display_results(text, iocs, entities, report_num):
    """Display extraction results in a formatted way."""
    print("\n" + "="*80)
    print(f"📊 EXTRACTION RESULTS - Report #{report_num}")
    print("="*80)
    
    # Original text
    print("\n📝 Original Text:")
    print("-" * 80)
    print(text[:300] + ("..." if len(text) > 300 else ""))
    
    # Cleaned text
    cleaned = clean_text(text)
    print("\n✨ Cleaned Text:")
    print("-" * 80)
    print(cleaned[:300] + ("..." if len(cleaned) > 300 else ""))
    
    # IOCs
    print("\n🎯 EXTRACTED IOCs (Indicators of Compromise):")
    print("-" * 80)
    
    if iocs['ips']:
        print("  🌐 IP Addresses:")
        for ip in iocs['ips']:
            print(f"     • {ip}")
    else:
        print("  🌐 IP Addresses: None found")
    
    if iocs['domains']:
        print("\n  🔗 Domains:")
        for domain in iocs['domains']:
            print(f"     • {domain}")
    else:
        print("\n  🔗 Domains: None found")
    
    if iocs['cves']:
        print("\n  ⚠️  CVEs:")
        for cve in iocs['cves']:
            print(f"     • {cve}")
    else:
        print("\n  ⚠️  CVEs: None found")
    
    if any(iocs['hashes'].values()):
        print("\n  🔐 File Hashes:")
        for hash_type, hashes in iocs['hashes'].items():
            if hashes:
                print(f"     {hash_type.upper()}:")
                for h in hashes:
                    print(f"       • {h}")
    else:
        print("\n  🔐 File Hashes: None found")
    
    # Entities
    if entities:
        print("\n🚨 DETECTED ENTITIES (using spaCy NER):")
        print("-" * 80)
        
        malware = [e for e in entities if e['label'] == 'MALWARE']
        ttps = [e for e in entities if e['label'] == 'TTP']
        
        if malware:
            print("  🦠 Malware Detected:")
            for m in malware:
                print(f"     • {m['text']}")
        
        if ttps:
            print("\n  🎯 TTPs (Tactics, Techniques & Procedures):")
            for t in ttps:
                print(f"     • {t['text']}")
        
        if not malware and not ttps:
            print("  ℹ️  No custom entities detected (malware/TTPs)")
    else:
        print("\n🚨 DETECTED ENTITIES: None found")
    
    # Summary
    print("\n📈 SUMMARY:")
    print("-" * 80)
    total_iocs = (len(iocs['ips']) + len(iocs['domains']) + 
                  len(iocs['cves']) + sum(len(h) for h in iocs['hashes'].values()))
    total_entities = len(entities)
    print(f"  Total IOCs extracted: {total_iocs}")
    print(f"  Total entities detected: {total_entities}")
    print("="*80 + "\n")


def save_result_and_refresh(rec: dict):
    """Append a single result record to the extracted_results.json and regenerate HTML."""
    out_path = Path(OUTPUT_FILE)
    try:
        if out_path.exists():
            with open(out_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        else:
            data = []
    except Exception:
        data = []

    data.append(rec)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

    # Regenerate HTML report (this function will also attempt to open it)
    try:
        generate_html_report()
    except Exception as e:
        print(f"⚠️  Could not regenerate HTML report: {e}")


def interactive_mode():
    """Main interactive extraction loop."""
    display_banner()
    report_num = 1
    
    while True:
        try:
            # Get user input
            print(f"\n[Report #{report_num}] Enter your threat report text:")
            print("(Paste the report and press Enter twice when done)")
            print("-" * 80)
            
            text = get_multiline_input()
            
            # Check for exit
            if text.lower().strip() == "exit":
                print("\nThank you for using Interactive Threat Intelligence Extraction Tool!")
                print("Goodbye! 👋\n")
                break
            
            # Skip if empty
            if not text.strip():
                print("❌ Empty input. Please enter a threat report.\n")
                continue
            
            # Process
            print("\n⏳ Processing...")
            cleaned = clean_text(text)
            iocs = extract_all(cleaned)
            entities = extract_entities(cleaned)
            
            # Display results
            display_results(text, iocs, entities, report_num)

            # Save this result to extracted_results.json and refresh HTML report
            combined = {
                "id": f"interactive-{report_num}",
                "title": f"Interactive report {report_num}",
                "text_snippet": cleaned[:400],
                "iocs": iocs,
                "entities": entities,
            }
            save_result_and_refresh(combined)
            
            # Ask to continue
            print("\nOptions:")
            print("  1. Enter another report (press Enter)")
            print("  2. Type 'exit' to quit")
            choice = input("\nContinue? (Enter/exit): ").strip().lower()
            
            if choice == "exit":
                print("\nThank you for using Interactive Threat Intelligence Extraction Tool!")
                print("Goodbye! 👋\n")
                break
            
            report_num += 1
            
        except KeyboardInterrupt:
            print("\n\n⏹️  Tool interrupted by user. Goodbye! 👋\n")
            break
        except Exception as e:
            print(f"\n❌ Error processing report: {e}")
            print("Please try again with different input.\n")


if __name__ == "__main__":
    try:
        interactive_mode()
    except Exception as e:
        print(f"\n❌ Fatal error: {e}")
        print("Make sure all dependencies are installed: python -m pip install -r requirements.txt")
