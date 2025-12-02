"""
Main pipeline to load reports, preprocess, extract IOCs (regex) and entities (spaCy),
then combine and save results as JSON.
"""
import json
from tqdm import tqdm
from src.data_loader import load_reports
from src.preprocess import batch_clean
from src.regex_ioc_extractor import extract_all
from src.spacy_predict import extract_entities
from pathlib import Path

# Safe resolution of OUTPUT_FILE relative to project root
from src.config import OUTPUT_FILE as CFG_OUTPUT


def run_pipeline():
    print("Loading reports...")
    records = load_reports()
    print(f"Loaded {len(records)} reports")

    print("Cleaning text...")
    records = batch_clean(records, field="report_text")

    results = []
    print("Extracting IOCs and entities...")
    for rec in tqdm(records, desc="Reports"):
        text = rec.get("report_text", "")
        regex_iocs = extract_all(text)
        entities = extract_entities(text)
        combined = {
            "id": rec.get("id"),
            "title": rec.get("title"),
            "text_snippet": text[:400],
            "iocs": regex_iocs,
            "entities": entities,
        }
        results.append(combined)

    out_path = Path(CFG_OUTPUT)
    # Ensure parent exists
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)

    print(f"Saved extracted results to {out_path}")


if __name__ == "__main__":
    run_pipeline()
