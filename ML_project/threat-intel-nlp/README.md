# Automated Threat Intelligence Extraction from Text (mini project)

This mini project demonstrates a simple NLP pipeline that extracts Indicators of Compromise (IOCs) from plain-text threat reports using regex patterns and spaCy.

Project structure

threat-intel-nlp/
├── data/sample_reports.csv    # sample threat reports
├── src/
│   ├── config.py
│   ├── data_loader.py
│   ├── preprocess.py
│   ├── regex_ioc_extractor.py
│   ├── spacy_predict.py
│   └── main.py
├── requirements.txt
└── README.md

Quick setup

1. Create a Python 3.9+ virtual environment and activate it.
2. Install requirements:

```powershell
python -m pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

3. Run the pipeline (run as a module so package imports resolve):

```powershell
python -m src.main
```

Output

The pipeline will write `extracted_results.json` to the project root with extracted IOCs and entities per report.

Notes and tips

- spaCy's small model is not trained for malware names or TTPs. We add an EntityRuler with a few example patterns to illustrate detection. For a production-grade system you should fine-tune a model or use a security-specific NER dataset.
- Improvements: add more regex rules, integrate a threat feeds lookup, fine-tune spaCy, or wrap this as a FastAPI service.
