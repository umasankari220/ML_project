"""
Check if all required components are properly set up
"""
import sys
import os
from pathlib import Path

def check_setup():
    print("=== System Check ===")
    
    # Check Python version
    print(f"\nPython version: {sys.version}")
    
    # Check current directory
    print(f"\nCurrent directory: {os.getcwd()}")
    
    # Check if required files exist
    required_files = [
        "requirements.txt",
        "src/main.py",
        "src/config.py",
        "src/spacy_predict.py",
        "data/sample_reports.csv"
    ]
    
    print("\nChecking required files:")
    for file in required_files:
        path = Path(file)
        status = "✓ Found" if path.exists() else "✗ Missing"
        print(f"{status}: {file}")
    
    # Check if virtual environment is active
    venv = os.environ.get('VIRTUAL_ENV')
    print(f"\nVirtual environment: {'Active at ' + venv if venv else '✗ Not active'}")
    
    # Try importing required packages
    print("\nChecking required packages:")
    packages = ['spacy', 'pandas', 'regex', 'tqdm']
    for package in packages:
        try:
            __import__(package)
            print(f"✓ {package} installed")
        except ImportError:
            print(f"✗ {package} missing")
    
    # Check spaCy model
    print("\nChecking spaCy model:")
    try:
        import spacy
        nlp = spacy.load('en_core_web_sm')
        print("✓ spaCy model 'en_core_web_sm' loaded")
    except Exception as e:
        print(f"✗ spaCy model error: {e}")

if __name__ == "__main__":
    check_setup()