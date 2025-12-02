"""
Run the full pipeline and show results in browser (HTML report)
"""
import subprocess
import os
from pathlib import Path


def open_in_browser(file_path):
    """Open HTML file in Edge or Chrome browser."""
    # Try Edge first
    edge_paths = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    
    # Try Chrome second
    chrome_paths = [
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    
    all_paths = edge_paths + chrome_paths
    
    for browser_path in all_paths:
        if os.path.exists(browser_path):
            try:
                subprocess.Popen([browser_path, file_path])
                print(f"✓ Report opened in browser")
                return
            except Exception as e:
                continue
    
    # Fallback to default browser
    try:
        import webbrowser
        webbrowser.open(f"file:///{file_path}")
        print(f"✓ Report opened in default browser")
    except Exception as e:
        print(f"Could not open browser: {e}")


if __name__ == "__main__":
    from src.main import run_pipeline
    from html_report_generator import generate_html_report
    
    # First run the extraction pipeline
    print("Running threat intelligence extraction...")
    run_pipeline()
    
    # Generate HTML report
    print("\nGenerating HTML report...")
    generate_html_report()
    
    # Open in browser
    report_path = Path(__file__).parent / "threat_report.html"
    print(f"\nOpening report in Edge or Chrome...")
    open_in_browser(str(report_path))