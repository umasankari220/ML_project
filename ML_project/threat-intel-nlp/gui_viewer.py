"""
GUI viewer for threat intelligence extraction results.
Run with: python gui_viewer.py
"""
import json
import tkinter as tk
from tkinter import ttk
from pathlib import Path

class ThreatIntelViewer(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("Threat Intelligence Extraction Results")
        self.geometry("800x600")

        # Create main frame
        main_frame = ttk.Frame(self)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Create notebook for tabs
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Load and display results
        self.load_results()

    def load_results(self):
        try:
            results_file = Path(__file__).parent / "extracted_results.json"
            with open(results_file, "r", encoding="utf-8") as f:
                results = json.load(f)

            # Create a tab for each report
            for report in results:
                self.create_report_tab(report)

        except Exception as e:
            error_label = ttk.Label(self, text=f"Error loading results: {e}")
            error_label.pack(pady=20)

    def create_report_tab(self, report):
        # Create a tab for this report
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=f"Report {report['id']}")

        # Title
        title_frame = ttk.Frame(tab)
        title_frame.pack(fill=tk.X, pady=(10, 5))
        title_label = ttk.Label(title_frame, text=report['title'], font=('Helvetica', 12, 'bold'))
        title_label.pack()

        # Text snippet
        text_frame = ttk.LabelFrame(tab, text="Report Snippet")
        text_frame.pack(fill=tk.X, padx=5, pady=5)
        text = tk.Text(text_frame, height=4, wrap=tk.WORD)
        text.insert(tk.END, report['text_snippet'])
        text.config(state=tk.DISABLED)
        text.pack(fill=tk.X, padx=5, pady=5)

        # IOCs
        iocs_frame = ttk.LabelFrame(tab, text="Extracted IOCs")
        iocs_frame.pack(fill=tk.X, padx=5, pady=5)

        iocs = report['iocs']
        
        if iocs['ips']:
            self.add_list_to_frame("IP Addresses", iocs['ips'], iocs_frame)
        
        if iocs['domains']:
            self.add_list_to_frame("Domains", iocs['domains'], iocs_frame)
            
        if iocs['cves']:
            self.add_list_to_frame("CVEs", iocs['cves'], iocs_frame)

        if any(iocs['hashes'].values()):
            hashes_frame = ttk.LabelFrame(iocs_frame, text="Hashes")
            hashes_frame.pack(fill=tk.X, padx=5, pady=2)
            for hash_type, hashes in iocs['hashes'].items():
                if hashes:
                    self.add_list_to_frame(hash_type.upper(), hashes, hashes_frame)

        # Entities
        if report.get('entities'):
            entities = report['entities']
            malware = [e['text'] for e in entities if e['label'] == 'MALWARE']
            ttps = [e['text'] for e in entities if e['label'] == 'TTP']

            if malware:
                self.add_list_to_frame("Malware Detected", malware, tab)
            if ttps:
                self.add_list_to_frame("TTPs", ttps, tab)

    def add_list_to_frame(self, title, items, parent):
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.X, padx=5, pady=2)
        
        ttk.Label(frame, text=f"{title}:", width=15).pack(side=tk.LEFT)
        ttk.Label(frame, text=", ".join(items)).pack(side=tk.LEFT, fill=tk.X)

if __name__ == "__main__":
    app = ThreatIntelViewer()
    app.mainloop()