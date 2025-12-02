"""
Generate an HTML report from threat intelligence extraction results.
Run with: python html_report_generator.py
"""
import json
from pathlib import Path
from datetime import datetime


def generate_html_report():
    """Load results from JSON and generate an HTML report."""
    
    results_file = Path(__file__).parent / "extracted_results.json"
    
    try:
        with open(results_file, "r", encoding="utf-8") as f:
            results = json.load(f)
    except FileNotFoundError:
        print(f"Error: {results_file} not found. Run 'python -m src.main' first.")
        return
    
    # HTML content
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Threat Intelligence Extraction Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0f2027 0%, #203a43 50%, #2c5364 100%);
            min-height: 100vh;
            padding: 20px;
            color: #333;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 15px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.4);
            overflow: hidden;
        }}

        header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 50%, #f093fb 100%);
            color: white;
            padding: 50px 20px;
            text-align: center;
            box-shadow: 0 4px 15px rgba(102, 126, 234, 0.3);
        }}

        header h1 {{
            font-size: 2.8em;
            margin-bottom: 15px;
            font-weight: 700;
            text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.1);
        }}

        header p {{
            font-size: 1.2em;
            opacity: 0.95;
            font-weight: 500;
        }}

        .timestamp {{
            text-align: right;
            padding: 15px 20px;
            background: linear-gradient(90deg, #f5f7fa 0%, #c3cfe2 100%);
            border-bottom: 2px solid #667eea;
            font-size: 0.9em;
            color: #2c3e50;
            font-weight: 500;
        }}

        .content {{
            padding: 40px;
        }}

        .report {{
            margin-bottom: 40px;
            border: none;
            border-radius: 12px;
            overflow: hidden;
            box-shadow: 0 5px 25px rgba(102, 126, 234, 0.15);
            background: white;
            border-left: 5px solid #667eea;
            transition: transform 0.3s ease, box-shadow 0.3s ease;
        }}

        .report:hover {{
            transform: translateY(-5px);
            box-shadow: 0 10px 35px rgba(102, 126, 234, 0.25);
        }}

        .report-header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 25px;
            border-radius: 12px 12px 0 0;
        }}

        .report-header h2 {{
            font-size: 1.9em;
            margin-bottom: 8px;
            font-weight: 700;
        }}

        .report-id {{
            opacity: 0.8;
            font-size: 0.9em;
        }}

        .report-body {{
            padding: 20px;
        }}

        .section {{
            margin-bottom: 25px;
        }}

        .section-title {{
            font-size: 1.4em;
            color: white;
            margin-bottom: 20px;
            padding-bottom: 12px;
            border-bottom: 3px solid #f093fb;
            font-weight: 700;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 15px;
            border-radius: 8px;
            text-shadow: 1px 1px 2px rgba(0, 0, 0, 0.1);
        }}

        .text-snippet {{
            background: linear-gradient(135deg, #f5f7fa 0%, #c3cfe2 100%);
            padding: 20px;
            border-left: 5px solid #667eea;
            border-radius: 8px;
            line-height: 1.8;
            color: #2c3e50;
            font-weight: 500;
        }}

        .ioc-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
        }}

        .ioc-item {{
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            padding: 20px;
            border-radius: 10px;
            border-left: 5px solid #ff6b6b;
            color: white;
            box-shadow: 0 4px 15px rgba(245, 87, 108, 0.2);
            transition: transform 0.3s ease;
        }}

        .ioc-item:hover {{
            transform: translateY(-3px);
            box-shadow: 0 6px 20px rgba(245, 87, 108, 0.3);
        }}

        .ioc-label {{
            font-weight: 700;
            color: white;
            margin-bottom: 12px;
            font-size: 0.95em;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}

        .ioc-value {{
            background: rgba(255, 255, 255, 0.15);
            padding: 10px;
            border-radius: 6px;
            font-family: 'Courier New', monospace;
            word-break: break-all;
            color: white;
            font-size: 0.9em;
        }}

        .ioc-value-list {{
            background: rgba(255, 255, 255, 0.15);
            padding: 8px;
            border-radius: 6px;
            font-family: 'Courier New', monospace;
            color: white;
            font-size: 0.9em;
            margin-bottom: 6px;
        }}

        .ioc-value-list:last-child {{
            margin-bottom: 0;
        }}

        .entity-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 18px;
        }}

        .entity-card {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            border-left: 5px solid #667eea;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
            transition: all 0.3s ease;
        }}

        .entity-card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.15);
        }}

        .entity-card.malware {{
            border-left-color: #ff6b6b;
            background: linear-gradient(135deg, #ffcccc 0%, #ff9999 100%);
            border: 2px solid #ff6b6b;
        }}

        .entity-card.ttp {{
            border-left-color: #ffa502;
            background: linear-gradient(135deg, #ffe5b4 0%, #ffc966 100%);
            border: 2px solid #ffa502;
        }}

        .entity-label {{
            font-weight: 700;
            font-size: 0.85em;
            text-transform: uppercase;
            margin-bottom: 8px;
            letter-spacing: 1px;
        }}

        .entity-card.malware .entity-label {{
            color: #c0392b;
        }}

        .entity-card.ttp .entity-label {{
            color: #d68910;
        }}

        .entity-text {{
            font-size: 1.15em;
            color: #333;
            font-weight: 600;
        }}

        .summary {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 30px;
            border-radius: 12px;
            margin-top: 40px;
            border: none;
            color: white;
            box-shadow: 0 8px 25px rgba(102, 126, 234, 0.25);
        }}

        .summary h3 {{
            color: white;
            margin-bottom: 25px;
            font-size: 1.4em;
            font-weight: 700;
        }}

        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 20px;
        }}

        .summary-item {{
            text-align: center;
            padding: 25px;
            background: rgba(255, 255, 255, 0.15);
            border-radius: 10px;
            backdrop-filter: blur(10px);
            border: 2px solid rgba(255, 255, 255, 0.2);
            transition: all 0.3s ease;
        }}

        .summary-item:hover {{
            background: rgba(255, 255, 255, 0.25);
            transform: translateY(-5px);
            border-color: rgba(255, 255, 255, 0.4);
        }}

        .summary-number {{
            font-size: 3em;
            color: #f093fb;
            font-weight: 900;
            margin-bottom: 8px;
            text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.2);
        }}

        .summary-label {{
            color: rgba(255, 255, 255, 0.95);
            margin-top: 8px;
            font-size: 0.95em;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        footer {{
            text-align: center;
            padding: 25px;
            background: linear-gradient(90deg, #f5f7fa 0%, #c3cfe2 100%);
            border-top: 3px solid #667eea;
            color: #2c3e50;
            font-size: 0.95em;
            font-weight: 600;
        }}

        @media print {{
            body {{
                background: white;
            }}
            
            .container {{
                box-shadow: none;
                border-radius: 0;
            }}
            
            header {{
                page-break-after: avoid;
            }}
            
            .report {{
                page-break-inside: avoid;
            }}
        }}

        @media (max-width: 768px) {{
            header h1 {{
                font-size: 1.8em;
            }}
            
            .ioc-grid {{
                grid-template-columns: 1fr;
            }}
            
            .entity-grid {{
                grid-template-columns: 1fr;
            }}
            
            .summary-grid {{
                grid-template-columns: 1fr;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔍 Threat Intelligence Extraction Report</h1>
            <p>Automated IOC and Entity Detection from Threat Reports</p>
        </header>

        <div class="timestamp">
            Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        </div>

        <div class="content">
"""
    
    # Add each report
    total_ips = 0
    total_domains = 0
    total_cves = 0
    total_malware = 0
    total_ttps = 0
    
    for report in results:
        iocs = report['iocs']
        entities = report.get('entities', [])
        
        # Count totals
        total_ips += len(iocs['ips'])
        total_domains += len(iocs['domains'])
        total_cves += len(iocs['cves'])
        total_malware += len([e for e in entities if e['label'] == 'MALWARE'])
        total_ttps += len([e for e in entities if e['label'] == 'TTP'])
        
        html_content += f"""
            <div class="report">
                <div class="report-header">
                    <h2>📋 {report['title']}</h2>
                    <div class="report-id">Report ID: {report['id']}</div>
                </div>

                <div class="report-body">
                    <div class="section">
                        <div class="section-title">📝 Report Text</div>
                        <div class="text-snippet">{report['text_snippet']}...</div>
                    </div>

                    <div class="section">
                        <div class="section-title">🎯 Extracted IOCs (Indicators of Compromise)</div>
                        <div class="ioc-grid">
"""
        
        # IOCs
        if iocs['ips']:
            html_content += """
                            <div class="ioc-item">
                                <div class="ioc-label">🌐 IP Addresses</div>
"""
            for ip in iocs['ips']:
                html_content += f'                                <div class="ioc-value-list">{ip}</div>\n'
            html_content += "                            </div>\n"
        
        if iocs['domains']:
            html_content += """
                            <div class="ioc-item">
                                <div class="ioc-label">🔗 Domains</div>
"""
            for domain in iocs['domains']:
                html_content += f'                                <div class="ioc-value-list">{domain}</div>\n'
            html_content += "                            </div>\n"
        
        if iocs['cves']:
            html_content += """
                            <div class="ioc-item">
                                <div class="ioc-label">⚠️ CVEs</div>
"""
            for cve in iocs['cves']:
                html_content += f'                                <div class="ioc-value-list">{cve}</div>\n'
            html_content += "                            </div>\n"
        
        if any(iocs['hashes'].values()):
            html_content += """
                            <div class="ioc-item">
                                <div class="ioc-label">🔐 File Hashes</div>
"""
            for hash_type, hashes in iocs['hashes'].items():
                if hashes:
                    html_content += f'                                <div style="margin-bottom: 8px;"><strong>{hash_type.upper()}:</strong></div>\n'
                    for h in hashes:
                        html_content += f'                                <div class="ioc-value">{h}</div>\n'
            html_content += "                            </div>\n"
        
        html_content += """
                        </div>
                    </div>
"""
        
        # Entities
        malware = [e for e in entities if e['label'] == 'MALWARE']
        ttps = [e for e in entities if e['label'] == 'TTP']
        
        if malware or ttps:
            html_content += """
                    <div class="section">
                        <div class="section-title">🚨 Detected Entities</div>
                        <div class="entity-grid">
"""
            
            for m in malware:
                html_content += f"""
                            <div class="entity-card malware">
                                <div class="entity-label">🦠 Malware</div>
                                <div class="entity-text">{m['text']}</div>
                            </div>
"""
            
            for t in ttps:
                html_content += f"""
                            <div class="entity-card ttp">
                                <div class="entity-label">🎯 TTP</div>
                                <div class="entity-text">{t['text']}</div>
                            </div>
"""
            
            html_content += """
                        </div>
                    </div>
"""
        
        html_content += "                </div>\n            </div>\n"
    
    # Add summary
    html_content += f"""
            <div class="summary">
                <h3>📊 Summary Statistics</h3>
                <div class="summary-grid">
                    <div class="summary-item">
                        <div class="summary-number">{total_ips}</div>
                        <div class="summary-label">IP Addresses</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-number">{total_domains}</div>
                        <div class="summary-label">Domains</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-number">{total_cves}</div>
                        <div class="summary-label">CVEs</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-number">{total_malware}</div>
                        <div class="summary-label">Malware Detected</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-number">{total_ttps}</div>
                        <div class="summary-label">TTPs</div>
                    </div>
                </div>
            </div>
        </div>

        <footer>
            <p>Automated Threat Intelligence Extraction System</p>
            <p>Machine Learning for Cyber Security - Mini Project</p>
        </footer>
    </div>
</body>
</html>
"""
    
    # Write HTML report
    output_file = Path(__file__).parent / "threat_report.html"
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html_content)
    
    print(f"✓ HTML report generated: {output_file}")
    print(f"  Opening in browser...")
    
    # Open in browser
    open_in_browser(str(output_file))


def open_in_browser(file_path):
    """Open HTML file in Edge or Chrome browser."""
    import subprocess
    import os
    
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
    generate_html_report()
