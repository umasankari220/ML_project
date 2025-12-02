"""
Web-based interactive threat intelligence extraction tool.
Run with: python interactive_web_tool.py
Then open http://localhost:5000 in your browser
"""
from flask import Flask, render_template_string, request, jsonify
import json
from pathlib import Path
from datetime import datetime
from src.preprocess import clean_text
from src.regex_ioc_extractor import extract_all as extract_iocs
from src.spacy_predict import extract_entities, reset_nlp

app = Flask(__name__)

# HTML Template for the interactive tool
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Automated Threat Intelligence Report</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0f2027 0%, #203a43 50%, #2c5364 100%);
            min-height: 100vh;
            padding: 20px;
            color: #333;
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
        }

        header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 50%, #f093fb 100%);
            color: white;
            padding: 40px 20px;
            text-align: center;
            border-radius: 15px;
            margin-bottom: 30px;
            box-shadow: 0 8px 25px rgba(102, 126, 234, 0.3);
        }

        header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
            font-weight: 700;
            text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.1);
        }

        header p {
            font-size: 1.1em;
            opacity: 0.95;
        }

        .main-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 30px;
            margin-bottom: 30px;
        }

        .input-section {
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.2);
        }

        .input-section h2 {
            color: #667eea;
            margin-bottom: 20px;
            font-size: 1.6em;
            border-bottom: 3px solid #f093fb;
            padding-bottom: 10px;
        }

        .form-group {
            margin-bottom: 20px;
        }

        label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #2c3e50;
            font-size: 1.05em;
        }

        input[type="text"],
        textarea {
            width: 100%;
            padding: 12px;
            border: 2px solid #e0e0e0;
            border-radius: 8px;
            font-size: 1em;
            font-family: 'Segoe UI', sans-serif;
            transition: border-color 0.3s ease;
        }

        input[type="text"]:focus,
        textarea:focus {
            outline: none;
            border-color: #667eea;
            box-shadow: 0 0 10px rgba(102, 126, 234, 0.2);
        }

        textarea {
            resize: vertical;
            min-height: 200px;
            line-height: 1.6;
        }

        button {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 14px 30px;
            border: none;
            border-radius: 8px;
            font-size: 1.05em;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 4px 15px rgba(102, 126, 234, 0.3);
            width: 100%;
        }

        button:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
        }

        button:active {
            transform: translateY(0);
        }

        .results-section {
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.2);
            min-height: 300px;
        }

        .results-section h2 {
            color: #667eea;
            margin-bottom: 20px;
            font-size: 1.6em;
            border-bottom: 3px solid #f093fb;
            padding-bottom: 10px;
        }

        .result-category {
            margin-bottom: 25px;
        }

        .category-title {
            font-size: 1.2em;
            color: white;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 12px 15px;
            border-radius: 6px;
            margin-bottom: 12px;
            font-weight: 700;
        }

        .ioc-item {
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            color: white;
            padding: 12px 15px;
            border-radius: 6px;
            margin-bottom: 8px;
            font-family: 'Courier New', monospace;
            word-break: break-all;
            box-shadow: 0 2px 8px rgba(240, 147, 251, 0.3);
        }

        .entity-item {
            background: white;
            border-left: 4px solid #667eea;
            padding: 12px 15px;
            border-radius: 6px;
            margin-bottom: 8px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
        }

        .entity-item.malware {
            border-left-color: #ff6b6b;
            background: linear-gradient(135deg, #ffcccc 0%, #ff9999 100%);
            color: #c0392b;
            font-weight: 600;
        }

        .entity-item.ttp {
            border-left-color: #ffa502;
            background: linear-gradient(135deg, #ffe5b4 0%, #ffc966 100%);
            color: #d68910;
            font-weight: 600;
        }

        .empty-state {
            text-align: center;
            color: #999;
            padding: 40px 20px;
            font-size: 1.1em;
        }

        .loading {
            text-align: center;
            padding: 20px;
            color: #667eea;
            font-weight: 600;
            display: none;
        }

        .spinner {
            border: 4px solid #f3f3f3;
            border-top: 4px solid #667eea;
            border-radius: 50%;
            width: 30px;
            height: 30px;
            animation: spin 1s linear infinite;
            margin: 0 auto 15px;
        }

        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }

        .full-width {
            grid-column: 1 / -1;
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.2);
        }

        .full-width h2 {
            color: #667eea;
            margin-bottom: 20px;
            font-size: 1.6em;
            border-bottom: 3px solid #f093fb;
            padding-bottom: 10px;
        }

        .snippet {
            background: linear-gradient(135deg, #f5f7fa 0%, #c3cfe2 100%);
            padding: 20px;
            border-left: 4px solid #667eea;
            border-radius: 8px;
            line-height: 1.8;
            color: #2c3e50;
            margin-bottom: 20px;
        }

        .timestamp {
            color: #999;
            font-size: 0.9em;
            margin-top: 15px;
            text-align: right;
        }

        @media (max-width: 1024px) {
            .main-grid {
                grid-template-columns: 1fr;
            }
        }

        .error {
            background: #ffcccc;
            color: #c0392b;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 15px;
            border-left: 4px solid #ff6b6b;
        }

        .success {
            background: #d4edda;
            color: #155724;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 15px;
            border-left: 4px solid #28a745;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🎯 Automated Threat Intelligence Report</h1>
            <p>Intelligent IOC and Entity Detection from Threat Reports</p>
        </header>

        <div class="main-grid">
            <div class="input-section">
                <h2>📝 Input Threat Report</h2>
                <form id="extractionForm">
                    <div class="form-group">
                        <label for="reportTitle">Report Title</label>
                        <input type="text" id="reportTitle" placeholder="e.g., Locky Ransomware Campaign" required>
                    </div>
                    <div class="form-group">
                        <label for="reportText">Threat Report Text</label>
                        <textarea id="reportText" placeholder="Paste your threat report here..." required></textarea>
                    </div>
                    <button type="submit">Extract IOCs & Entities 🚀</button>
                </form>
            </div>

            <div class="results-section">
                <h2>📊 Extraction Results</h2>
                <div id="resultsContainer" class="empty-state">
                    Enter a threat report and click Extract to see results here
                </div>
                <div class="loading" id="loadingSpinner">
                    <div class="spinner"></div>
                    Processing threat report...
                </div>
            </div>
        </div>

        <div class="full-width">
            <h2>📋 Full Report</h2>
            <div id="fullReportContainer" class="empty-state">
                No report generated yet. Fill the form above and extract to see the complete analysis.
            </div>
        </div>
    </div>

    <script>
        const form = document.getElementById('extractionForm');
        const resultsContainer = document.getElementById('resultsContainer');
        const loadingSpinner = document.getElementById('loadingSpinner');
        const fullReportContainer = document.getElementById('fullReportContainer');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();

            const title = document.getElementById('reportTitle').value;
            const text = document.getElementById('reportText').value;

            if (!title || !text) {
                showError('Please fill in both title and report text');
                return;
            }

            loadingSpinner.style.display = 'block';
            resultsContainer.innerHTML = '';

            try {
                const response = await fetch('/extract', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        title: title,
                        text: text
                    })
                });

                if (!response.ok) {
                    throw new Error('Extraction failed');
                }

                const data = await response.json();
                loadingSpinner.style.display = 'none';

                displayResults(data);
                displayFullReport(data, title);
                showSuccess('Threat report analyzed successfully!');

            } catch (error) {
                loadingSpinner.style.display = 'none';
                showError('Error processing report: ' + error.message);
            }
        });

        function displayResults(data) {
            let html = '';

            // IOCs Section
            if (Object.values(data.iocs).some(arr => arr.length > 0)) {
                html += '<div class="result-category">';
                html += '<div class="category-title">🔍 Indicators of Compromise (IOCs)</div>';

                if (data.iocs.ips && data.iocs.ips.length > 0) {
                    html += '<div style="margin-bottom: 15px;"><strong style="color: #667eea;">IP Addresses:</strong>';
                    data.iocs.ips.forEach(ip => {
                        html += `<div class="ioc-item">${ip}</div>`;
                    });
                    html += '</div>';
                }

                if (data.iocs.domains && data.iocs.domains.length > 0) {
                    html += '<div style="margin-bottom: 15px;"><strong style="color: #667eea;">Domains:</strong>';
                    data.iocs.domains.forEach(domain => {
                        html += `<div class="ioc-item">${domain}</div>`;
                    });
                    html += '</div>';
                }

                if (data.iocs.cves && data.iocs.cves.length > 0) {
                    html += '<div style="margin-bottom: 15px;"><strong style="color: #667eea;">CVEs:</strong>';
                    data.iocs.cves.forEach(cve => {
                        html += `<div class="ioc-item">${cve}</div>`;
                    });
                    html += '</div>';
                }

                if (data.iocs.hashes && data.iocs.hashes.length > 0) {
                    html += '<div style="margin-bottom: 15px;"><strong style="color: #667eea;">File Hashes:</strong>';
                    data.iocs.hashes.forEach(hash => {
                        html += `<div class="ioc-item">${hash}</div>`;
                    });
                    html += '</div>';
                }

                html += '</div>';
            }

            // Entities Section
            if (data.entities && data.entities.length > 0) {
                html += '<div class="result-category">';
                html += '<div class="category-title">🎭 Detected Entities</div>';

                const malwares = data.entities.filter(e => e.label === 'MALWARE');
                const ttps = data.entities.filter(e => e.label === 'TTP');

                if (malwares.length > 0) {
                    html += '<div style="margin-bottom: 10px;"><strong style="color: #667eea;">Malware:</strong>';
                    malwares.forEach(m => {
                        html += `<div class="entity-item malware">${m.text}</div>`;
                    });
                    html += '</div>';
                }

                if (ttps.length > 0) {
                    html += '<div style="margin-bottom: 10px;"><strong style="color: #667eea;">Tactics & Techniques:</strong>';
                    ttps.forEach(t => {
                        html += `<div class="entity-item ttp">${t.text}</div>`;
                    });
                    html += '</div>';
                }

                html += '</div>';
            }

            if (!html) {
                html = '<div class="empty-state">No IOCs or entities detected in this report</div>';
            }

            resultsContainer.innerHTML = html;
        }

        function displayFullReport(data, title) {
            let html = `<div class="snippet"><strong>Report Title:</strong> ${title}</div>`;
            html += `<div class="snippet">${data.text_snippet}</div>`;

            if (Object.values(data.iocs).some(arr => arr.length > 0) || (data.entities && data.entities.length > 0)) {
                html += '<h3 style="color: #667eea; margin-top: 20px;">Summary:</h3>';
                
                const ipsCount = data.iocs.ips ? data.iocs.ips.length : 0;
                const domainsCount = data.iocs.domains ? data.iocs.domains.length : 0;
                const cvesCount = data.iocs.cves ? data.iocs.cves.length : 0;
                const hashesCount = data.iocs.hashes ? data.iocs.hashes.length : 0;
                const entitiesCount = data.entities ? data.entities.length : 0;

                html += `<p>Found <strong>${ipsCount}</strong> IP addresses, <strong>${domainsCount}</strong> domains, <strong>${cvesCount}</strong> CVEs, <strong>${hashesCount}</strong> file hashes, and <strong>${entitiesCount}</strong> threat entities.</p>`;
            }

            html += `<div class="timestamp">Extracted: ${new Date().toLocaleString()}</div>`;

            fullReportContainer.innerHTML = html;
        }

        function showError(message) {
            const error = document.createElement('div');
            error.className = 'error';
            error.textContent = '⚠️ ' + message;
            resultsContainer.parentElement.insertBefore(error, resultsContainer);
            setTimeout(() => error.remove(), 5000);
        }

        function showSuccess(message) {
            const success = document.createElement('div');
            success.className = 'success';
            success.textContent = '✓ ' + message;
            resultsContainer.parentElement.insertBefore(success, resultsContainer);
            setTimeout(() => success.remove(), 3000);
        }
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/extract', methods=['POST'])
def extract():
    try:
        data = request.json
        title = data.get('title', 'Unnamed Report')
        text = data.get('text', '')

        if not text:
            return jsonify({'error': 'No text provided'}), 400

        # Process the text
        cleaned_text = clean_text(text)
        iocs = extract_iocs(cleaned_text)
        entities = extract_entities(cleaned_text)

        # Format entities
        formatted_entities = [
            {
                'text': ent['text'],
                'label': ent['label'],
                'start': ent['start_char'],
                'end': ent['end_char']
            }
            for ent in entities
        ]

        result = {
            'title': title,
            'text_snippet': text[:500] + ('...' if len(text) > 500 else ''),
            'iocs': iocs,
            'entities': formatted_entities,
            'extracted_at': datetime.now().isoformat()
        }

        return jsonify(result)

    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    # Reset NLP model on startup
    reset_nlp()
    
    print("=" * 60)
    print("🚀 Automated Threat Intelligence Report System")
    print("=" * 60)
    print("\n✓ Server starting on http://localhost:5000")
    print("✓ Open your browser and navigate to http://localhost:5000")
    print("✓ Enter threat reports and extract IOCs & entities in real-time")
    print("\nPress Ctrl+C to stop the server\n")
    
    app.run(debug=True, use_reloader=False, port=5000)
