# DeepPacketNLP

**Network Packet Analysis with Natural Language Processing**

A comprehensive system that combines traditional network packet analysis with NLP techniques to provide semantic understanding of network traffic, detect security threats, and analyze communication patterns.

## Documentation

This project includes comprehensive documentation for submission:

1. **[PROJECT_REPORT.md](PROJECT_REPORT.md)** - Complete technical report (10 sections, detailed analysis)
2. **[PRESENTATION_SLIDES.md](PRESENTATION_SLIDES.md)** - Presentation content (35 slides)
3. **[PROJECT_SUMMARY.md](PROJECT_SUMMARY.md)** - Quick reference guide

## Quick Start

### Prerequisites
- Python 3.7 or higher
- Administrator/root privileges (for packet capture)
- Network interface access

### Installation
```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
python app.py
```

### Access
Open your browser to: `http://127.0.0.1:5000`

**Note**: On Windows, run PowerShell as Administrator for packet capture functionality.

## Key Features

- **Real-time Packet Capture**: Configurable duration, PCAP storage
- **Network Analysis**: Protocol distribution, IP/Port statistics, packet analysis
- **NLP Security Analysis**: 
  - DNS suspicious domain detection
  - URL phishing detection
  - HTTP topic classification
  - Chat sentiment/toxicity analysis
  - Flow anomaly detection
- **Machine Learning**: IP address classification
- **Web Interface**: Modern, responsive dashboard
- **Data Export**: CSV and PCAP file downloads

## Project Structure

```
DeepPacketNLP/
├── app.py                    # Main Flask application
├── nlp_pipeline.py          # NLP analysis functions
├── packet_model.py          # ML model for IP classification
├── requirements.txt         # Python dependencies
├── captured_packets.pcap    # Captured packet file
├── packet_view.csv          # Packet view export
├── packet_preprocessed.csv  # Preprocessing summary
├── models/
│   └── ip_classifier.pkl    # Trained ML model
├── PROJECT_REPORT.md        # Comprehensive report
├── PRESENTATION_SLIDES.md   # Presentation content
├── PROJECT_SUMMARY.md       # Quick reference
└── README.md                # This file
```

## Technologies

- **Flask 3.1.2**: Web framework
- **Scapy 2.6.1**: Packet capture and analysis
- **scikit-learn 1.7.1**: Machine learning
- **joblib 1.3.2**: Model persistence

## Main Capabilities

### Network Analysis
- Protocol distribution (TCP, UDP, ICMP)
- Top source/destination IPs
- Port usage analysis
- Packet size statistics

### NLP Analysis
- **DNS**: Lexical scoring for suspicious domains
- **URLs**: Phishing detection with intent classification
- **HTTP**: Topic classification (auth, media, APIs, etc.)
- **Chat**: Sentiment and toxicity detection
- **Flows**: Anomaly detection and intent classification

### Machine Learning
- IP address classification into network classes (A, B, C, D, E)
- Automatic model training and persistence

## Usage

1. **Start Capture**: Set duration and click "Start Capture"
2. **Monitor**: View live status on monitor page
3. **Analyze**: Explore unified view with all insights
4. **Export**: Download CSVs or PCAP files for further analysis

## Algorithms

- **DNS Lexical Scoring**: Combines length, digits, hyphens, entropy, subdomains
- **URL Phishing Score**: Multi-factor analysis (length, subdomains, keywords, etc.)
- **Shannon Entropy**: Measures randomness in domain names
- **Anomaly Detection**: Token-based rarity analysis
- **IP Classification**: TF-IDF + Logistic Regression

## Documentation Files

### For Project Submission:
- **PROJECT_REPORT.md**: Complete 10-section technical report covering:
  - Introduction and objectives
  - System architecture
  - Core features and algorithms
  - Implementation details
  - Use cases and future enhancements
  - Appendices with installation and API documentation

- **PRESENTATION_SLIDES.md**: 35-slide presentation covering:
  - Problem statement and solution
  - System architecture
  - Features and capabilities
  - Algorithms and techniques
  - Demo walkthrough
  - Results and conclusions

- **PROJECT_SUMMARY.md**: Quick reference guide with:
  - Key technologies
  - Main components
  - Usage instructions
  - Sample outputs

## Important Notes

- **Privacy**: Packet capture may contain sensitive data. Ensure legal compliance.
- **Permissions**: Requires administrator/root access for packet capture.
- **Windows**: May need Npcap or WinPcap installed.

## Use Cases

- Network security monitoring
- Threat detection and analysis
- Network administration
- Research and development
- Educational purposes

## Future Enhancements

- Deep learning models for improved accuracy
- Real-time streaming analysis
- Multi-language support
- Advanced visualizations
- SIEM system integration

## License

This project is provided for educational and research purposes.

---

**Version**: 1.0  
**Status**: Production-ready prototype  
**Last Updated**: 2025

For detailed information, please refer to the comprehensive documentation files listed above.


