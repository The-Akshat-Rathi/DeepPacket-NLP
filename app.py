from flask import Flask, request, jsonify, Response, send_file
from scapy.all import sniff, wrpcap, rdpcap, IP, TCP, UDP, ICMP
import threading
import time
import os
import csv
from collections import Counter
from datetime import datetime
from packet_model import classify_ip
from nlp_pipeline import (
    extract_texts_from_pcap_cached,
    dns_lexical_score,
    url_phishing_and_intent,
    classify_topics,
    anomaly_scores_for_sentences,
    sentiment_and_toxicity,
    flow_intent,
    summarize_capture,
    list_flows,
    score_flows,
)

app = Flask(__name__)

# --------- Globals & files ---------
CAPTURE_FILE = "captured_packets.pcap"
VIEW_CSV = "packet_view.csv"
PREPROCESS_CSV = "packet_preprocessed.csv"

capturing = False
capture_thread = None

# --------- UI helpers (blue theme) ---------
def layout(title, body_html, auto_refresh_seconds=None):
    refresh_tag = (
        f'<meta http-equiv="refresh" content="{auto_refresh_seconds}"/>'
        if auto_refresh_seconds else ""
    )
    return f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{title} • DeepPacketNLP</title>
{refresh_tag}
<style>
  :root {{
    --primary:#1e40af;      /* blue-800 */
    --primary-600:#2563eb;  /* blue-600 */
    --primary-700:#1d4ed8;  /* blue-700 */
    --bg:#f5f8ff;           /* soft background */
    --card:#ffffff;
    --muted:#6b7280;        /* gray-500 */
    --border:#e5e7eb;       /* gray-200 */
    --success:#10b981;      /* green-500 */
    --danger:#ef4444;       /* red-500 */
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
    background: radial-gradient(1200px 800px at 0% 0%, #eef3ff, transparent 70%),
                radial-gradient(1200px 800px at 100% 0%, #f3f7ff, transparent 70%),
                radial-gradient(1200px 800px at 50% 100%, #eef4ff, transparent 70%),
                linear-gradient(180deg, #eef3ff 0%, var(--bg) 100%);
    background-size: 140% 140%, 140% 140%, 140% 140%, cover;
    animation: bgShift 18s ease-in-out infinite alternate;
    color:#0f172a;
  }}
  @keyframes bgShift {{
    0% {{ background-position: 0% 0%, 100% 0%, 50% 100%, 0% 0%; }}
    100% {{ background-position: 10% 5%, 90% 4%, 52% 96%, 0% 100%; }}
  }}
  header {{
    background: linear-gradient(135deg, var(--primary) 0%, var(--primary-700) 100%);
    color: #fff; padding: 18px 20px;
    position: sticky; top:0; z-index:10; box-shadow: 0 6px 16px rgba(30,64,175,.35);
    display:flex; flex-direction:column; align-items:center;
  }}
  .brand {{
    display:flex; align-items:center; justify-content:center; gap:12px; font-weight:700; font-size:20px;
    letter-spacing:.3px; text-align:center;
  }}
  .badge {{
    background: rgba(255,255,255,.15); padding:4px 10px; border-radius:999px; font-size:12px;
  }}
  nav {{
    margin-top:12px; display:flex; gap:18px; flex-wrap:wrap; align-items:center; justify-content:center;
    padding:6px 0;
  }}
  nav a {{
    text-decoration:none; color:#ffffff; font-weight:600; font-size:14px;
    padding:6px 0; border-bottom:2px solid transparent;
    transition: color .15s ease, border-color .15s ease;
  }}
  nav a:hover {{ color:#e5e7eb; border-color: rgba(255,255,255,.7); }}
  .container {{ max-width:1100px; margin: 24px auto 48px; padding: 0 16px; }}
  .card {{
    background: var(--card); border:1px solid var(--border);
    border-radius:16px; box-shadow: 0 8px 22px rgba(30,64,175,.08);
    padding: 20px; margin-bottom: 18px;
  }}
  h1,h2,h3 {{ margin: 0 0 10px 0; }}
  .muted {{ color: var(--muted); }}
  .grid {{ display:grid; gap:14px; grid-template-columns: repeat(auto-fit,minmax(240px,1fr)); }}
  .kpi {{
    background: linear-gradient(180deg, #f9fbff 0%, #ffffff 100%);
    border:1px solid var(--border); border-radius:14px; padding:12px 14px;
  }}
  .kpi .label {{ font-size:12px; color:var(--muted); }}
  .kpi .value {{ font-size:22px; font-weight:800; color:var(--primary-700); }}
  .btns {{}}
  .btn {{
    display:inline-block; padding:10px 14px; border-radius:12px; font-weight:700; font-size:14px;
    text-decoration:none; border:1px solid var(--border); transition:.15s;
    background:#fff; color:var(--primary-700);
  }}
  .btn:hover {{ transform: translateY(-1px); box-shadow: 0 6px 16px rgba(37,99,235,.15); }}
  .btn.primary {{ background: var(--primary-600); color:#fff; border-color:transparent; }}
  .btn.danger  {{ background: var(--danger); color:#fff; border-color:transparent; }}
  .btn.success {{ background: var(--success); color:#fff; border-color:transparent; }}
  table {{
    width:100%; border-collapse: collapse; border:1px solid var(--border); overflow: hidden;
    border-radius: 12px;
  }}
  th, td {{ border-bottom:1px solid var(--border); padding:10px 12px; text-align:left; }}
  th {{ background:#f6f8ff; color:#1f2937; }}
  tr:hover td {{ background:#fafbff; }}
  code, pre {{
    background:#0b1220; color:#dbeafe; padding:14px; border-radius:12px; overflow:auto;
    border:1px solid #111827; box-shadow: inset 0 0 0 1px rgba(37,99,235,.2);
  }}
  .footer {{ text-align:center; color:var(--muted); margin-top:14px; font-size:13px; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span style="font-size:22px">📡</span> DeepPacketNLP
  </div>
  <nav>
    <a href="/">Home</a>
    <a href="/monitor">Monitor</a>
    <a href="/view">View</a>
    <a href="/download/pcap">PCAP</a>
    <a href="/clear">Clear</a>
  </nav>
</header>
<div class="container">
  {body_html}
  <div class="footer">Made with 💙 — DeepPacketNLP</div>
</div>
</body>
</html>
    """

def kpi(label, value):
    return f'<div class="kpi"><div class="label">{label}</div><div class="value">{value}</div></div>'

# --------- Capture logic ---------
def capture_packets(duration=None):
    global capturing
    capturing = True
    # If duration provided, use timeout; else use stop_filter with global flag
    if duration and duration > 0:
        packets = sniff(timeout=duration)
    else:
        packets = sniff(stop_filter=lambda _: not capturing)

    # Save (append if file exists)
    if packets and len(packets) > 0:
        wrpcap(CAPTURE_FILE, packets, append=os.path.exists(CAPTURE_FILE))
    capturing = False

# --------- Routes ---------
@app.route("/")
def home():
    body = f"""
    <div class="card">
      <h1>DeepPacketNLP Dashboard</h1>
      <p class="muted">Capture packets, monitor live status, and explore unified analysis.</p>
      <div class="grid" style="margin-top:10px">
        {kpi("Capturing", "Yes" if capturing else "No")}
        {kpi("PCAP Exists", "Yes ✅" if os.path.exists(CAPTURE_FILE) else "No ❌")}
        {kpi("View CSV", "Yes ✅" if os.path.exists(VIEW_CSV) else "No ❌")}
        {kpi("Preprocess CSV", "Yes ✅" if os.path.exists(PREPROCESS_CSV) else "No ❌")}
      </div>
      <div style="margin-top:14px">
        <label class="muted" for="dur">Capture duration (seconds): <span id="durv">10</span></label>
        <input id="dur" type="range" min="5" max="300" step="5" value="10" style="width:100%" oninput="document.getElementById('durv').innerText=this.value" />
        <div class="btns" style="margin-top:10px">
          <a class="btn primary" id="startBtn" href="#" onclick="startCapture()">Start Capture</a>
          <a class="btn" href="/monitor">Monitor</a>
          <a class="btn" href="/view">View</a>
          <a class="btn danger" href="/clear">Clear Files</a>
        </div>
      </div>
    </div>
    <script>
      function startCapture(){{
        var v = document.getElementById('dur').value;
        window.location.href = '/start?duration=' + v;
      }}
    </script>
    """
    return layout("Home", body)

@app.route("/start", methods=["GET"])
def start_capture():
    global capture_thread
    if capturing:
        return layout("Capture", "<div class='card'>⚠️ Capture already running. <a class='btn' href='/status'>Status</a></div>")

    duration = request.args.get("duration", type=int)
    capture_thread = threading.Thread(target=capture_packets, args=(duration,))
    capture_thread.daemon = True
    capture_thread.start()

    body = f"""
    <div class="card">
      <h2>Capture started</h2>
      <p>Mode: {"Timer" if duration else "Manual"} {f"({duration} seconds)" if duration else ""}</p>
      <div class="btns">
        <a class="btn" href="/monitor">Monitor</a>
        <a class="btn danger" href="/stop">Stop</a>
      </div>
    </div>
    """
    return layout("Capture Started", body)

@app.route("/stop", methods=["GET"])
def stop_capture():
    global capturing
    capturing = False
    # Auto-run preprocess after stopping
    try:
        preprocess()
        notice = "Preprocessing completed."
    except Exception:
        notice = "Preprocessing failed."
    body = f"""
    <div class="card">
      <h2>🛑 Capture stopped</h2>
      <p class="muted">{notice}</p>
      <div class="btns">
        <a class="btn" href="/view">Open View</a>
        <a class="btn" href="/monitor">Monitor</a>
        <a class="btn" href="/">Home</a>
      </div>
    </div>
    """
    return layout("Stopped", body)

@app.route("/monitor", methods=["GET"])
def monitor():
    exists = os.path.exists(CAPTURE_FILE)
    size = os.path.getsize(CAPTURE_FILE) if exists else 0
    body = f"""
    <div class="card">
      <h2>📡 Monitor</h2>
      <p class="muted">Auto-refreshes every 2 seconds while providing status and controls.</p>
      <div class="grid" style="margin-top:10px">
        {kpi("Capturing", "Yes" if capturing else "No")}
        {kpi("PCAP Exists", "Yes ✅" if exists else "No ❌")}
        {kpi("PCAP Size (KB)", f"{size/1024:.1f}" if exists else "0")}
      </div>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/">Home</a>
        <a class="btn danger" href="/stop">Stop</a>
        <a class="btn" href="/view">View</a>
        <a class="btn" href="/download/pcap">Download PCAP</a>
      </div>
    </div>
    """
    return layout("Monitor", body, auto_refresh_seconds=2)

# --------- Preprocess (analytics) ---------
@app.route("/preprocess", methods=["GET"])
def preprocess():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Preprocess", "<div class='card'>❌ No capture file. <a class='btn primary' href='/start?duration=10'>Start Capture</a></div>")
    packets = rdpcap(CAPTURE_FILE)

    total_packets = len(packets)
    total_size = sum(len(pkt) for pkt in packets)
    avg_size = (total_size / total_packets) if total_packets else 0
    max_size = max((len(pkt) for pkt in packets), default=0)
    min_size = min((len(pkt) for pkt in packets), default=0)

    proto_count = Counter()
    top_src = Counter()
    top_dst = Counter()
    top_ports = Counter()

    for pkt in packets:
        if IP in pkt:
            top_src[pkt[IP].src] += 1
            top_dst[pkt[IP].dst] += 1
            # protocol
            if TCP in pkt:
                proto_count["TCP"] += 1
                top_ports[pkt[TCP].sport] += 1
                top_ports[pkt[TCP].dport] += 1
            elif UDP in pkt:
                proto_count["UDP"] += 1
                top_ports[pkt[UDP].sport] += 1
                top_ports[pkt[UDP].dport] += 1
            elif ICMP in pkt:
                proto_count["ICMP"] += 1
            else:
                proto_count["Other"] += 1

    # Save CSV summary
    with open(PREPROCESS_CSV, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Metric", "Value"])
        w.writerow(["Total Packets", total_packets])
        w.writerow(["Average Size (bytes)", f"{avg_size:.2f}"])
        w.writerow(["Max Size (bytes)", max_size])
        w.writerow(["Min Size (bytes)", min_size])
        w.writerow([])
        w.writerow(["Protocol", "Count"])
        for k, v in proto_count.items():
            w.writerow([k, v])
        w.writerow([])
        w.writerow(["Top Source IPs", "Count"])
        for ip, c in top_src.most_common(10):
            w.writerow([ip, c])
        w.writerow([])
        w.writerow(["Top Destination IPs", "Count"])
        for ip, c in top_dst.most_common(10):
            w.writerow([ip, c])
        w.writerow([])
        w.writerow(["Top Ports", "Count"])
        for p, c in top_ports.most_common(10):
            w.writerow([p, c])

    # HTML summary
    proto_rows = "".join(f"<tr><td>{p}</td><td>{c}</td></tr>" for p, c in proto_count.items())
    src_rows = "".join(f"<tr><td>{ip}</td><td>{c}</td></tr>" for ip, c in top_src.most_common(10))
    dst_rows = "".join(f"<tr><td>{ip}</td><td>{c}</td></tr>" for ip, c in top_dst.most_common(10))
    port_rows = "".join(f"<tr><td>{p}</td><td>{c}</td></tr>" for p, c in top_ports.most_common(10))

    body = f"""
    <div class="card">
      <h2>📊 Preprocessing Summary</h2>
      <div class="grid" style="margin-top:10px">
        {kpi("Total Packets", total_packets)}
        {kpi("Avg Size (B)", f"{avg_size:.1f}")}
        {kpi("Max Size (B)", max_size)}
        {kpi("Min Size (B)", min_size)}
      </div>
    </div>
    <div class="card">
      <h3>Protocol Distribution</h3>
      <table><tr><th>Protocol</th><th>Count</th></tr>{proto_rows if proto_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
    </div>
    <div class="card">
      <h3>Top Source IPs</h3>
      <table><tr><th>IP</th><th>Count</th></tr>{src_rows if src_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
    </div>
    <div class="card">
      <h3>Top Destination IPs</h3>
      <table><tr><th>IP</th><th>Count</th></tr>{dst_rows if dst_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
    </div>
    <div class="card">
      <h3>Top Ports</h3>
      <table><tr><th>Port</th><th>Count</th></tr>{port_rows if port_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/view">➡️ View Packets</a>
        <a class="btn" href="/download/preprocess">⬇️ Download Preprocess CSV</a>
        <a class="btn" href="/">Home</a>
      </div>
    </div>
    """
    return layout("Preprocess", body)

# --------- View (rich packet details) ---------
@app.route("/view", methods=["GET"])
def view_packets():
    if not os.path.exists(CAPTURE_FILE):
        return layout("View", "<div class='card'>❌ No capture file. <a class='btn primary' href='/start?duration=10'>Start Capture</a></div>")
    packets = rdpcap(CAPTURE_FILE)
    limit = request.args.get("limit", default=30, type=int)

    # Build packet table + CSV
    rows = []
    with open(VIEW_CSV, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "ID","Timestamp","Protocol",
            "Source IP","Source Class","Source Port",
            "Destination IP","Destination Class","Destination Port",
            "Length","Flags/Type","Payload Size"
        ])
        for i, pkt in enumerate(packets[:limit]):
            proto = "Other"
            src_ip = dst_ip = src_port = dst_port = None
            src_class = dst_class = "-"
            flags = "-"
            payload_len = 0
            if IP in pkt:
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                src_class = classify_ip(src_ip) if src_ip else "-"
                dst_class = classify_ip(dst_ip) if dst_ip else "-"
                if TCP in pkt:
                    proto = "TCP"; src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport; flags = str(pkt[TCP].flags); payload_len = len(pkt[TCP].payload)
                elif UDP in pkt:
                    proto = "UDP"; src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport; payload_len = len(pkt[UDP].payload)
                elif ICMP in pkt:
                    proto = "ICMP"; flags = str(pkt[ICMP].type)
            timestamp = datetime.fromtimestamp(float(pkt.time)).strftime("%Y-%m-%d %H:%M:%S")
            row = [i + 1, timestamp, proto, src_ip, src_class, src_port, dst_ip, dst_class, dst_port, len(pkt), flags, payload_len]
            rows.append(row); w.writerow(row)
    body_rows = "".join(
        f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td>{r[3]}</td><td>{r[4]}</td><td>{r[5]}</td><td>{r[6]}</td><td>{r[7]}</td><td>{r[8]}</td><td>{r[9]}</td><td>{r[10]}</td><td>{r[11]}</td></tr>"
        for r in rows
    )

    # Analytics (protocols, IPs, ports)
    proto_count = Counter(); top_src = Counter(); top_dst = Counter(); top_ports = Counter()
    for pkt in packets:
        if IP in pkt:
            top_src[pkt[IP].src] += 1; top_dst[pkt[IP].dst] += 1
            if TCP in pkt:
                proto_count["TCP"] += 1; top_ports[pkt[TCP].sport] += 1; top_ports[pkt[TCP].dport] += 1
            elif UDP in pkt:
                proto_count["UDP"] += 1; top_ports[pkt[UDP].sport] += 1; top_ports[pkt[UDP].dport] += 1
            elif ICMP in pkt:
                proto_count["ICMP"] += 1
            else:
                proto_count["Other"] += 1
    proto_rows = "".join(f"<tr><td>{p}</td><td>{c}</td></tr>" for p, c in proto_count.items())
    src_rows = "".join(f"<tr><td>{ip}</td><td>{c}</td></tr>" for ip, c in top_src.most_common(10))
    dst_rows = "".join(f"<tr><td>{ip}</td><td>{c}</td></tr>" for ip, c in top_dst.most_common(10))
    port_rows = "".join(f"<tr><td>{p}</td><td>{c}</td></tr>" for p, c in top_ports.most_common(10))

    # NLP extraction and scores
    data = extract_texts_from_pcap_cached(CAPTURE_FILE)
    domain_scores = sorted(((d, dns_lexical_score(d)) for d in data.get("dns_queries", [])), key=lambda x: x[1], reverse=True)[:20]
    url_scores = []
    for u in data.get("urls", [])[:200]:
        phish, intents = url_phishing_and_intent(u); url_scores.append((u, phish, ",".join(intents)))
    url_scores = sorted(url_scores, key=lambda x: x[1], reverse=True)[:20]
    topic_counts = Counter();
    for t in data.get("http_texts", [])[:200]:
        for topic in classify_topics(t): topic_counts[topic] += 1
    chat_samples = []
    for msg in data.get("chat_messages", [])[:20]: s, tox = sentiment_and_toxicity(msg); chat_samples.append((msg[:120], f"{s:.2f}", f"{tox:.2f}"))
    flows_scored = sorted(score_flows(list_flows(CAPTURE_FILE)), key=lambda f: f.get("anomaly", 0), reverse=True)[:20]

    dom_rows = "".join(f"<tr><td>{d}</td><td>{s:.2f}</td></tr>" for d, s in domain_scores) or "<tr><td colspan='2'>No domains</td></tr>"
    url_rows = "".join(f"<tr><td style='word-break:break-all'>{u}</td><td>{s:.2f}</td><td>{it}</td></tr>" for u, s, it in url_scores) or "<tr><td colspan='3'>No URLs</td></tr>"
    topic_rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in topic_counts.most_common()) or "<tr><td colspan='2'>No topics</td></tr>"
    chat_rows = "".join(f"<tr><td>{m}</td><td>{s}</td><td>{t}</td></tr>" for m, s, t in chat_samples) or "<tr><td colspan='3'>No messages</td></tr>"
    flow_rows = "".join(
        f"<tr><td>{i+1}</td><td>{f['timestamp']}</td><td>{f['protocol']}</td><td>{f['src']}</td><td>{f['sport']}</td><td>{f['dst']}</td><td>{f['dport']}</td><td>{f['length']}</td><td>{f['payload_len']}</td><td>{f.get('intent','-')}</td><td>{f.get('anomaly',0):.2f}</td></tr>"
        for i, f in enumerate(flows_scored)
    ) or "<tr><td colspan='11'>No flows</td></tr>"

    # Unified view UI
    body = f"""
    <div class=\"card\">
      <h2>Unified View</h2>
      <p class=\"muted\">Packet table, analytics, and NLP insights. Use links below to jump to sections.</p>
      <div class=\"btns\" style=\"margin-top:8px\">
        <a class=\"btn\" href=\"#packets\">Packets</a>
        <a class=\"btn\" href=\"#analytics\">Analytics</a>
        <a class=\"btn\" href=\"#nlp\">NLP</a>
        <a class=\"btn\" href=\"#flows\">Flows</a>
      </div>
    </div>

    <div class=\"card\" id=\"packets\">
      <h3>🔎 Packet Table</h3>
      <p class=\"muted\">Showing first {limit} packets. <a href=\"/download/view\">Download CSV</a></p>
      <div style=\"overflow:auto;\">
        <table>
          <tr>
            <th>ID</th><th>Timestamp</th><th>Protocol</th>
            <th>Source IP</th><th>Source Class</th><th>Source Port</th>
            <th>Destination IP</th><th>Destination Class</th><th>Destination Port</th>
            <th>Length</th><th>Flags/Type</th><th>Payload</th>
          </tr>
          {body_rows if body_rows else "<tr><td colspan='12'>No packets</td></tr>"}
        </table>
      </div>
    </div>

    <div class=\"card\" id=\"analytics\">
      <h3>📊 Analytics</h3>
      <div class=\"grid\" style=\"margin-top:10px\">
        <div>
          <h4>Protocol Distribution</h4>
          <table><tr><th>Protocol</th><th>Count</th></tr>{proto_rows if proto_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
        </div>
        <div>
          <h4>Top Source IPs</h4>
          <table><tr><th>IP</th><th>Count</th></tr>{src_rows if src_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
        </div>
        <div>
          <h4>Top Destination IPs</h4>
          <table><tr><th>IP</th><th>Count</th></tr>{dst_rows if dst_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
        </div>
        <div>
          <h4>Top Ports</h4>
          <table><tr><th>Port</th><th>Count</th></tr>{port_rows if port_rows else "<tr><td colspan='2'>No data</td></tr>"}</table>
        </div>
      </div>
      <div class=\"btns\" style=\"margin-top:12px\">
        <a class=\"btn\" href=\"/download/preprocess\">⬇️ Download Analytics CSV</a>
      </div>
    </div>

    <div class=\"card\" id=\"nlp\">
      <h3>🧠 NLP Insights</h3>
      <div class=\"grid\" style=\"margin-top:10px\">
        <div>
          <h4>Suspicious Domains</h4>
          <table><tr><th>Domain</th><th>Score</th></tr>{dom_rows}</table>
          <div class=\"btns\" style=\"margin-top:8px\"><a class=\"btn\" href=\"/download/nlp/domains\">⬇️ Domains CSV</a></div>
        </div>
        <div>
          <h4>Phishing-like URLs</h4>
          <table><tr><th>URL</th><th>Score</th><th>Intent</th></tr>{url_rows}</table>
          <div class=\"btns\" style=\"margin-top:8px\"><a class=\"btn\" href=\"/download/nlp/urls\">⬇️ URLs CSV</a></div>
        </div>
        <div>
          <h4>HTTP Topics</h4>
          <table><tr><th>Topic</th><th>Count</th></tr>{topic_rows}</table>
        </div>
        <div>
          <h4>Chat Sentiment/Toxicity</h4>
          <table><tr><th>Message</th><th>Sentiment</th><th>Toxicity</th></tr>{chat_rows}</table>
          <div class=\"btns\" style=\"margin-top:8px\"><a class=\"btn\" href=\"/download/nlp/chat\">⬇️ Chat CSV</a></div>
        </div>
      </div>
    </div>

    <div class=\"card\" id=\"flows\">
      <h3>Flows: Anomaly × Intent</h3>
      <div style=\"overflow:auto;\">
        <table>
          <tr>
            <th>#</th><th>Timestamp</th><th>Proto</th><th>Src</th><th>S. Port</th><th>Dst</th><th>D. Port</th><th>Len</th><th>Payload</th><th>Intent</th><th>Anomaly</th>
          </tr>
          {flow_rows}
        </table>
      </div>
      <div class=\"btns\" style=\"margin-top:12px\">
        <a class=\"btn\" href=\"/nlp/flows?page=1\">View All Flows</a>
        <a class=\"btn\" href=\"/download/nlp/flows\">⬇️ All Flows CSV</a>
      </div>
    </div>
    """
    return layout("View", body)


# --------- Sorted by size (desc) ---------
@app.route("/sorted", methods=["GET"])
def sorted_packets():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Sorted", "<div class='card'>❌ No capture file. <a class='btn primary' href='/start?duration=10'>Start Capture</a></div>")
    packets = rdpcap(CAPTURE_FILE)
    limit = request.args.get("limit", default=20, type=int)

    sorted_pkts = sorted(packets, key=lambda p: len(p), reverse=True)
    rows = []
    for i, pkt in enumerate(sorted_pkts[:limit]):
        proto = "Other"
        src_ip = dst_ip = src_port = dst_port = None
        flags = "-"
        payload_len = 0

        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            if TCP in pkt:
                proto = "TCP"
                src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
                flags = str(pkt[TCP].flags)
                payload_len = len(pkt[TCP].payload)
            elif UDP in pkt:
                proto = "UDP"
                src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
                payload_len = len(pkt[UDP].payload)
            elif ICMP in pkt:
                proto = "ICMP"
                flags = str(pkt[ICMP].type)

        timestamp = datetime.fromtimestamp(float(pkt.time)).strftime("%Y-%m-%d %H:%M:%S")

        rows.append([i+1, timestamp, proto, src_ip, src_port, dst_ip, dst_port, len(pkt), flags, payload_len])

    body_rows = "".join(
        f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td>{r[3]}</td><td>{r[4]}</td><td>{r[5]}</td><td>{r[6]}</td><td>{r[7]}</td><td>{r[8]}</td><td>{r[9]}</td></tr>"
        for r in rows
    )
    body = f"""
    <div class="card">
      <h2>📦 Largest Packets</h2>
      <p class="muted">Top {limit} packets by size (bytes).</p>
      <div style="overflow:auto;">
        <table>
          <tr>
            <th>#</th><th>Timestamp</th><th>Protocol</th><th>Source IP</th><th>S. Port</th>
            <th>Destination IP</th><th>D. Port</th><th>Length</th><th>Flags/Type</th><th>Payload</th>
          </tr>
          {body_rows if body_rows else "<tr><td colspan='10'>No packets</td></tr>"}
        </table>
      </div>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/view">⬅️ Back to View</a>
        <a class="btn" href="/">Home</a>
      </div>
    </div>
    """
    return layout("Sorted", body)

# --------- Downloads & maintenance ---------
@app.route("/download/preprocess", methods=["GET"])
def download_preprocess():
    if not os.path.exists(PREPROCESS_CSV):
        return layout("Download", "<div class='card'>❌ No preprocess CSV. <a class='btn' href='/preprocess'>Run Preprocess</a></div>")
    return send_file(PREPROCESS_CSV, as_attachment=True)

@app.route("/download/view", methods=["GET"])
def download_view():
    if not os.path.exists(VIEW_CSV):
        return layout("Download", "<div class='card'>❌ No view CSV. <a class='btn' href='/view'>Open View</a></div>")
    return send_file(VIEW_CSV, as_attachment=True)

@app.route("/download/pcap", methods=["GET"])
def download_pcap():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Download", "<div class='card'>❌ No PCAP yet. <a class='btn' href='/start?duration=10'>Start Capture</a></div>")
    return send_file(CAPTURE_FILE, as_attachment=True)

@app.route("/clear", methods=["GET"])
def clear_files():
    removed = []
    for f in [CAPTURE_FILE, VIEW_CSV, PREPROCESS_CSV]:
        if os.path.exists(f):
            try:
                os.remove(f); removed.append(f)
            except Exception:
                pass
    body = f"""
    <div class="card">
      <h2>🧹 Cleared</h2>
      <p class="muted">Removed: {", ".join(removed) if removed else "Nothing to remove."}</p>
      <div class="btns">
        <a class="btn" href="/">Home</a>
        <a class="btn primary" href="/start?duration=10">Start New Capture</a>
      </div>
    </div>
    """
    return layout("Clear", body)

# --------- Optional JSON status (automation) ---------
@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({
        "capturing": capturing,
        "pcap_exists": os.path.exists(CAPTURE_FILE),
        "view_csv_exists": os.path.exists(VIEW_CSV),
        "preprocess_csv_exists": os.path.exists(PREPROCESS_CSV),
    })

# --------- NLP Dashboard ---------
@app.route("/nlp", methods=["GET"])
def nlp_dashboard():
    if not os.path.exists(CAPTURE_FILE):
        return layout("NLP", "<div class='card'>❌ No capture file. <a class='btn primary' href='/start?duration=10'>Start Capture</a></div>")

    data = extract_texts_from_pcap_cached(CAPTURE_FILE)

    # DNS scoring
    domain_scores = sorted(((d, dns_lexical_score(d)) for d in data["dns_queries"]), key=lambda x: x[1], reverse=True)[:20]

    # URL scoring + intents
    url_scores = []
    for u in data["urls"][:200]:
        phish, intents = url_phishing_and_intent(u)
        url_scores.append((u, phish, ",".join(intents)))
    url_scores = sorted(url_scores, key=lambda x: x[1], reverse=True)[:20]

    # Topics from HTTP texts
    topic_counts = Counter()
    for t in data["http_texts"][:200]:
        for topic in classify_topics(t):
            topic_counts[topic] += 1

    # Chat sentiment/toxicity (sample)
    chat_samples = []
    for msg in data["chat_messages"][:20]:
        s, tox = sentiment_and_toxicity(msg)
        chat_samples.append((msg[:120], f"{s:.2f}", f"{tox:.2f}"))

    # Scored flows (merge anomalies and intents)
    flows_raw = list_flows(CAPTURE_FILE)
    flows_scored = sorted(score_flows(flows_raw), key=lambda f: f.get("anomaly", 0), reverse=True)
    top_flows = flows_scored[:20]

    # Summary
    summary = summarize_capture(data, domain_scores, [(u, s) for u, s, _ in url_scores])

    # Build HTML tables
    dom_rows = "".join(f"<tr><td>{d}</td><td>{s:.2f}</td></tr>" for d, s in domain_scores) or "<tr><td colspan='2'>No domains</td></tr>"
    url_rows = "".join(f"<tr><td style='word-break:break-all'>{u}</td><td>{s:.2f}</td><td>{it}</td></tr>" for u, s, it in url_scores) or "<tr><td colspan='3'>No URLs</td></tr>"
    topic_rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in topic_counts.most_common()) or "<tr><td colspan='2'>No topics</td></tr>"
    chat_rows = "".join(f"<tr><td>{m}</td><td>{s}</td><td>{t}</td></tr>" for m, s, t in chat_samples) or "<tr><td colspan='3'>No messages</td></tr>"
    flow_rows = "".join(
        f"<tr><td>{i+1}</td><td>{f['timestamp']}</td><td>{f['protocol']}</td><td>{f['src']}</td><td>{f['sport']}</td><td>{f['dst']}</td><td>{f['dport']}</td><td>{f['length']}</td><td>{f['payload_len']}</td><td>{f.get('intent','-')}</td><td>{f.get('anomaly',0):.2f}</td></tr>"
        for i, f in enumerate(top_flows)
    ) or "<tr><td colspan='11'>No flows</td></tr>"

    body = f"""
    <div class="card">
      <h2>🧠 NLP Overview</h2>
      <p class="muted">{summary}</p>
      <div class="grid" style="margin-top:10px">
        {kpi("HTTP Texts", len(data.get("http_texts", [])))}
        {kpi("DNS Queries", len(data.get("dns_queries", [])))}
        {kpi("URLs", len(data.get("urls", [])))}
        {kpi("Chat Msgs", len(data.get("chat_messages", [])))}
      </div>
    </div>
    <div class="card">
      <h3>Suspicious Domains (DNS lexical)</h3>
      <table><tr><th>Domain</th><th>Score</th></tr>{dom_rows}</table>
    </div>
    <div class="card">
      <h3>Phishing-like URLs</h3>
      <table><tr><th>URL</th><th>Score</th><th>Intent</th></tr>{url_rows}</table>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/download/nlp/urls">⬇️ Download URLs CSV</a>
      </div>
    </div>
    <div class="card">
      <h3>HTTP Topics</h3>
      <table><tr><th>Topic</th><th>Count</th></tr>{topic_rows}</table>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/download/nlp/domains">⬇️ Download Domains CSV</a>
      </div>
    </div>
    <div class="card">
      <h3>Chat Sentiment/Toxicity</h3>
      <table><tr><th>Message</th><th>Sentiment</th><th>Toxicity</th></tr>{chat_rows}</table>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/download/nlp/chat">⬇️ Download Chat CSV</a>
      </div>
    </div>
    <div class="card">
      <h3>Flows: Anomaly × Intent (Top 20)</h3>
      <div style="overflow:auto;">
        <table>
          <tr>
            <th>#</th><th>Timestamp</th><th>Proto</th><th>Src</th><th>S. Port</th><th>Dst</th><th>D. Port</th><th>Len</th><th>Payload</th><th>Intent</th><th>Anomaly</th>
          </tr>
          {flow_rows}
        </table>
      </div>
      <div class="btns" style="margin-top:12px">
        <a class="btn" href="/nlp/flows?page=1">View All Flows</a>
        <a class="btn" href="/download/nlp/anomalies">⬇️ Download Anomalies CSV</a>
        <a class="btn" href="/download/nlp/flows">⬇️ Download All Flows CSV</a>
        <a class="btn" href="/">Home</a>
      </div>
    </div>
    """
    return layout("NLP", body)


@app.route("/download/nlp/domains", methods=["GET"])
def download_nlp_domains():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Download", "<div class='card'>❌ No PCAP yet. <a class='btn' href='/start?duration=10'>Start Capture</a></div>")
    data = extract_texts_from_pcap_cached(CAPTURE_FILE)
    domain_scores = sorted(((d, dns_lexical_score(d)) for d in data.get("dns_queries", [])), key=lambda x: x[1], reverse=True)
    out_path = "nlp_domains.csv"
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Domain", "LexicalScore"])
        for d, s in domain_scores:
            w.writerow([d, f"{s:.4f}"])
    return send_file(out_path, as_attachment=True)


@app.route("/download/nlp/urls", methods=["GET"])
def download_nlp_urls():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Download", "<div class='card'>❌ No PCAP yet. <a class='btn' href='/start?duration=10'>Start Capture</a></div>")
    data = extract_texts_from_pcap_cached(CAPTURE_FILE)
    url_scores = []
    for u in data.get("urls", []):
        phish, intents = url_phishing_and_intent(u)
        url_scores.append((u, phish, ",".join(intents)))
    url_scores = sorted(url_scores, key=lambda x: x[1], reverse=True)
    out_path = "nlp_urls.csv"
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["URL", "PhishScore", "Intents"])
        for u, s, it in url_scores:
            w.writerow([u, f"{s:.4f}", it])
    return send_file(out_path, as_attachment=True)


@app.route("/download/nlp/chat", methods=["GET"])
def download_nlp_chat():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Download", "<div class='card'>❌ No PCAP yet. <a class='btn' href='/start?duration=10'>Start Capture</a></div>")
    data = extract_texts_from_pcap_cached(CAPTURE_FILE)
    out_path = "nlp_chat.csv"
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Message", "Sentiment", "Toxicity"])
        for msg in data.get("chat_messages", []):
            s, tox = sentiment_and_toxicity(msg)
            w.writerow([msg, f"{s:.4f}", f"{tox:.4f}"])
    return send_file(out_path, as_attachment=True)


@app.route("/download/nlp/anomalies", methods=["GET"])
def download_nlp_anomalies():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Download", "<div class='card'>❌ No PCAP yet. <a class='btn' href='/start?duration=10'>Start Capture</a></div>")
    data = extract_texts_from_pcap_cached(CAPTURE_FILE)
    anoms = sorted(anomaly_scores_for_sentences(data.get("flow_sentences", [])), key=lambda x: x[1], reverse=True)
    out_path = "nlp_anomalies.csv"
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["FlowSentence", "AnomalyScore", "Intent"])
        for s, a in anoms:
            w.writerow([s, f"{a:.4f}", flow_intent(s, "")])
    return send_file(out_path, as_attachment=True)


@app.route("/download/nlp/flows", methods=["GET"])
def download_nlp_flows():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Download", "<div class='card'>❌ No PCAP yet. <a class='btn' href='/start?duration=10'>Start Capture</a></div>")
    flows = score_flows(list_flows(CAPTURE_FILE))
    out_path = "nlp_flows.csv"
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Timestamp","Protocol","Src","SP","Dst","DP","Len","PayloadLen","Intent","Anomaly","Sentence"])
        for fl in flows:
            w.writerow([
                fl.get("timestamp"), fl.get("protocol"), fl.get("src"), fl.get("sport"),
                fl.get("dst"), fl.get("dport"), fl.get("length"), fl.get("payload_len"),
                fl.get("intent"), f"{fl.get('anomaly',0):.4f}", fl.get("sentence","")
            ])
    return send_file(out_path, as_attachment=True)


@app.route("/nlp/flows", methods=["GET"])
def nlp_all_flows():
    if not os.path.exists(CAPTURE_FILE):
        return layout("Flows", "<div class='card'>❌ No capture file. <a class='btn primary' href='/start?duration=10'>Start Capture</a></div>")
    page = request.args.get("page", default=1, type=int)
    page = max(1, page)
    per_page = 50
    flows = score_flows(list_flows(CAPTURE_FILE))
    total = len(flows)
    start = (page - 1) * per_page
    end = start + per_page
    subset = flows[start:end]
    rows = "".join(
        f"<tr><td>{i+start+1}</td><td>{f['timestamp']}</td><td>{f['protocol']}</td><td>{f['src']}</td><td>{f['sport']}</td><td>{f['dst']}</td><td>{f['dport']}</td><td>{f['length']}</td><td>{f['payload_len']}</td><td>{f.get('intent','-')}</td><td>{f.get('anomaly',0):.2f}</td></tr>"
        for i, f in enumerate(subset)
    ) or "<tr><td colspan='11'>No flows</td></tr>"
    # pager
    total_pages = max(1, (total + per_page - 1) // per_page)
    pager = []
    if page > 1:
        pager.append(f"<a class='btn' href='/nlp/flows?page={page-1}'>Prev</a>")
    pager.append(f"<span class='btn' style='background:#f6f8ff'>Page {page}/{total_pages}</span>")
    if page < total_pages:
        pager.append(f"<a class='btn' href='/nlp/flows?page={page+1}'>Next</a>")
    pager_html = " ".join(pager)
    body = f"""
    <div class="card">
      <h2>All Flows</h2>
      <p class="muted">Total: {total}. Showing {start+1}–{min(end,total)}.</p>
      <div style="overflow:auto;">
        <table>
          <tr>
            <th>#</th><th>Timestamp</th><th>Proto</th><th>Src</th><th>S. Port</th><th>Dst</th><th>D. Port</th><th>Len</th><th>Payload</th><th>Intent</th><th>Anomaly</th>
          </tr>
          {rows}
        </table>
      </div>
      <div class="btns" style="margin-top:12px">{pager_html} <a class="btn" href="/nlp">Back to NLP</a></div>
    </div>
    """
    return layout("All Flows", body)

if __name__ == "__main__":
    # On Windows, you may need to run PowerShell as Administrator for sniffing.
    # Optionally set host="0.0.0.0" to access from other devices on LAN.
    app.run(host="127.0.0.1", port=5000, debug=True) 
    