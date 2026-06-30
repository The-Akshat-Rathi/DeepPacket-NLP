import re
import math
from collections import Counter, defaultdict
from typing import Dict, List, Tuple

from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw
import os
from datetime import datetime


# --------- Simple caching to avoid repeated heavy reads ---------
_CACHE_PATH = None
_CACHE_DATA = None


def extract_texts_from_pcap_cached(pcap_path: str) -> Dict[str, List[str]]:
    global _CACHE_PATH, _CACHE_DATA
    try:
        mtime = os.path.getmtime(pcap_path)
    except Exception:
        return extract_texts_from_pcap(pcap_path)
    key = (pcap_path, mtime)
    if _CACHE_PATH == key and _CACHE_DATA is not None:
        return _CACHE_DATA
    data = extract_texts_from_pcap(pcap_path)
    _CACHE_PATH = key
    _CACHE_DATA = data
    return data


# --------- Flow listing with metadata ---------
def list_flows(pcap_path: str) -> List[Dict[str, str]]:
    packets = rdpcap(pcap_path)
    flows: List[Dict[str, str]] = []
    for pkt in packets:
        proto = "UDP" if UDP in pkt else ("TCP" if TCP in pkt else "OTHER")
        src = pkt[IP].src if IP in pkt else None
        dst = pkt[IP].dst if IP in pkt else None
        sport = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else None)
        dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else None)
        flags = str(pkt[TCP].flags) if TCP in pkt else (str(pkt[DNS].opcode) if pkt.haslayer(DNS) else "-")
        payload_len = 0
        if pkt.haslayer(Raw):
            try:
                payload_len = len(bytes(pkt[Raw].load))
            except Exception:
                payload_len = 0
        tokens: List[str] = []
        tokens.append(f"PROTO={proto}")
        if src: tokens.append(f"SRC={src}")
        if dst: tokens.append(f"DST={dst}")
        if sport is not None: tokens.append(f"SP={sport}")
        if dport is not None: tokens.append(f"DP={dport}")
        if TCP in pkt: tokens.append(f"F={str(pkt[TCP].flags)}")
        tokens.append(f"LEN={len(pkt)}")
        tokens.append(f"PL={min(payload_len//50, 20)}")
        ts = None
        try:
            ts = datetime.fromtimestamp(float(pkt.time)).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            ts = "-"
        flows.append({
            "timestamp": ts,
            "protocol": proto,
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "length": len(pkt),
            "flags": flags,
            "payload_len": payload_len,
            "sentence": " ".join(tokens)
        })
    return flows


def score_flows(flows: List[Dict[str, str]]) -> List[Dict[str, str]]:
    sentences = [f.get("sentence", "") for f in flows]
    scored = anomaly_scores_for_sentences(sentences)
    out: List[Dict[str, str]] = []
    for f, (s, a) in zip(flows, scored):
        f2 = dict(f)
        f2["anomaly"] = a
        f2["intent"] = flow_intent(s, "")
        out.append(f2)
    return out


# --------- Text extraction from PCAP ---------
def _safe_decode(raw_bytes: bytes) -> str:
    try:
        return raw_bytes.decode("utf-8", errors="ignore")
    except Exception:
        try:
            return raw_bytes.decode("latin-1", errors="ignore")
        except Exception:
            return ""


URL_REGEX = re.compile(r"https?://[\w\-.:%#@!~/?&=+]+", re.IGNORECASE)
HOST_HEADER_REGEX = re.compile(r"^Host:\s*(?P<host>[^\r\n]+)", re.IGNORECASE | re.MULTILINE)
HTTP_FIRST_LINE = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|HTTP/\d)\s", re.IGNORECASE)


def extract_texts_from_pcap(pcap_path: str) -> Dict[str, List[str]]:
    packets = rdpcap(pcap_path)

    http_texts: List[str] = []
    dns_queries: List[str] = []
    urls: List[str] = []
    chat_like_messages: List[str] = []
    flow_sentences: List[str] = []

    for pkt in packets:
        # DNS
        if pkt.haslayer(DNS) and pkt.getlayer(DNS).qd is not None:
            q: DNSQR = pkt[DNS].qd
            if q and q.qname:
                try:
                    domain = q.qname.decode().rstrip(".")
                except Exception:
                    domain = str(q.qname).rstrip(".")
                if domain:
                    dns_queries.append(domain)

        # TCP/UDP payloads
        raw_payload = None
        if pkt.haslayer(Raw):
            raw_payload = bytes(pkt[Raw].load)
        if not raw_payload:
            continue

        text = _safe_decode(raw_payload)
        if not text:
            continue

        # HTTP heuristics
        if HTTP_FIRST_LINE.search(text) or "Host:" in text or "HTTP/" in text:
            http_texts.append(text)
            urls.extend(URL_REGEX.findall(text))
            # also try to synthesize URL from Host + path
            host_match = HOST_HEADER_REGEX.search(text)
            if host_match:
                host = host_match.group("host").strip()
                first_line = text.splitlines()[0] if text.splitlines() else ""
                path = first_line.split(" ")
                if len(path) >= 2 and path[0] in {"GET","POST","PUT","DELETE","HEAD","OPTIONS"}:
                    urls.append(f"http://{host}{path[1]}")

        # Chat-like heuristics: look for IRC/XMPP style or JSON chat payloads
        if any(key in text.lower() for key in ["privmsg", "message", "text", "xmpp", "slack", "whatsapp", "chat"]):
            # keep short lines that look like messages
            for line in text.splitlines():
                line_stripped = line.strip()
                if 3 <= len(line_stripped) <= 500 and not line_stripped.startswith("HTTP/"):
                    chat_like_messages.append(line_stripped)

        # Flow-as-sentence representation
        tokens: List[str] = []
        proto = "UDP" if UDP in pkt else ("TCP" if TCP in pkt else "OTHER")
        tokens.append(f"PROTO={proto}")
        if IP in pkt:
            tokens.append(f"SRC={pkt[IP].src}")
            tokens.append(f"DST={pkt[IP].dst}")
        if TCP in pkt:
            tokens.append(f"SP={pkt[TCP].sport}")
            tokens.append(f"DP={pkt[TCP].dport}")
            tokens.append(f"F={str(pkt[TCP].flags)}")
        elif UDP in pkt:
            tokens.append(f"SP={pkt[UDP].sport}")
            tokens.append(f"DP={pkt[UDP].dport}")
        tokens.append(f"LEN={len(pkt)}")
        # coarsely bucket payload length
        tokens.append(f"PL={min(len(raw_payload)//50, 20)}")
        flow_sentences.append(" ".join(tokens))

    # Deduplicate while preserving order
    def dedup(seq: List[str]) -> List[str]:
        seen = set()
        out = []
        for s in seq:
            if s not in seen:
                seen.add(s); out.append(s)
        return out

    return {
        "http_texts": http_texts[:500],
        "dns_queries": dedup(dns_queries)[:500],
        "urls": dedup(urls)[:500],
        "chat_messages": chat_like_messages[:500],
        "flow_sentences": flow_sentences[:2000],
    }


# --------- DNS lexical scoring (simple heuristics) ---------
VOWELS = set("aeiou")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c/length) * math.log2(c/length) for c in counts.values())


def dns_lexical_score(domain: str) -> float:
    d = domain.lower()
    d = d.split(":")[0]
    # strip dots for ratios
    nodot = d.replace(".", "")
    length = len(nodot)
    if length == 0:
        return 0.0
    digits = sum(ch.isdigit() for ch in nodot)
    hyphens = d.count("-")
    vowels = sum(ch in VOWELS for ch in nodot)
    entropy = shannon_entropy(nodot)
    subdomains = d.count(".") + 1
    # Heuristic scoring to [0,1]
    score = 0.0
    score += min(1.0, length / 30.0) * 0.25
    score += min(1.0, digits / max(1.0, length)) * 0.2
    score += min(1.0, hyphens / 5.0) * 0.15
    score += max(0.0, (entropy - 3.5) / 2.5) * 0.25
    score += min(1.0, (subdomains - 2) / 3.0) * 0.15
    return max(0.0, min(1.0, score))


# --------- URL phishing/intent scoring ---------
PHISH_KEYWORDS = ["login", "verify", "update", "confirm", "secure", "password", "account", "payment"]
INTENT_KEYWORDS = {
    "login": ["login", "signin", "auth"],
    "payment": ["payment", "checkout", "card", "pay"],
    "account": ["account", "profile", "settings"],
    "tracking": ["track", "utm_", "analytics", "beacon"],
}


def url_phishing_and_intent(url: str) -> Tuple[float, List[str]]:
    u = url.lower()
    score = 0.0
    # long URL
    score += min(1.0, len(u) / 200.0) * 0.25
    # many subdomains
    try:
        host = re.split(r"/", u.replace("http://", "").replace("https://", ""), 1)[0]
    except Exception:
        host = u
    score += min(1.0, host.count(".") / 5.0) * 0.2
    # contains @ symbol or IP address in host
    if "@" in u:
        score += 0.2
    if re.match(r"^https?://\d+\.\d+\.\d+\.\d+", url):
        score += 0.2
    # keywords
    kw_hits = sum(k in u for k in PHISH_KEYWORDS)
    score += min(0.35, 0.1 * kw_hits)
    score = max(0.0, min(1.0, score))

    intents: List[str] = []
    for intent, kws in INTENT_KEYWORDS.items():
        if any(k in u for k in kws):
            intents.append(intent)
    if not intents:
        intents.append("other")
    return score, intents


# --------- Topic classification (keyword/TF-IDF-lite) ---------
TOPIC_KEYWORDS = {
    "auth": ["login", "token", "jwt", "oauth", "signin", "password"],
    "media": ["video", "audio", "mp4", "stream", "hls"],
    "downloads": ["download", "zip", "tar", "exe", "msi"],
    "apis": ["api", "graphql", "rest", "json", "endpoint"],
    "email": ["smtp", "mail from", "rcpt to", "subject:"]
}


def classify_topics(text: str) -> List[str]:
    t = text.lower()
    topics = [name for name, kws in TOPIC_KEYWORDS.items() if any(k in t for k in kws)]
    return topics or ["other"]


# --------- Flow anomaly scoring (token rarity) ---------
def anomaly_scores_for_sentences(sentences: List[str]) -> List[Tuple[str, float]]:
    token_counts: Counter = Counter()
    for s in sentences:
        token_counts.update(s.split())
    total = sum(token_counts.values()) or 1
    token_prob = {t: c / total for t, c in token_counts.items()}
    out: List[Tuple[str, float]] = []
    for s in sentences:
        tokens = s.split()
        # rarity = average negative log probability
        nlp = 0.0
        for t in tokens:
            p = token_prob.get(t, 1e-6)
            nlp += -math.log(max(p, 1e-9))
        score = nlp / max(1, len(tokens))
        # normalize roughly to 0..1 using a soft cap
        score = 1.0 - math.exp(-score / 5.0)
        out.append((s, max(0.0, min(1.0, score))))
    return out


# --------- Sentiment/toxicity (very light heuristic) ---------
POS_WORDS = {"great", "good", "nice", "thanks", "love", "cool"}
NEG_WORDS = {"bad", "terrible", "hate", "angry", "sad", "problem"}
PROFANITY = {"damn", "shit", "fuck"}


def sentiment_and_toxicity(text: str) -> Tuple[float, float]:
    t = text.lower()
    pos = sum(w in t for w in POS_WORDS)
    neg = sum(w in t for w in NEG_WORDS)
    sent = (pos - neg) / max(1, pos + neg)
    tox = 1.0 if any(w in t for w in PROFANITY) else 0.0
    return sent, tox


# --------- Flow intent (late fusion: meta + text) ---------
def flow_intent(meta_sentence: str, body_text: str) -> str:
    t = (meta_sentence + " " + body_text).lower()
    if any(k in t for k in [".mp4", "hls", "stream", "video"]):
        return "streaming"
    if any(k in t for k in ["upload", "download", "put", "get "]):
        return "file_transfer"
    if any(k in t for k in ["api", "graphql", "rest", "json"]):
        return "api"
    if any(k in t for k in ["login", "auth", "token"]):
        return "authentication"
    return "web_browsing"


# --------- Summary text ---------
def summarize_capture(stats: Dict[str, List[str]], top_domains: List[Tuple[str, float]], top_urls: List[Tuple[str, float]]) -> str:
    num_http = len(stats.get("http_texts", []))
    num_dns = len(stats.get("dns_queries", []))
    num_urls = len(stats.get("urls", []))
    num_chats = len(stats.get("chat_messages", []))
    lines = []
    lines.append(f"Observed {num_dns} DNS queries, {num_http} HTTP payloads, {num_urls} URLs, and {num_chats} chat-like messages.")
    if top_domains:
        dom, s = top_domains[0]
        lines.append(f"Most suspicious domain candidate: {dom} (score {s:.2f}).")
    if top_urls:
        u, s = top_urls[0]
        lines.append(f"Top phishing-like URL candidate: {u} (score {s:.2f}).")
    return " ".join(lines)


