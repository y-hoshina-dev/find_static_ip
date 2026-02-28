#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LAN device IP discovery utility.

Core capabilities:
- Auto-select network interface.
- Active ARP scan for IPv4 CIDRs.
- Passive ARP/NDP cache ingestion from OS neighbor tables.
- Device ranking with confidence score and explainable reasons.
- Flask web UI and JSON-friendly CLI mode.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import platform
import re
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from flask import Flask, jsonify, render_template_string, request
try:
    import netifaces
except ImportError:
    netifaces = None

try:
    from scapy.all import ARP, Ether, conf, srp

    SCAPY_AVAILABLE = True
except Exception:
    ARP = None
    Ether = None
    srp = None

    class _ScapyConfFallback:
        iface = ""
        verb = 0

    conf = _ScapyConfFallback()
    SCAPY_AVAILABLE = False

app = Flask(__name__)


HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>LAN Device Finder</title>
  <style>
    :root{
      --bg:#f4f6fb;
      --panel:#ffffff;
      --line:#d7deea;
      --ink:#172033;
      --muted:#5c6b89;
      --accent:#1f5eff;
      --ok:#0b8f47;
      --warn:#b86800;
      --bad:#ab1630;
    }
    *{box-sizing:border-box}
    body{
      margin:0;
      font-family:"Segoe UI",system-ui,-apple-system,Roboto,sans-serif;
      color:var(--ink);
      background:
        radial-gradient(1200px 350px at 20% -10%, #dde8ff 0%, transparent 60%),
        radial-gradient(1000px 300px at 90% -20%, #e4ffe9 0%, transparent 55%),
        var(--bg);
    }
    .wrap{max-width:1080px;margin:28px auto;padding:0 18px}
    .panel{
      background:var(--panel);
      border:1px solid var(--line);
      border-radius:14px;
      padding:16px;
      margin-bottom:14px;
      box-shadow:0 6px 18px rgba(18,37,70,0.05);
    }
    .topbar{
      display:flex;
      justify-content:space-between;
      align-items:flex-end;
      gap:12px;
      flex-wrap:wrap;
    }
    h1{
      margin:0 0 10px;
      font-size:1.35rem;
      letter-spacing:.01em;
    }
    h2{
      margin:0 0 8px;
      font-size:1.08rem;
      letter-spacing:.01em;
    }
    .muted{color:var(--muted);font-size:.93rem}
    .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
    input[type=text], input[type=number]{
      border:1px solid var(--line);
      border-radius:10px;
      padding:9px 10px;
      min-width:250px;
    }
    select{
      border:1px solid var(--line);
      border-radius:10px;
      padding:7px 10px;
      background:#fff;
    }
    button{
      border:0;
      border-radius:10px;
      background:var(--accent);
      color:#fff;
      padding:10px 13px;
      cursor:pointer;
      font-weight:600;
    }
    button.alt{
      background:#304059;
    }
    .tag{
      display:inline-flex;
      align-items:center;
      border:1px solid var(--line);
      background:#f8faff;
      border-radius:999px;
      padding:3px 10px;
      font-size:.86rem;
      margin-right:6px;
      margin-top:6px;
    }
    table{width:100%;border-collapse:collapse}
    th,td{
      text-align:left;
      border-bottom:1px solid #ecf0f6;
      padding:8px 6px;
      font-size:.92rem;
      vertical-align:top;
    }
    th{font-size:.84rem;color:var(--muted);font-weight:700;text-transform:uppercase}
    .score{
      display:inline-block;
      min-width:52px;
      text-align:center;
      border-radius:999px;
      padding:3px 9px;
      font-weight:700;
      font-size:.84rem;
      color:#fff;
    }
    .high{background:var(--ok)}
    .medium{background:var(--warn)}
    .low{background:var(--bad)}
    #status{margin-top:8px}
    #warnings div{
      border-left:4px solid var(--warn);
      background:#fff9ef;
      margin-top:8px;
      padding:8px 10px;
      font-size:.9rem;
    }
    #overlapPoints div{margin-top:5px}
    .langbox{display:flex;align-items:center;gap:8px}
    @media (max-width:720px){
      input[type=text], input[type=number]{min-width:100%}
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="panel">
      <div class="topbar">
        <h1 id="titleText">LAN Device Finder</h1>
        <div class="langbox">
          <span class="muted" id="langLabel">Language</span>
          <select id="langSel">
            <option value="ja">日本語</option>
            <option value="en">English</option>
          </select>
        </div>
      </div>
      <div class="muted"><span id="ifaceLabel">Interface</span>: <strong id="iface">{{ iface }}</strong></div>
      <div class="row" style="margin-top:10px;">
        <input id="cidr" type="text" placeholder="CIDR(s), e.g. 192.168.1.0/24 or comma-separated" />
        <input id="timeout" type="number" min="0.3" max="5" step="0.1" value="1.0" />
        <label><input id="ipv6" type="checkbox" /> <span id="ipv6Label">include IPv6 cache</span></label>
        <label><input id="resolve" type="checkbox" /> <span id="resolveLabel">resolve hostnames</span></label>
      </div>
      <div class="row" style="margin-top:10px;">
        <button id="autoBtn" onclick="discoverAuto()">Auto discover</button>
        <button id="customBtn" class="alt" onclick="discoverCustom()">Discover with CIDR</button>
      </div>
      <div id="status" class="muted"></div>
      <div id="meta"></div>
      <div id="warnings"></div>
    </div>

    <div class="panel">
      <h2 id="overlapTitle">Overlap Signal</h2>
      <div class="muted" id="overlapDesc"></div>
      <div id="overlapPoints"></div>
    </div>

    <div class="panel">
      <table id="results">
        <thead>
          <tr>
            <th id="thIp">IP</th>
            <th id="thMac">MAC</th>
            <th id="thHost">Host</th>
            <th id="thSource">Source</th>
            <th id="thOverlap">Overlap</th>
            <th id="thLatency">Latency</th>
            <th id="thConfidence">Confidence</th>
            <th id="thReason">Reason</th>
          </tr>
        </thead>
        <tbody></tbody>
      </table>
    </div>
  </div>

<script>
function q(id){ return document.getElementById(id); }
const defaultIface = {{ iface|tojson }};
const initialLang = {{ initial_lang|tojson }};
let currentLang = initialLang || "en";
let lastPayload = null;
let lastRequestParams = null;

const I18N = {
  en: {
    title: "LAN Device Finder",
    language: "Language",
    ifaceLabel: "Interface",
    cidrPlaceholder: "CIDR(s), e.g. 192.168.1.0/24 or comma-separated",
    includeIpv6: "include IPv6 cache",
    resolveHost: "resolve hostnames",
    autoDiscover: "Auto discover",
    discoverWithCidr: "Discover with CIDR",
    enterCidr: "enter at least one CIDR",
    statusReady: "Ready",
    statusFound: "found {count} candidate(s) in {ms} ms",
    statusError: "error: {error}",
    notFound: "(not found)",
    metaScanned: "scanned: {value}",
    metaOwnIps: "local IPs filtered: {value}",
    overlapTitle: "Overlap Signal",
    overlapDesc: "Overlap means the same IP is observed by multiple independent discovery paths.",
    overlapPoint1: "1 source: weak evidence (for example cache only).",
    overlapPoint2: "2 sources: medium confidence.",
    overlapPoint3: "3+ sources: strong candidate.",
    overlapCell: "{count} source(s)",
    thIp: "IP",
    thMac: "MAC",
    thHost: "Host",
    thSource: "Source",
    thOverlap: "Overlap",
    thLatency: "Latency",
    thConfidence: "Confidence",
    thReason: "Reason",
    confHigh: "high",
    confMedium: "medium",
    confLow: "low",
    sourceLabels: {
      arp_active: "ARP active",
      icmp_probe: "ICMP probe",
      arp_cache: "ARP cache",
      ndp_cache: "NDP cache",
    },
  },
  ja: {
    title: "LAN機器IPファインダー",
    language: "言語",
    ifaceLabel: "インターフェース",
    cidrPlaceholder: "CIDR（例: 192.168.1.0/24、複数はカンマ区切り）",
    includeIpv6: "IPv6キャッシュを含める",
    resolveHost: "ホスト名を逆引きする",
    autoDiscover: "自動検出",
    discoverWithCidr: "CIDR指定で検出",
    enterCidr: "CIDRを1つ以上入力してください",
    statusReady: "準備完了",
    statusFound: "{ms} msで {count} 件の候補を検出",
    statusError: "エラー: {error}",
    notFound: "（未検出）",
    metaScanned: "スキャン対象: {value}",
    metaOwnIps: "除外したローカルIP: {value}",
    overlapTitle: "オーバーラップ指標",
    overlapDesc: "同一IPを複数の検出経路で同時に観測できた度合いです。",
    overlapPoint1: "1ソース: 根拠が弱い（キャッシュのみ等）。",
    overlapPoint2: "2ソース: 中程度の確信度。",
    overlapPoint3: "3ソース以上: 有力候補。",
    overlapCell: "{count} ソース",
    thIp: "IP",
    thMac: "MAC",
    thHost: "ホスト名",
    thSource: "検出元",
    thOverlap: "重なり",
    thLatency: "遅延",
    thConfidence: "確信度",
    thReason: "根拠",
    confHigh: "高",
    confMedium: "中",
    confLow: "低",
    sourceLabels: {
      arp_active: "ARPアクティブ",
      icmp_probe: "ICMPプローブ",
      arp_cache: "ARPキャッシュ",
      ndp_cache: "NDPキャッシュ",
    },
  },
};

function tr(key, vars){
  const table = I18N[currentLang] || I18N.en;
  let text = table[key];
  if(text === undefined){
    text = I18N.en[key] || key;
  }
  if(!vars) return text;
  return Object.entries(vars).reduce((acc, [k, v]) => {
    return acc.replace(new RegExp(`\\\\{${k}\\\\}`, "g"), String(v));
  }, text);
}

function confidenceLabel(conf){
  if(conf === "high") return tr("confHigh");
  if(conf === "medium") return tr("confMedium");
  if(conf === "low") return tr("confLow");
  return conf || "-";
}

function sourceLabel(src){
  const labels = (I18N[currentLang] && I18N[currentLang].sourceLabels) || {};
  return labels[src] || src;
}

function applyLang(){
  document.documentElement.lang = currentLang;
  q("titleText").textContent = tr("title");
  q("langLabel").textContent = tr("language");
  q("ifaceLabel").textContent = tr("ifaceLabel");
  q("cidr").placeholder = tr("cidrPlaceholder");
  q("ipv6Label").textContent = tr("includeIpv6");
  q("resolveLabel").textContent = tr("resolveHost");
  q("autoBtn").textContent = tr("autoDiscover");
  q("customBtn").textContent = tr("discoverWithCidr");
  q("thIp").textContent = tr("thIp");
  q("thMac").textContent = tr("thMac");
  q("thHost").textContent = tr("thHost");
  q("thSource").textContent = tr("thSource");
  q("thOverlap").textContent = tr("thOverlap");
  q("thLatency").textContent = tr("thLatency");
  q("thConfidence").textContent = tr("thConfidence");
  q("thReason").textContent = tr("thReason");
  q("overlapTitle").textContent = tr("overlapTitle");
  q("overlapDesc").textContent = tr("overlapDesc");
  q("overlapPoints").innerHTML = [
    tr("overlapPoint1"),
    tr("overlapPoint2"),
    tr("overlapPoint3")
  ].map(s => `<div class="muted">- ${s}</div>`).join("");

  if(lastPayload){
    render(lastPayload);
  } else {
    q("status").textContent = tr("statusReady");
  }
}

function encodeParams(params){
  const q = new URLSearchParams();
  Object.entries(params).forEach(([k,v])=>{
    if(v === null || v === undefined || v === "") return;
    if(Array.isArray(v)){
      v.forEach(item => q.append(k, item));
    } else {
      q.append(k, String(v));
    }
  });
  return q.toString();
}

function scoreClass(conf){
  if(conf === "high") return "score high";
  if(conf === "medium") return "score medium";
  return "score low";
}

function render(payload){
  const tbody = document.querySelector("#results tbody");
  tbody.innerHTML = "";
  q("iface").textContent = payload.iface || tr("notFound");
  q("status").textContent = tr("statusFound", {count: payload.results.length, ms: payload.elapsed_ms});

  const meta = [];
  if(payload.scanned_cidrs && payload.scanned_cidrs.length){
    meta.push(tr("metaScanned", {value: payload.scanned_cidrs.join(", ")}));
  }
  if(payload.own_ips && payload.own_ips.length){
    meta.push(tr("metaOwnIps", {value: payload.own_ips.join(", ")}));
  }
  q("meta").innerHTML = meta.map(x => `<span class="tag">${x}</span>`).join("");

  q("warnings").innerHTML = (payload.warnings || []).map(w => `<div>${w}</div>`).join("");

  payload.results.forEach(r => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${r.ip}</td>
      <td>${r.mac || "-"}</td>
      <td>${r.hostname || "-"}</td>
      <td>${(r.sources || []).map(sourceLabel).join(", ") || "-"}</td>
      <td>${tr("overlapCell", {count: r.overlap_count == null ? (r.sources || []).length : r.overlap_count})}</td>
      <td>${r.rtt_ms == null ? "-" : (r.rtt_ms + " ms")}</td>
      <td><span class="${scoreClass(r.confidence)}">${r.score} (${confidenceLabel(r.confidence)})</span></td>
      <td>${(r.reasons || []).join("; ")}</td>
    `;
    tbody.appendChild(tr);
  });
}

async function discover(params){
  lastRequestParams = {...params};
  try{
    const qs = encodeParams({...params, lang: currentLang});
    const res = await fetch(`/discover?${qs}`);
    const data = await res.json();
    lastPayload = data;
    render(data);
  }catch(err){
    q("status").textContent = tr("statusError", {error: String(err)});
  }
}

function commonParams(){
  return {
    iface: defaultIface,
    include_ipv6: q("ipv6").checked ? "1" : "0",
    resolve: q("resolve").checked ? "1" : "0",
    timeout: q("timeout").value || "1.0",
  };
}

function discoverAuto(){
  discover(commonParams());
}

function discoverCustom(){
  const cidrRaw = q("cidr").value.trim();
  if(!cidrRaw){
    q("status").textContent = tr("enterCidr");
    return;
  }
  const cidrs = cidrRaw.split(",").map(x=>x.trim()).filter(Boolean);
  discover({...commonParams(), cidr: cidrs});
}

q("langSel").value = currentLang;
q("langSel").addEventListener("change", () => {
  currentLang = q("langSel").value || "en";
  applyLang();
  if(lastRequestParams){
    discover(lastRequestParams);
  }
});

applyLang();
</script>
</body>
</html>
"""


OUI_VENDOR_HINTS = {
    "00:1b:63": "Apple",
    "00:1c:b3": "Apple",
    "00:1d:d8": "Apple",
    "00:03:93": "Apple",
    "00:16:6f": "Samsung",
    "00:12:fb": "Samsung",
    "00:0c:43": "Raspberry Pi Foundation",
    "dc:a6:32": "Raspberry Pi Trading",
    "28:6c:07": "Xiaomi",
    "60:01:94": "I-O DATA",
    "74:da:38": "TP-Link",
    "b0:4e:26": "TP-Link",
    "f4:f2:6d": "Ubiquiti",
    "00:11:32": "Synology",
    "2c:f0:5d": "ASUSTek",
    "3c:52:82": "Google",
    "fc:fb:fb": "Google",
    "44:65:0d": "Amazon",
    "00:17:88": "Philips",
}

SUPPORTED_LANGS = {"en", "ja"}

SERVER_MESSAGES = {
    "en": {
        "warn_invalid_cidr": "ignored invalid CIDR: {token}",
        "warn_non_ipv4_cidr": "ignored non-IPv4 CIDR for active ARP scan: {token}",
        "warn_large_cidr": "ignored very large CIDR ({hosts} hosts): {network}",
        "warn_no_iface": "no usable network interface found",
        "warn_arp_denied": "active ARP scan denied for {cidr} (run as administrator/root)",
        "warn_arp_failed": "active ARP scan failed for {cidr}: {error}",
        "warn_arp_error": "active ARP scan error for {cidr}: {error}",
        "warn_scapy_fallback": "scapy not available: using ICMP probe fallback for active discovery",
        "warn_icmp_fallback": "using ICMP probe fallback for {cidr}",
        "warn_ping_invalid": "ping probe skipped: invalid CIDR {cidr}",
        "warn_ping_large": "ping probe skipped for large CIDR ({hosts} hosts): {cidr}",
    },
    "ja": {
        "warn_invalid_cidr": "無効なCIDRを無視しました: {token}",
        "warn_non_ipv4_cidr": "ARPアクティブ探索はIPv4のみ対応のため無視しました: {token}",
        "warn_large_cidr": "CIDRが大きすぎるため無視しました ({hosts} hosts): {network}",
        "warn_no_iface": "利用可能なネットワークインターフェースが見つかりません",
        "warn_arp_denied": "ARPアクティブ探索が拒否されました ({cidr})。管理者権限で実行してください",
        "warn_arp_failed": "ARPアクティブ探索に失敗しました ({cidr}): {error}",
        "warn_arp_error": "ARPアクティブ探索でエラーが発生しました ({cidr}): {error}",
        "warn_scapy_fallback": "scapy が利用できないため、ICMPフォールバックで探索します",
        "warn_icmp_fallback": "{cidr} はICMPフォールバックで探索しました",
        "warn_ping_invalid": "ICMP探索をスキップしました（無効なCIDR）: {cidr}",
        "warn_ping_large": "ICMP探索をスキップしました（CIDRが大きすぎます: {hosts} hosts）: {cidr}",
    },
}

REASON_MESSAGES = {
    "en": {
        "reason_arp_active": "active ARP reply",
        "reason_icmp_probe": "active ICMP reply",
        "reason_arp_cache": "present in ARP cache",
        "reason_ndp_cache": "present in NDP cache",
        "reason_mac_available": "MAC address available",
        "reason_vendor_hint": "vendor hint available",
        "reason_hostname": "reverse DNS name found",
        "reason_overlap": "detected by multiple independent sources",
    },
    "ja": {
        "reason_arp_active": "ARPアクティブ探索に応答",
        "reason_icmp_probe": "ICMPプローブに応答",
        "reason_arp_cache": "ARPキャッシュに存在",
        "reason_ndp_cache": "NDPキャッシュに存在",
        "reason_mac_available": "MACアドレス取得済み",
        "reason_vendor_hint": "MACベンダ推定あり",
        "reason_hostname": "逆引きホスト名を取得",
        "reason_overlap": "複数の独立ソースで重複検出",
    },
}


def normalize_lang(raw: Optional[str]) -> str:
    if not raw:
        return "en"
    lowered = raw.lower()
    if lowered in SUPPORTED_LANGS:
        return lowered
    if lowered.startswith("ja"):
        return "ja"
    return "en"


def message(lang: str, key: str, **kwargs: object) -> str:
    lang_norm = normalize_lang(lang)
    table = SERVER_MESSAGES.get(lang_norm, SERVER_MESSAGES["en"])
    template = table.get(key) or SERVER_MESSAGES["en"].get(key) or key
    try:
        return template.format(**kwargs)
    except Exception:
        return template


def reason_message(lang: str, code: str) -> str:
    lang_norm = normalize_lang(lang)
    table = REASON_MESSAGES.get(lang_norm, REASON_MESSAGES["en"])
    return table.get(code) or REASON_MESSAGES["en"].get(code) or code


@dataclass
class Candidate:
    ip: str
    ip_version: int
    mac: Optional[str] = None
    iface: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    rtt_ms: Optional[int] = None
    sources: Set[str] = field(default_factory=set)
    reason_codes: List[str] = field(default_factory=list)
    score: int = 0
    confidence: str = "low"

    def to_json(self, lang: str = "en") -> Dict[str, object]:
        overlap_count = len(self.sources)
        reasons = [reason_message(lang, code) for code in self.reason_codes]
        return {
            "ip": self.ip,
            "ip_version": self.ip_version,
            "mac": self.mac,
            "iface": self.iface,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "rtt_ms": self.rtt_ms,
            "sources": sorted(self.sources),
            "overlap_count": overlap_count,
            "reason_codes": self.reason_codes,
            "reasons": reasons,
            "score": self.score,
            "confidence": self.confidence,
        }


def uniq_preserve_order(values: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for value in values:
        if value not in seen:
            out.append(value)
            seen.add(value)
    return out


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    compact = re.sub(r"[^0-9A-Fa-f]", "", mac).lower()
    if len(compact) != 12:
        return None
    return ":".join(compact[i : i + 2] for i in range(0, 12, 2))


def strip_zone(ip: str) -> str:
    return ip.split("%", 1)[0]


def parse_cidr_list(raw: Sequence[str]) -> List[str]:
    tokens: List[str] = []
    for item in raw:
        if not item:
            continue
        for part in re.split(r"[,\s]+", item.strip()):
            if part:
                tokens.append(part)
    return uniq_preserve_order(tokens)


def lookup_vendor(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    key = mac.lower()[:8]
    return OUI_VENDOR_HINTS.get(key)


def resolve_hostname(ip: str) -> Optional[str]:
    try:
        host, _, _ = socket.gethostbyaddr(strip_zone(ip))
        return host
    except (socket.herror, socket.gaierror, OSError):
        return None


def ip_sort_key(ip: str) -> Tuple[int, int]:
    try:
        addr = ipaddress.ip_address(strip_zone(ip))
        return (0 if addr.version == 4 else 1, int(addr))
    except ValueError:
        return (99, 0)


def collect_host_ips() -> Set[str]:
    ips: Set[str] = set()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            value = strip_zone(info[4][0])
            ips.add(value)
    except OSError:
        pass

    # Fallback: best-effort primary IPv4 selection.
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ips.add(sock.getsockname()[0])
        sock.close()
    except OSError:
        pass

    filtered: Set[str] = set()
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            continue
        filtered.add(ip)
    return filtered


def get_default_interface() -> Optional[str]:
    if netifaces is None:
        return str(conf.iface) if getattr(conf, "iface", "") else None

    gateways = netifaces.gateways()
    default = gateways.get("default", {})
    for family in (netifaces.AF_INET, netifaces.AF_INET6):
        if family in default and len(default[family]) >= 2:
            return default[family][1]
    return None


def pick_interface(iface_hint: Optional[str] = None) -> Optional[str]:
    if netifaces is None:
        if iface_hint:
            return iface_hint
        return str(conf.iface) if getattr(conf, "iface", "") else None

    interfaces = netifaces.interfaces()
    if iface_hint and iface_hint in interfaces:
        return iface_hint

    default_iface = get_default_interface()
    candidates: List[str] = []
    for iface in interfaces:
        try:
            addrs = netifaces.ifaddresses(iface)
        except ValueError:
            continue

        if netifaces.AF_LINK not in addrs:
            continue

        has_v4 = any(
            entry.get("addr") and not entry.get("addr", "").startswith("127.")
            for entry in addrs.get(netifaces.AF_INET, [])
        )
        has_v6 = any(
            strip_zone(entry.get("addr", "")).lower() != "::1"
            for entry in addrs.get(netifaces.AF_INET6, [])
            if entry.get("addr")
        )
        if has_v4 or has_v6:
            candidates.append(iface)

    if default_iface and default_iface in candidates:
        return default_iface

    if candidates:
        return candidates[0]

    if conf.iface in interfaces:
        return conf.iface

    return interfaces[0] if interfaces else None


def get_interface_ips(iface: Optional[str]) -> Set[str]:
    if netifaces is None:
        return collect_host_ips()

    if not iface:
        return set()
    try:
        addrs = netifaces.ifaddresses(iface)
    except ValueError:
        return set()

    own: Set[str] = set()
    for entry in addrs.get(netifaces.AF_INET, []):
        ip = entry.get("addr")
        if ip:
            own.add(ip)
    for entry in addrs.get(netifaces.AF_INET6, []):
        ip = entry.get("addr")
        if ip:
            own.add(strip_zone(ip))
    return own


def interface_default_cidrs(iface: Optional[str]) -> List[str]:
    if netifaces is None:
        cidrs = []
        for ip in collect_host_ips():
            if is_ip_version(ip, 4):
                cidrs.append(str(ipaddress.ip_network(f"{ip}/24", strict=False)))
        if cidrs:
            return uniq_preserve_order(cidrs)
        return ["192.168.0.0/24", "192.168.1.0/24", "10.0.0.0/24", "172.16.0.0/24"]

    if not iface:
        return ["192.168.0.0/24", "192.168.1.0/24", "10.0.0.0/24", "172.16.0.0/24"]

    cidrs: List[str] = []
    try:
        addrs = netifaces.ifaddresses(iface)
    except ValueError:
        return ["192.168.0.0/24", "192.168.1.0/24", "10.0.0.0/24", "172.16.0.0/24"]

    for entry in addrs.get(netifaces.AF_INET, []):
        ip = entry.get("addr")
        mask = entry.get("netmask")
        if not ip:
            continue
        try:
            if mask:
                iface_obj = ipaddress.ip_interface(f"{ip}/{mask}")
                network = iface_obj.network
            else:
                network = ipaddress.ip_network(f"{ip}/24", strict=False)
        except ValueError:
            continue

        # Cap wide local networks to /24 for fast scans.
        if network.prefixlen < 24:
            network = ipaddress.ip_network(f"{ip}/24", strict=False)
        cidrs.append(str(network))

    if not cidrs:
        cidrs = ["192.168.0.0/24", "192.168.1.0/24", "10.0.0.0/24", "172.16.0.0/24"]
    return uniq_preserve_order(cidrs)


def normalize_scan_cidrs(
    raw: Sequence[str],
    iface: Optional[str],
    warnings: List[str],
    lang: str,
) -> List[str]:
    if not raw:
        return interface_default_cidrs(iface)

    normalized: List[str] = []
    for token in parse_cidr_list(raw):
        if "/" not in token:
            token = f"{token}/32"
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            warnings.append(message(lang, "warn_invalid_cidr", token=token))
            continue

        if network.version != 4:
            warnings.append(message(lang, "warn_non_ipv4_cidr", token=token))
            continue

        if network.num_addresses > 4096:
            warnings.append(
                message(
                    lang,
                    "warn_large_cidr",
                    hosts=network.num_addresses,
                    network=network,
                )
            )
            continue

        normalized.append(str(network))

    return uniq_preserve_order(normalized)


def run_command_output(command: Sequence[str]) -> str:
    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return ""
    return completed.stdout or ""


def ping_once(ip: str, timeout_sec: float) -> bool:
    timeout_ms = max(200, min(int(timeout_sec * 1000), 5000))
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        timeout_linux = max(1, int((timeout_ms + 999) / 1000))
        cmd = ["ping", "-c", "1", "-W", str(timeout_linux), ip]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=max(1.0, timeout_sec + 1.0),
        )
    except (subprocess.SubprocessError, OSError):
        return False
    return result.returncode == 0


def active_ping_probe(
    cidr: str,
    timeout_sec: float,
    max_hosts: int = 512,
) -> Tuple[List[str], Optional[Tuple[str, Dict[str, Any]]]]:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return [], ("warn_ping_invalid", {"cidr": cidr})

    if network.version != 4:
        return [], None

    hosts = [str(host) for host in network.hosts()]
    if len(hosts) > max_hosts:
        return [], ("warn_ping_large", {"cidr": cidr, "hosts": len(hosts)})
    if not hosts:
        return [], None

    responders: List[str] = []
    workers = min(64, max(8, len(hosts)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {executor.submit(ping_once, ip, timeout_sec): ip for ip in hosts}
        for future in as_completed(future_map):
            ip = future_map[future]
            try:
                if future.result():
                    responders.append(ip)
            except Exception:
                continue

    return sorted(responders, key=ip_sort_key), None


def parse_windows_arp(text: str) -> List[Tuple[str, str, Optional[str]]]:
    rows: List[Tuple[str, str, Optional[str]]] = []
    iface_ip: Optional[str] = None
    iface_pat = re.compile(r"^\s*Interface:\s+(\d+\.\d+\.\d+\.\d+)\s+---")
    row_pat = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:\-]{11,})\s+\S+")
    for line in text.splitlines():
        m_iface = iface_pat.match(line)
        if m_iface:
            iface_ip = m_iface.group(1)
            continue
        m_row = row_pat.match(line)
        if not m_row:
            continue
        ip = m_row.group(1)
        mac = normalize_mac(m_row.group(2))
        if mac:
            rows.append((ip, mac, iface_ip))
    return rows


def parse_linux_ip_neigh(text: str, ipv6: bool) -> List[Tuple[str, str, Optional[str]]]:
    rows: List[Tuple[str, str, Optional[str]]] = []
    row_pat = re.compile(
        r"^\s*([0-9A-Fa-f:.%]+)\s+dev\s+(\S+)(?:\s+lladdr\s+([0-9A-Fa-f:]{11,}))?"
    )
    for line in text.splitlines():
        m = row_pat.match(line)
        if not m:
            continue
        ip = strip_zone(m.group(1))
        mac = normalize_mac(m.group(3))
        iface = m.group(2)
        if mac and is_ip_version(ip, 6 if ipv6 else 4):
            rows.append((ip, mac, iface))
    return rows


def parse_macos_arp(text: str) -> List[Tuple[str, str, Optional[str]]]:
    rows: List[Tuple[str, str, Optional[str]]] = []
    row_pat = re.compile(r"^\?\s+\(([^)]+)\)\s+at\s+(\S+)\s+on\s+(\S+)")
    for line in text.splitlines():
        m = row_pat.match(line)
        if not m:
            continue
        ip = m.group(1)
        mac = normalize_mac(m.group(2))
        iface = m.group(3)
        if mac and is_ip_version(ip, 4):
            rows.append((ip, mac, iface))
    return rows


def parse_windows_ndp(text: str) -> List[Tuple[str, str, Optional[str]]]:
    rows: List[Tuple[str, str, Optional[str]]] = []
    iface_name: Optional[str] = None
    iface_pat = re.compile(r"^\s*Interface\s+\d+\s*:\s*(.+?)\s*$")
    row_pat = re.compile(r"^\s*([0-9A-Fa-f:%.]+)\s+([0-9A-Fa-f:\-]{11,})\s+\S+")
    for line in text.splitlines():
        m_iface = iface_pat.match(line)
        if m_iface:
            iface_name = m_iface.group(1)
            continue
        m_row = row_pat.match(line)
        if not m_row:
            continue
        ip = strip_zone(m_row.group(1))
        mac = normalize_mac(m_row.group(2))
        if mac and is_ip_version(ip, 6):
            rows.append((ip, mac, iface_name))
    return rows


def parse_macos_ndp(text: str) -> List[Tuple[str, str, Optional[str]]]:
    rows: List[Tuple[str, str, Optional[str]]] = []
    # Example:
    # fe80::1%en0 0:11:22:33:44:55 en0 permanent R
    row_pat = re.compile(r"^\s*([0-9A-Fa-f:%.]+)\s+([0-9A-Fa-f:]{11,})\s+(\S+)")
    for line in text.splitlines():
        m = row_pat.match(line)
        if not m:
            continue
        ip = strip_zone(m.group(1))
        mac = normalize_mac(m.group(2))
        iface = m.group(3)
        if mac and is_ip_version(ip, 6):
            rows.append((ip, mac, iface))
    return rows


def read_ipv4_neighbors() -> List[Tuple[str, str, Optional[str]]]:
    system = platform.system().lower()
    if system == "windows":
        return parse_windows_arp(run_command_output(["arp", "-a"]))
    if system == "linux":
        return parse_linux_ip_neigh(run_command_output(["ip", "neigh", "show"]), ipv6=False)
    if system == "darwin":
        return parse_macos_arp(run_command_output(["arp", "-an"]))
    return []


def read_ipv6_neighbors() -> List[Tuple[str, str, Optional[str]]]:
    system = platform.system().lower()
    if system == "windows":
        return parse_windows_ndp(run_command_output(["netsh", "interface", "ipv6", "show", "neighbors"]))
    if system == "linux":
        return parse_linux_ip_neigh(run_command_output(["ip", "-6", "neigh", "show"]), ipv6=True)
    if system == "darwin":
        return parse_macos_ndp(run_command_output(["ndp", "-an"]))
    return []


def is_ip_version(ip: str, version: int) -> bool:
    try:
        return ipaddress.ip_address(strip_zone(ip)).version == version
    except ValueError:
        return False


def should_keep_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(strip_zone(ip))
    except ValueError:
        return False
    if addr.is_multicast or addr.is_loopback or addr.is_unspecified:
        return False
    return True


def is_layer2_unavailable_error(message: str) -> bool:
    lowered = message.lower()
    keys = (
        "layer 2",
        "winpcap",
        "npcap",
        "libpcap",
        "pcap",
        "no such device",
    )
    return any(key in lowered for key in keys)


def ip_in_any_cidr(ip: str, cidrs: Sequence[str]) -> bool:
    try:
        addr = ipaddress.ip_address(strip_zone(ip))
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if addr.version == network.version and addr in network:
            return True
    return False


def active_arp_scan(cidr: str, iface: str, timeout: float) -> List[Tuple[str, str, Optional[int]]]:
    if not SCAPY_AVAILABLE:
        raise RuntimeError("scapy is not installed")

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
    answered, _ = srp(packet, timeout=timeout, iface=iface, verbose=0)

    found: List[Tuple[str, str, Optional[int]]] = []
    for sent, recv in answered:
        ip = recv.psrc
        mac = normalize_mac(recv.hwsrc)
        if not mac:
            continue
        rtt: Optional[int] = None
        sent_time = getattr(sent, "sent_time", None)
        recv_time = getattr(recv, "time", None)
        if isinstance(sent_time, (float, int)) and isinstance(recv_time, (float, int)):
            rtt = max(0, int((recv_time - sent_time) * 1000))
        found.append((ip, mac, rtt))
    return found


def upsert_candidate(
    db: Dict[str, Candidate],
    ip: str,
    source: str,
    iface: Optional[str] = None,
    mac: Optional[str] = None,
    rtt_ms: Optional[int] = None,
) -> Candidate:
    if ip not in db:
        version = 6 if is_ip_version(ip, 6) else 4
        db[ip] = Candidate(ip=ip, ip_version=version)
    c = db[ip]
    c.sources.add(source)
    if iface and not c.iface:
        c.iface = iface
    if mac and not c.mac:
        c.mac = mac
    if rtt_ms is not None:
        c.rtt_ms = rtt_ms if c.rtt_ms is None else min(c.rtt_ms, rtt_ms)
    return c


def score_candidate(c: Candidate) -> None:
    score = 0
    reason_codes: List[str] = []

    if "arp_active" in c.sources:
        score += 70
        reason_codes.append("reason_arp_active")
    if "icmp_probe" in c.sources:
        score += 52
        reason_codes.append("reason_icmp_probe")
    if "arp_cache" in c.sources:
        score += 30
        reason_codes.append("reason_arp_cache")
    if "ndp_cache" in c.sources:
        score += 28
        reason_codes.append("reason_ndp_cache")
    if c.mac:
        score += 5
        reason_codes.append("reason_mac_available")
    if c.vendor:
        score += 4
        reason_codes.append("reason_vendor_hint")
    if c.hostname:
        score += 4
        reason_codes.append("reason_hostname")
    if c.iface:
        score += 3

    overlap_count = len(c.sources)
    if overlap_count >= 2:
        score += min(12, (overlap_count - 1) * 6)
        reason_codes.append("reason_overlap")

    try:
        addr = ipaddress.ip_address(strip_zone(c.ip))
        if addr.version == 4 and addr.is_private:
            score += 4
        if addr.version == 4 and addr.is_link_local:
            score += 2
        if addr.version == 6 and addr.is_link_local:
            score += 2
    except ValueError:
        pass

    c.score = min(100, score)
    c.reason_codes = reason_codes
    if c.score >= 75:
        c.confidence = "high"
    elif c.score >= 45:
        c.confidence = "medium"
    else:
        c.confidence = "low"


def discover_devices(
    iface_hint: Optional[str] = None,
    cidrs: Optional[Sequence[str]] = None,
    include_ipv6: bool = False,
    resolve_names: bool = False,
    timeout: float = 1.0,
    lang: str = "en",
) -> Dict[str, object]:
    started = time.time()
    lang = normalize_lang(lang)
    warnings: List[str] = []

    iface = pick_interface(iface_hint)
    own_ips = get_interface_ips(iface)
    scan_targets = normalize_scan_cidrs(cidrs or [], iface, warnings, lang)

    db: Dict[str, Candidate] = {}

    if not iface:
        warnings.append(message(lang, "warn_no_iface"))
    else:
        scapy_warning_reported = False
        for cidr in scan_targets:
            should_try_icmp_probe = False

            if SCAPY_AVAILABLE:
                try:
                    for ip, mac, rtt in active_arp_scan(cidr=cidr, iface=iface, timeout=timeout):
                        if should_keep_ip(ip):
                            upsert_candidate(db, ip, source="arp_active", iface=iface, mac=mac, rtt_ms=rtt)
                except PermissionError:
                    warnings.append(message(lang, "warn_arp_denied", cidr=cidr))
                    should_try_icmp_probe = True
                except OSError as exc:
                    warnings.append(message(lang, "warn_arp_failed", cidr=cidr, error=exc))
                    should_try_icmp_probe = is_layer2_unavailable_error(str(exc))
                except Exception as exc:  # noqa: BLE001 - scan must be resilient
                    warnings.append(message(lang, "warn_arp_error", cidr=cidr, error=exc))
                    should_try_icmp_probe = is_layer2_unavailable_error(str(exc))
            else:
                if not scapy_warning_reported:
                    warnings.append(message(lang, "warn_scapy_fallback"))
                    scapy_warning_reported = True
                should_try_icmp_probe = True

            if should_try_icmp_probe:
                warnings.append(message(lang, "warn_icmp_fallback", cidr=cidr))
                probe_ips, probe_warning = active_ping_probe(cidr=cidr, timeout_sec=timeout)
                if probe_warning:
                    key, params = probe_warning
                    warnings.append(message(lang, key, **params))
                for ip in probe_ips:
                    if should_keep_ip(ip):
                        upsert_candidate(db, ip, source="icmp_probe", iface=iface)

    for ip, mac, row_iface in read_ipv4_neighbors():
        if not should_keep_ip(ip):
            continue
        if scan_targets and not ip_in_any_cidr(ip, scan_targets):
            continue
        upsert_candidate(db, ip, source="arp_cache", iface=row_iface, mac=mac)

    if include_ipv6:
        for ip, mac, row_iface in read_ipv6_neighbors():
            if not should_keep_ip(ip):
                continue
            upsert_candidate(db, ip, source="ndp_cache", iface=row_iface, mac=mac)

    # Filter out local host addresses.
    for own in own_ips:
        db.pop(strip_zone(own), None)
        db.pop(own, None)

    # Enrichment and scoring.
    for c in db.values():
        if not c.vendor:
            c.vendor = lookup_vendor(c.mac)
        if resolve_names:
            c.hostname = resolve_hostname(c.ip)
        score_candidate(c)

    ordered = sorted(db.values(), key=lambda x: (-x.score, ip_sort_key(x.ip)))
    elapsed_ms = int((time.time() - started) * 1000)

    return {
        "iface": iface,
        "lang": lang,
        "scanned_cidrs": scan_targets,
        "own_ips": sorted(strip_zone(ip) for ip in own_ips),
        "warnings": warnings,
        "elapsed_ms": elapsed_ms,
        "results": [c.to_json(lang=lang) for c in ordered],
    }


def read_bool_arg(name: str, default: bool = False) -> bool:
    raw = request.args.get(name)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def read_cidr_args() -> List[str]:
    items = request.args.getlist("cidr")
    single = request.args.get("cidr")
    if single and single not in items:
        items.append(single)
    return parse_cidr_list(items)


def detect_request_lang() -> str:
    hint = request.args.get("lang")
    if hint:
        return normalize_lang(hint)
    accept = (request.headers.get("Accept-Language") or "").lower()
    return "ja" if "ja" in accept else "en"


@app.route("/")
def index() -> str:
    iface = pick_interface(request.args.get("iface"))
    return render_template_string(HTML, iface=iface or "", initial_lang=detect_request_lang())


@app.route("/discover")
def discover_route():
    iface = request.args.get("iface")
    cidrs = read_cidr_args()
    lang = normalize_lang(request.args.get("lang"))
    include_ipv6 = read_bool_arg("include_ipv6", default=False)
    resolve_names = read_bool_arg("resolve", default=False)
    timeout_raw = request.args.get("timeout", "1.0")
    try:
        timeout = max(0.3, min(float(timeout_raw), 5.0))
    except ValueError:
        timeout = 1.0

    payload = discover_devices(
        iface_hint=iface,
        cidrs=cidrs,
        include_ipv6=include_ipv6,
        resolve_names=resolve_names,
        timeout=timeout,
        lang=lang,
    )
    return jsonify(payload)


@app.route("/scan_preset")
def scan_preset_compat():
    payload = discover_devices(
        iface_hint=request.args.get("iface"),
        cidrs=[],
        include_ipv6=False,
        resolve_names=False,
        lang=normalize_lang(request.args.get("lang")),
    )
    return jsonify({"results": payload["results"]})


@app.route("/scan")
def scan_compat():
    cidr = request.args.get("cidr")
    payload = discover_devices(
        iface_hint=request.args.get("iface"),
        cidrs=[cidr] if cidr else [],
        include_ipv6=False,
        resolve_names=False,
        lang=normalize_lang(request.args.get("lang")),
    )
    return jsonify({"results": payload["results"]})


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Find LAN device IP candidates.")
    parser.add_argument("--serve", action="store_true", help="run Flask web server")
    parser.add_argument("--host", default="127.0.0.1", help="Flask bind host")
    parser.add_argument("--port", type=int, default=5000, help="Flask bind port")
    parser.add_argument("--iface", help="network interface name")
    parser.add_argument("--cidr", action="append", help="scan CIDR (repeatable)")
    parser.add_argument("--include-ipv6", action="store_true", help="include IPv6 NDP cache")
    parser.add_argument("--resolve", action="store_true", help="resolve hostnames")
    parser.add_argument("--timeout", type=float, default=1.0, help="ARP timeout in seconds")
    parser.add_argument("--lang", choices=["en", "ja"], default="en", help="output language")
    parser.add_argument(
        "--json",
        default="-",
        help='write JSON result to file ("-" prints to stdout)',
    )
    return parser.parse_args(argv)


def run_cli(args: argparse.Namespace) -> int:
    payload = discover_devices(
        iface_hint=args.iface,
        cidrs=parse_cidr_list(args.cidr or []),
        include_ipv6=args.include_ipv6,
        resolve_names=args.resolve,
        timeout=max(0.3, min(float(args.timeout), 5.0)),
        lang=normalize_lang(args.lang),
    )
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.json == "-":
        print(text)
    else:
        with open(args.json, "w", encoding="utf-8") as fp:
            fp.write(text + "\n")
    return 0


def main(argv: Sequence[str]) -> int:
    conf.verb = 0
    args = parse_args(argv)

    # Keep backward compatibility: no args starts web UI.
    if args.serve or len(argv) == 0:
        app.run(host=args.host, port=args.port, debug=False)
        return 0

    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
