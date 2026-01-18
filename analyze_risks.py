#!/usr/bin/env python3
import argparse
import csv
import datetime as dt
import json
import math
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

OSV_URL = "https://api.osv.dev/v1/query"

DEFAULT_ECOSYSTEMS = {
    "Gemfile.lock": "RubyGems",
}

DB_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

SCORE_FROM_SEVERITY = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 0.1,
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Analyze dependency risks using OSV and map to OWASP-like severity levels."
        )
    )
    parser.add_argument("input_csv", help="CSV from extract_deps.sh")
    parser.add_argument(
        "-o",
        "--output",
        help="Output CSV path (default: same dir as input, risks_YYYYmmdd_HHMMSS.csv)",
    )
    parser.add_argument(
        "--ecosystem-map",
        help="JSON file mapping arquivo -> ecosystem (e.g. {\"Gemfile.lock\":\"RubyGems\"})",
    )
    parser.add_argument(
        "--docker-ecosystem",
        help="Ecosystem to use for Dockerfile rows (e.g. Debian, Alpine, Ubuntu)",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Write an aggregated summary CSV by dependency/version",
    )
    parser.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="Sleep seconds between OSV requests (rate limiting)",
    )
    parser.add_argument(
        "--max-ids",
        type=int,
        default=5,
        help="Max vuln IDs to include per row (default: 5)",
    )
    return parser.parse_args()


def load_ecosystem_map(path: Optional[str]) -> Dict[str, str]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("ecosystem-map must be a JSON object")
    return data


def round_up_1_decimal(value: float) -> float:
    return math.ceil(value * 10) / 10.0


def cvss_v3_score(vector: str) -> Optional[float]:
    if not vector.startswith("CVSS:3."):
        return None
    metrics = {}
    parts = vector.split("/")
    for part in parts[1:]:
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        metrics[key] = val

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}

    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None

    av = av_map.get(metrics.get("AV"))
    ac = ac_map.get(metrics.get("AC"))
    ui = ui_map.get(metrics.get("UI"))
    c = cia_map.get(metrics.get("C"))
    i = cia_map.get(metrics.get("I"))
    a = cia_map.get(metrics.get("A"))
    if None in (av, ac, ui, c, i, a):
        return None

    if scope == "U":
        pr_map = {"N": 0.85, "L": 0.62, "H": 0.27}
    else:
        pr_map = {"N": 0.85, "L": 0.68, "H": 0.5}
    pr = pr_map.get(metrics.get("PR"))
    if pr is None:
        return None

    impact = 1 - ((1 - c) * (1 - i) * (1 - a))
    if impact <= 0:
        impact_sub = 0.0
    elif scope == "U":
        impact_sub = 6.42 * impact
    else:
        impact_sub = 7.52 * (impact - 0.029) - 3.25 * (impact - 0.02) ** 15

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        base = 0.0
    elif scope == "U":
        base = min(impact_sub + exploitability, 10.0)
    else:
        base = min(1.08 * (impact_sub + exploitability), 10.0)

    return round_up_1_decimal(base)


def parse_cvss_score(score) -> Optional[float]:
    if isinstance(score, (int, float)):
        return float(score)
    if not isinstance(score, str):
        return None
    score = score.strip()
    if score.startswith("CVSS:3."):
        return cvss_v3_score(score)
    try:
        return float(score)
    except ValueError:
        return None


def severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"


def query_osv(ecosystem: str, name: str, version: str) -> List[dict]:
    payload = {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        OSV_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read().decode("utf-8")
    parsed = json.loads(body)
    return parsed.get("vulns", []) or []


def extract_max_score(vulns: List[dict]) -> Tuple[Optional[float], str]:
    max_score = None
    source = "unknown"
    for vuln in vulns:
        for sev in vuln.get("severity", []) or []:
            score = parse_cvss_score(sev.get("score"))
            if score is None:
                continue
            if max_score is None or score > max_score:
                max_score = score
                source = "cvss"

        db_sev = vuln.get("database_specific", {}).get("severity")
        if db_sev:
            sev_key = DB_SEVERITY_MAP.get(str(db_sev).upper())
            if sev_key:
                score = SCORE_FROM_SEVERITY.get(sev_key)
                if max_score is None or score > max_score:
                    max_score = score
                    source = "db_severity"

    return max_score, source


def collect_ids(vulns: List[dict], limit: int) -> str:
    ids = []
    for vuln in vulns:
        vuln_id = vuln.get("id")
        if vuln_id:
            ids.append(str(vuln_id))
    deduped = sorted(set(ids))
    return ";".join(deduped[:limit])


def pick_ecosystem(
    arquivo: str, mapping: Dict[str, str], docker_ecosystem: Optional[str]
) -> Optional[str]:
    if arquivo in mapping:
        return mapping[arquivo]
    if arquivo == "Dockerfile" and docker_ecosystem:
        return docker_ecosystem
    return DEFAULT_ECOSYSTEMS.get(arquivo)


def main() -> int:
    args = parse_args()
    ecosystem_map = load_ecosystem_map(args.ecosystem_map)

    with open(args.input_csv, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)

    timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = os.path.dirname(args.output or args.input_csv) or "."
    output_path = args.output or os.path.join(output_dir, f"risks_{timestamp}.csv")
    summary_path = os.path.join(output_dir, f"risks_summary_{timestamp}.csv")

    cache: Dict[Tuple[str, str, str], Optional[List[dict]]] = {}
    analyzed_rows = []
    summary_map: Dict[Tuple[str, str, str], Dict[str, object]] = {}

    for row in rows:
        arquivo = (row.get("arquivo") or "").strip()
        name = (row.get("nome_dependencia") or "").strip()
        version = (row.get("versao_dependencia") or "").strip()
        ecosystem = pick_ecosystem(arquivo, ecosystem_map, args.docker_ecosystem)

        vuln_count = ""
        max_score = ""
        severity = "unknown"
        severity_source = "unknown"
        vuln_ids = ""
        status = "unknown"

        if not ecosystem:
            status = "unknown_ecosystem"
        elif not version or version == "undefined":
            status = "version_missing"
        else:
            key = (ecosystem, name, version)
            if key not in cache:
                try:
                    cache[key] = query_osv(ecosystem, name, version)
                except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError):
                    cache[key] = None
                if args.sleep > 0:
                    time.sleep(args.sleep)
            vulns = cache.get(key)
            if vulns is None:
                status = "query_error"
            elif not vulns:
                status = "no_vulns"
                vuln_count = 0
                max_score = 0.0
                severity = "none"
                severity_source = "osv"
            else:
                vuln_count = len(vulns)
                max_score_value, source = extract_max_score(vulns)
                max_score = max_score_value if max_score_value is not None else ""
                severity_source = source
                severity = severity_from_score(max_score_value)
                vuln_ids = collect_ids(vulns, args.max_ids)
                status = "ok" if max_score_value is not None else "unknown_severity"

        analyzed = {
            "nome_repo": row.get("nome_repo", ""),
            "ref": row.get("ref", ""),
            "arquivo": arquivo,
            "nome_dependencia": name,
            "versao_dependencia": version,
            "ecosystem": ecosystem or "",
            "vuln_count": vuln_count,
            "max_cvss": max_score,
            "severity": severity,
            "severity_source": severity_source,
            "vuln_ids": vuln_ids,
            "analysis_status": status,
        }
        analyzed_rows.append(analyzed)

        if args.summary and ecosystem and version and version != "undefined":
            summary_key = (ecosystem, name, version)
            entry = summary_map.get(summary_key)
            if not entry:
                entry = {
                    "ecosystem": ecosystem,
                    "nome_dependencia": name,
                    "versao_dependencia": version,
                    "severity": severity,
                    "max_cvss": max_score,
                    "vuln_count": vuln_count,
                    "repos": set(),
                }
                summary_map[summary_key] = entry
            entry["repos"].add(row.get("nome_repo", ""))
            if isinstance(max_score, (int, float)):
                existing = entry.get("max_cvss")
                if not isinstance(existing, (int, float)) or max_score > existing:
                    entry["max_cvss"] = max_score
                    entry["severity"] = severity

    fieldnames = [
        "nome_repo",
        "ref",
        "arquivo",
        "nome_dependencia",
        "versao_dependencia",
        "ecosystem",
        "vuln_count",
        "max_cvss",
        "severity",
        "severity_source",
        "vuln_ids",
        "analysis_status",
    ]
    with open(output_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in analyzed_rows:
            writer.writerow(row)

    if args.summary:
        summary_fields = [
            "ecosystem",
            "nome_dependencia",
            "versao_dependencia",
            "severity",
            "max_cvss",
            "vuln_count",
            "repo_count",
            "repos",
        ]
        with open(summary_path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=summary_fields)
            writer.writeheader()
            for entry in summary_map.values():
                repos = sorted(r for r in entry["repos"] if r)
                writer.writerow(
                    {
                        "ecosystem": entry["ecosystem"],
                        "nome_dependencia": entry["nome_dependencia"],
                        "versao_dependencia": entry["versao_dependencia"],
                        "severity": entry["severity"],
                        "max_cvss": entry["max_cvss"],
                        "vuln_count": entry["vuln_count"],
                        "repo_count": len(repos),
                        "repos": ";".join(repos),
                    }
                )

    print(f"CSV generated: {output_path}", file=sys.stderr)
    if args.summary:
        print(f"Summary CSV generated: {summary_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
