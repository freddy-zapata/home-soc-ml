#!/usr/bin/env python3
r"""
export_wazuh.py - Exporta eventos de wazuh-archives-* a un Parquet para el
pipeline de ML del Home SOC.

Correcciones de la auditoria 2026-10-26 (protocolo v0.2):
- Valida el scroll en CADA peticion: ante un error intermedio aborta SIN exito
  y SIN escribir el Parquet final (nada de exportaciones a medias).
- Guarda `available_at` (hora de ingesta) ademas de `event_time` (hora del
  evento), para la causalidad temporal del protocolo.
- Guarda `agent_id` y `flow_id`.
- DNS: extrae rrname de v2 (dns.rrname) y v3 (dns.queries[].rrname).
- Bytes de red SOLO desde eventos `flow` (no desde `alert`, que embebe un flow
  y duplicaria los bytes).
- Conserva el canal de Windows (`win_channel`) para distinguir EventIDs por
  canal en las features.
- Colapsa reindexaciones exactas del mismo _source con identidad completa,
  antes de aplanar; conserva procedencia y contadores de duplicacion.

Corre en el HOST (que alcanza el indexador). La clave se lee de WAZUH_PASS.

Uso (PowerShell en el host):
    $env:WAZUH_PASS="TU_CLAVE"
    python export_wazuh.py --start 2026-10-26T18:30:00Z --end 2026-10-27T06:00:00Z --out ..\..\data\raw_T0.parquet
"""
import os
import sys
import json
import argparse
import warnings
import hashlib
import tempfile
from pathlib import Path

import requests
import pandas as pd

warnings.filterwarnings("ignore")  # certificado self-signed del lab

HOST = os.environ.get("WAZUH_HOST", "https://WAZUH_MANAGER_IP:9200")
USER = os.environ.get("WAZUH_USER", "admin")
PASS = os.environ.get("WAZUH_PASS")
INDEX = "wazuh-archives-*"

NOISE = {
    "sca", "syscollector", "rootcheck", "df -P", "last -n 20",
    "netstat listening ports", "journald", "/var/log/dpkg.log", "wazuh-agent",
}


def g(d, *path, default=None):
    for k in path:
        if isinstance(d, dict) and k in d:
            d = d[k]
        else:
            return default
    return d


def source_of(location):
    if location == "EventChannel":
        return "windows"
    if location and "eve.json" in location:
        return "suricata"
    return "other"


def event_time(src, s):
    """Hora del EVENTO (no la de ingesta). Los flow de Suricata llegan ~5 min
    tarde, por eso las ventanas usan esta hora, no la de ingesta."""
    if src == "suricata":
        return g(s, "data", "flow", "start") or g(s, "data", "timestamp") or s.get("timestamp")
    if src == "windows":
        return g(s, "data", "win", "system", "systemTime") or s.get("timestamp")
    return s.get("timestamp")


def dns_query(s):
    """rrname de la consulta DNS, soportando eve v2 y v3."""
    dns = g(s, "data", "dns")
    if not isinstance(dns, dict):
        return None
    if dns.get("rrname"):
        return dns["rrname"]
    qs = dns.get("queries")
    if isinstance(qs, list) and qs and isinstance(qs[0], dict):
        return qs[0].get("rrname")
    return None


def tls_server(s):
    """TLS server identity: SNI if present, else certificate subject / SAN.
    Suricata in this lab logs cert fields (subject/subjectaltname), not sni."""
    tls = g(s, "data", "tls")
    if not isinstance(tls, dict):
        return None
    if tls.get("sni"):
        return tls["sni"]
    if tls.get("subject"):
        return tls["subject"]
    san = tls.get("subjectaltname")
    if isinstance(san, list) and san:
        return san[0]
    return None


def flatten(s):
    loc = s.get("location")
    src = source_of(loc)
    sbt = g(s, "data", "win", "eventdata", "scriptBlockText")
    etype = g(s, "data", "event_type")
    is_flow = etype in ("flow", "netflow")  # solo aqui hay bytes "reales"
    return {
        "available_at": s.get("timestamp"),       # hora de ingesta en Wazuh
        "event_time": event_time(src, s),         # hora del evento
        "source": src,
        "agent_name": g(s, "agent", "name"),
        "agent_id": g(s, "agent", "id"),
        "rule_id": g(s, "rule", "id"),
        "rule_level": g(s, "rule", "level"),
        "rule_groups": ",".join(g(s, "rule", "groups", default=[]) or []),
        # --- host (Windows / Sysmon / Security / PowerShell) ---
        "win_eventid": g(s, "data", "win", "system", "eventID"),
        "win_channel": g(s, "data", "win", "system", "channel"),
        "win_image": g(s, "data", "win", "eventdata", "image"),
        "win_parent": g(s, "data", "win", "eventdata", "parentImage"),
        "win_logontype": g(s, "data", "win", "eventdata", "logonType"),
        "win_ip": g(s, "data", "win", "eventdata", "ipAddress"),
        "ps_len": len(sbt) if sbt else 0,
        # --- red (Suricata) ---
        "suri_type": etype,
        "flow_id": g(s, "data", "flow_id"),
        "suri_src": g(s, "data", "src_ip"),
        "suri_dst": g(s, "data", "dest_ip"),
        "suri_dport": g(s, "data", "dest_port"),
        "suri_proto": g(s, "data", "proto"),
        "dns_q": dns_query(s),
        "tls_sni": tls_server(s),
        "http_host": g(s, "data", "http", "hostname"),
        "flow_toserver": g(s, "data", "flow", "bytes_toserver") if is_flow else None,
        "flow_toclient": g(s, "data", "flow", "bytes_toclient") if is_flow else None,
        "alert_sig": g(s, "data", "alert", "signature"),
        "alert_sid": g(s, "data", "alert", "signature_id"),
    }


def _check(resp, ctx):
    """Valida una respuesta del indexador; lanza si hay cualquier problema."""
    resp.raise_for_status()
    j = resp.json()
    sh = j.get("_shards", {})
    if sh.get("failed"):
        raise RuntimeError(f"{ctx}: {sh.get('failed')} shards fallaron")
    if j.get("timed_out"):
        raise RuntimeError(f"{ctx}: la consulta expiro (timed_out)")
    return j


class ExportAccumulator:
    """Conservative, export-wide replay detection before lossy flattening.

    Only equal complete canonical _source objects with Wazuh receipt identity
    are merged. Different receipt times/content stay separate. Missing identity
    stays separate too: identical model columns do not identify an event.
    """

    def __init__(self):
        self.rows = []
        self.seen = {}
        self.audit = {
            "policy": "exact-source-with-receipt-identity-v1",
            "documents_read": 0, "noise_documents": 0,
            "duplicate_documents": 0, "documents_without_identity": 0,
        }

    def add(self, hit):
        s = hit.get("_source")
        if not isinstance(s, dict) or not s:
            raise RuntimeError("Documento sin _source valido; exportacion abortada")
        self.audit["documents_read"] += 1
        if s.get("location") in NOISE:
            self.audit["noise_documents"] += 1
            return

        canonical = json.dumps(s, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":"), allow_nan=False)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        identity = [s.get("id"), s.get("timestamp"), s.get("location"),
                    g(s, "manager", "name"), g(s, "agent", "id")]
        eligible = all(isinstance(v, str) and v.strip() for v in identity)
        ref = {"index": hit.get("_index"), "id": hit.get("_id")}

        if eligible and digest in self.seen:
            row = self.rows[self.seen[digest]]
            row["meta_document_refs"].append(ref)
            row["meta_document_copies"] += 1
            self.audit["duplicate_documents"] += 1
            return
        if not eligible:
            self.audit["documents_without_identity"] += 1

        row = flatten(s)
        row.update({
            "meta_source_sha256": digest,
            "meta_document_refs": [ref],
            "meta_document_copies": 1,
            "meta_wazuh_id": s.get("id"),
            "meta_manager": g(s, "manager", "name"),
            "meta_win_record_id": g(s, "data", "win", "system", "eventRecordID"),
            "meta_win_process_guid": g(s, "data", "win", "eventdata", "processGuid"),
        })
        if eligible:
            self.seen[digest] = len(self.rows)
        self.rows.append(row)

    def to_frame(self):
        # Serialize references in raw Parquet; never expose them as model inputs.
        df = pd.DataFrame([
            {**row, "meta_document_refs": json.dumps(row["meta_document_refs"],
                                                     ensure_ascii=False)}
            for row in self.rows
        ])
        df.attrs["export_audit"] = {**self.audit, "exported_events": len(df)}
        return df


def run_export(start, end):
    """Devuelve un DataFrame con el tramo [start, end). Lanza si algo falla
    a mitad del scroll (no deja datos parciales)."""
    if not PASS:
        raise SystemExit("ERROR: falta la variable de entorno WAZUH_PASS")
    hdr = {"Content-Type": "application/json"}
    body = {"size": 2000, "query": {"range": {"timestamp": {"gte": start, "lt": end}}}}

    j = _check(requests.get(f"{HOST}/{INDEX}/_search?scroll=2m", auth=(USER, PASS),
                            verify=False, headers=hdr, data=json.dumps(body)),
               "busqueda inicial")
    sid = j.get("_scroll_id")
    accumulator = ExportAccumulator()
    try:
        while True:
            hits = j.get("hits", {}).get("hits", [])
            if not hits:
                break
            for h in hits:
                accumulator.add(h)
            if not sid:
                raise RuntimeError("scroll sin _scroll_id a mitad del recorrido")
            j = _check(requests.get(f"{HOST}/_search/scroll", auth=(USER, PASS),
                                    verify=False, headers=hdr,
                                    data=json.dumps({"scroll": "2m", "scroll_id": sid})),
                       "scroll")
            sid = j.get("_scroll_id")
    finally:
        if sid:
            try:
                requests.delete(f"{HOST}/_search/scroll", auth=(USER, PASS), verify=False,
                                headers=hdr, data=json.dumps({"scroll_id": [sid]}))
            except Exception:
                pass
    df = accumulator.to_frame()
    df.attrs["export_audit"].update({"index_pattern": INDEX,
                                    "start_inclusive": start, "end_exclusive": end})
    return df, len(df), accumulator.audit["noise_documents"]


def save_export(df, output):
    """Stage both outputs before publishing; refuse to overwrite evidence."""
    output = Path(output)
    audit_path = Path(str(output) + ".audit.json")
    if output.exists() or audit_path.exists():
        raise FileExistsError(f"Salida existente; usar otro nombre: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".export-", dir=output.parent) as tmp:
        staged = Path(tmp) / "events.parquet"
        staged_audit = Path(tmp) / "audit.json"
        df.to_parquet(staged, index=False)
        audit = {**df.attrs["export_audit"],
                 "parquet_sha256": hashlib.sha256(staged.read_bytes()).hexdigest()}
        staged_audit.write_text(json.dumps(audit, ensure_ascii=False, indent=2),
                                encoding="utf-8")
        staged.rename(output)
        try:
            staged_audit.rename(audit_path)
        except Exception:
            output.unlink()  # only the new file just published by this call
            raise
    return audit_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True, help="UTC ISO, p.ej. 2026-10-26T18:30:00Z")
    ap.add_argument("--end", required=True, help="UTC ISO (exclusivo)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    if Path(a.out).exists() or Path(a.out + ".audit.json").exists():
        ap.error("La salida ya existe; elegir otro --out para conservar evidencia")
    df, kept, dropped = run_export(a.start, a.end)   # si falla, no se escribe nada
    audit_path = save_export(df, a.out)

    print(f"OK: {kept} eventos exportados (descartados {dropped} de ruido) -> {a.out}")
    audit = df.attrs["export_audit"]
    print(f"Duplicados exactos omitidos: {audit['duplicate_documents']}")
    print(f"Documentos sin identidad suficiente, conservados: {audit['documents_without_identity']}")
    print(f"Auditoria de exportacion: {audit_path}")
    if len(df):
        print("Rango event_time:", df.event_time.min(), "->", df.event_time.max())
        print("Por fuente:")
        print(df.source.value_counts().to_string())
    else:
        print("ADVERTENCIA: 0 eventos en el rango. Revisa --start/--end (UTC).")


if __name__ == "__main__":
    main()
