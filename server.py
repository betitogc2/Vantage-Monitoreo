#!/usr/bin/env python3
"""
Vantage Monitor — Servidor HTTP y Motor de Telemetría NOC
Coordinación de Ingeniería de Postproducción — TelevisaUnivision San Ángel

Puerto por defecto: 127.0.0.1:8100 (Ruta pública en Gateway Nginx: /vantage/)
"""

import io
import json
import mimetypes
import os
import re
import socketserver
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

from collector import SNAPSHOT_FILE, collect_cluster_telemetry
from snmp_live import SnmpLivePoller

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORTAL_INDEX_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "Master-Portal-Index"))
if not os.path.isdir(PORTAL_INDEX_DIR) and os.path.isdir(r"C:\INDEX"):
    PORTAL_INDEX_DIR = r"C:\INDEX"

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", 8100))
AUTO_SCAN_INTERVAL_SEC = int(os.environ.get("VANTAGE_SCAN_INTERVAL", 300))

BLOCKED_EXTS = {
    ".py", ".pyc", ".ps1", ".bat", ".sh", ".db", ".sqlite", ".sqlite3",
    ".wal", ".shm", ".env", ".key", ".bak", ".log"
}
BLOCKED_FILES = {"secrets.json", "vantage_snapshot.json", "vantage_history.db"}

_state_lock = threading.Lock()
_scan_state = {
    "scanning": False,
    "started_at": None,
    "finished_at": None,
    "last_error": None,
    "logs": [],
}
_cached_payload = None
_cached_mtime = 0.0
_snmp_poller = SnmpLivePoller(interval_sec=5.0, history_len=60)


def _append_scan_log(level, message):
    ts = datetime.now().strftime("%H:%M:%S")
    with _state_lock:
        _scan_state["logs"].append({
            "ts": ts,
            "level": level,
            "msg": message,
        })
        if len(_scan_state["logs"]) > 250:
            _scan_state["logs"] = _scan_state["logs"][-250:]


def _load_cached_snapshot():
    global _cached_payload, _cached_mtime
    if os.path.exists(SNAPSHOT_FILE):
        try:
            mtime = os.path.getmtime(SNAPSHOT_FILE)
            if _cached_payload is not None and mtime <= _cached_mtime:
                return _cached_payload
            with open(SNAPSHOT_FILE, "r", encoding="utf-8") as f:
                _cached_payload = json.load(f)
                _cached_mtime = mtime
                return _cached_payload
        except Exception:
            pass
    return _cached_payload


def trigger_async_scan(reason="manual"):
    with _state_lock:
        if _scan_state["scanning"]:
            return False
        _scan_state["scanning"] = True
        _scan_state["started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _scan_state["finished_at"] = None
        _scan_state["last_error"] = None
        _scan_state["logs"] = []

    def _worker():
        global _cached_payload, _cached_mtime
        _append_scan_log("info", f"Iniciando escaneo del clúster Vantage (origen: {reason})...")
        try:
            data = collect_cluster_telemetry(log_cb=_append_scan_log)
            with _state_lock:
                _cached_payload = data
                _cached_mtime = os.path.getmtime(SNAPSHOT_FILE) if os.path.exists(SNAPSHOT_FILE) else time.time()
                _scan_state["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        except Exception as e:
            _append_scan_log("err", f"Error crítico durante escaneo: {e}")
            with _state_lock:
                _scan_state["last_error"] = str(e)
                _scan_state["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        finally:
            with _state_lock:
                _scan_state["scanning"] = False

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return True


def _scheduler_loop():
    # Si no hay snapshot al arrancar, lanzar escaneo inicial inmediato
    if _load_cached_snapshot() is None:
        trigger_async_scan(reason="startup")
    while True:
        time.sleep(AUTO_SCAN_INTERVAL_SEC)
        trigger_async_scan(reason="auto_5m")


def build_excel_report(payload):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    hdr_fill = PatternFill("solid", fgColor="1A1C21")
    brand_fill = PatternFill("solid", fgColor="000000")
    accent_fill = PatternFill("solid", fgColor="FF5900")
    zebra_fill = PatternFill("solid", fgColor="F8FAFC")
    crit_fill = PatternFill("solid", fgColor="FEE2E2")
    warn_fill = PatternFill("solid", fgColor="FEF3C7")
    ok_fill = PatternFill("solid", fgColor="DCFCE7")

    f_title = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    f_sub = Font(name="Calibri", size=10, bold=True, color="FF5900")
    f_th = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    f_td = Font(name="Calibri", size=10, color="111827")
    f_bold = Font(name="Calibri", size=10, bold=True, color="111827")

    thin = Side(border_style="thin", color="D1D5DB")
    bdr = Border(left=thin, right=thin, top=thin, bottom=thin)

    def style_sheet_header(ws, title_text, subtitle_text, ncols):
        ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=ncols)
        ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=ncols)
        c1 = ws.cell(row=1, column=1, value=title_text)
        c2 = ws.cell(row=2, column=1, value=subtitle_text)
        c1.font = f_title
        c2.font = f_sub
        for col in range(1, ncols + 1):
            ws.cell(row=1, column=col).fill = brand_fill
            ws.cell(row=2, column=col).fill = brand_fill
        ws.row_dimensions[1].height = 24
        ws.row_dimensions[2].height = 18

    def write_table(ws, start_row, headers, rows):
        for idx, h in enumerate(headers, start=1):
            c = ws.cell(row=start_row, column=idx, value=h)
            c.font = f_th
            c.fill = hdr_fill
            c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            c.border = bdr
        ws.row_dimensions[start_row].height = 22

        for r_offset, row_vals in enumerate(rows, start=1):
            r_idx = start_row + r_offset
            for c_idx, val in enumerate(row_vals, start=1):
                cell = ws.cell(row=r_idx, column=c_idx, value=val)
                cell.font = f_td
                cell.border = bdr
                if r_offset % 2 == 0:
                    cell.fill = zebra_fill
                cell.alignment = Alignment(vertical="center", wrap_text=False)

        for col_idx in range(1, len(headers) + 1):
            col_letter = get_column_letter(col_idx)
            max_len = len(str(headers[col_idx - 1]))
            for r_idx in range(start_row + 1, start_row + 1 + min(len(rows), 250)):
                v = ws.cell(row=r_idx, column=col_idx).value
                if v is not None:
                    max_len = max(max_len, min(62, len(str(v))))
            ws.column_dimensions[col_letter].width = max(12, max_len + 4)

    s = payload.get("summary", {})
    lic = payload.get("domain_diagnostics", {}).get("license", {})
    dbh = payload.get("domain_diagnostics", {}).get("database", {})

    # Hoja 1: Resumen Ejecutivo y Alertas
    ws1 = wb.active
    ws1.title = "Resumen Ejecutivo"
    style_sheet_header(
        ws1,
        "TELEVISAUNIVISION SAN ÁNGEL · VANTAGE MONITOR",
        f"Corte de Telemetría: {payload.get('updated_at', '--')} · Dominio {s.get('domain_host', 'VANTAGE-DB-SNA')} ({s.get('vantage_version', '')})",
        4,
    )
    peaks = ", ".join(f"{p['label']} ({p['total_jobs']} jobs)" for p in (s.get("peak_hours") or []))
    valleys = ", ".join(f"{v['label']} ({v['total_jobs']} jobs)" for v in (s.get("valley_hours") or []))
    bn = s.get("busiest_node") or {}
    kpi_rows = [
        ["Equipos Online (Clúster)", f"{s.get('servers_online',0)} / {s.get('servers_total',5)}", "Servicios SOA Vantage Activos", f"{s.get('soa_services_online',0)} / {s.get('soa_services_total',0)}"],
        ["Trabajos Procesados (30d)", s.get("jobs_30d", 0), "Tasa de Éxito Global (30d)", f"{s.get('success_rate_30d', 100)}%"],
        ["Tiempo de Procesamiento (30d)", f"{s.get('compute_hours_30d', 0)} h", "Trabajos Fallidos (30d)", s.get("failed_30d", 0)],
        ["Workflows Totales / Online", f"{s.get('workflows_total',0)} ({s.get('workflows_online',0)} Online)", "Workflows Recientes (<= 7d)", s.get("workflows_recent_7d", 0)],
        ["Workflows Sin Uso > 30 / > 90 días", f"{s.get('workflows_unused_30d', 0)} / {s.get('workflows_unused_90d', 0)}", "Online Sin Uso (Candidatos a Apagar)", f"{s.get('workflows_online_unused_30d', 0)} (>90d: {s.get('workflows_online_unused_90d', 0)})"],
        ["Horas de Mayor Uso (Pico)", peaks or "--", "Horas de Menor Uso (Valle)", valleys or "--"],
        ["Nodo con Mayor Carga (30d)", f"{bn.get('hostname','--')} ({bn.get('compute_hours_30d',0)} h · {bn.get('share_pct',0)}%)", "GPUs NVIDIA Online", f"{s.get('gpus_total',0)} GPUs ({s.get('gpu_avg_temp_c',0)} °C prom.)"],
        ["Esquema Licencia Vantage", f"{lic.get('expiration','Perpetua')} ({lic.get('max_machines',4)} nodos · {lic.get('features_count',0)} módulos)", "Vencimiento Mantenimiento", f"{lic.get('maintenance_expiration','--')} ({lic.get('days_to_maintenance_expiration','--')} días)"],
        ["Base SQL Vantage (.mdf / .ldf)", f"{dbh.get('mdf_gb',0)} GB / {dbh.get('ldf_gb',0)} GB", "Último Backup Completo SQL", f"{dbh.get('last_full_backup','--')}"],
    ]
    write_table(ws1, 4, ["Indicador", "Valor", "Indicador Secundario", "Valor"], kpi_rows)

    alert_rows = [
        [a.get("severity", "").upper(), a.get("category", ""), a.get("host", ""), f"{a.get('title','')} — {a.get('detail','')}"]
        for a in (payload.get("alerts") or [])
    ]
    if alert_rows:
        write_table(ws1, 16, ["Severidad", "Categoría", "Equipo", "Detalle del Hallazgo"], alert_rows)
        for idx, a in enumerate(payload.get("alerts") or [], start=17):
            sev_cell = ws1.cell(row=idx, column=1)
            sev_cell.font = f_bold
            if a.get("severity") == "critical":
                sev_cell.fill = crit_fill
            elif a.get("severity") == "warning":
                sev_cell.fill = warn_fill

    # Hoja 2: Uso por Hora y Mapa 7x24
    ws2 = wb.create_sheet("Uso por Hora")
    style_sheet_header(ws2, "DISTRIBUCIÓN HORARIA DE CARGA Y VENTANAS DE MANTENIMIENTO", "Zona horaria local CDMX (CST -06:00)", 7)
    h_rows = [
        [
            h["range_label"], h["total_jobs"], h["avg_daily_jobs"],
            h["completed_jobs"], h["failed_jobs"], h["compute_hours"], h["avg_daily_compute_min"]
        ]
        for h in (payload.get("hourly_24") or [])
    ]
    write_table(ws2, 4, ["Franja Horaria", "Jobs Acumulados", "Prom. Jobs / Día", "Completados", "Fallidos", "Tiempo Procesamiento Total (h)", "Prom. Minutos / Día"], h_rows)

    # Hoja 3: Categorías Vantage
    ws_cat = wb.create_sheet("Categorías Vantage")
    style_sheet_header(ws_cat, "DESGLOSE DE DEMANDA Y TIEMPO DE PROCESAMIENTO POR CATEGORÍA DE VANTAGE", "Volumen de jobs, tiempo de procesamiento acumulado, tasa de éxito y workflows encendidos sin uso", 11)
    cat_rows = [
        [
            c.get("name"),
            c.get("workflows_total", 0),
            c.get("workflows_online", 0),
            c.get("workflows_online_unused", 0),
            c.get("jobs_24h", 0),
            c.get("jobs_7d", 0),
            c.get("jobs_30d", 0),
            c.get("failed_30d", 0),
            f"{c.get('success_rate_30d_pct')}%" if c.get("success_rate_30d_pct") is not None else "--",
            c.get("compute_hours_30d", 0.0),
            f"{c.get('share_compute_30d_pct', 0.0)}%",
        ]
        for c in (payload.get("categories") or [])
    ]
    write_table(ws_cat, 4, [
        "Categoría", "Workflows Totales", "Online", "Online Sin Uso (>30d)",
        "Jobs 24h", "Jobs 7d", "Jobs 30d", "Fallos 30d", "Éxito 30d",
        "Tiempo Procesamiento 30d (h)", "% Tiempo Clúster"
    ], cat_rows)

    # Hoja 4: Nodos y GPUs
    ws3 = wb.create_sheet("Nodos y GPUs")
    style_sheet_header(ws3, "INVENTARIO Y CARGA DE SERVIDORES VANTAGE / LIGHTSPEED G10", "Telemetría física WinRM + Carga acumulada SQL + GPUs NVIDIA", 14)
    n_rows = []
    for n in (payload.get("nodes") or []):
        c_str = f"{n['c_drive']['FreeGB']}/{n['c_drive']['SizeGB']} GB ({n['c_drive']['UsedPct']}%)" if n.get("c_drive") else "--"
        d_str = f"{n['d_drive']['FreeGB']}/{n['d_drive']['SizeGB']} GB ({n['d_drive']['UsedPct']}%)" if n.get("d_drive") else "--"
        gpu_str = " | ".join(f"GPU{g['index']} {g['name']} ({g['mode']}, {g['util_pct']}%, {g['temp_c']}°C)" for g in (n.get("gpus") or [])) or "N/A"
        osd = n.get("os_disk") or {}
        n_rows.append([
            n.get("hostname"), n.get("ip"), n.get("role"),
            "ONLINE" if n.get("online") else "OFFLINE",
            f"{n.get('cpu_pct',0)}%",
            f"{n.get('ram_free_gb',0)} / {n.get('ram_total_gb',0)} GB",
            f"{n.get('soa_services_online',0)}/{n.get('soa_services_total',0)}",
            n.get("actions_30d", 0),
            n.get("compute_hours_30d", 0.0),
            f"{n.get('cluster_share_pct',0)}%",
            c_str, d_str,
            f"{osd.get('serial','--')} ({osd.get('io_errors_total',0)} err I/O)",
            gpu_str,
        ])
    write_table(ws3, 4, [
        "Hostname", "IP", "Rol", "Estado", "CPU Actual", "RAM Libre/Total",
        "Servicios SOA", "Acciones (30d)", "Tiempo Procesamiento 30d (h)", "% Carga Clúster",
        "Disco C: (Libre/Total)", "Disco D: Media", "SSD Arranque (iaStorE)", "GPUs NVIDIA"
    ], n_rows)

    # Hoja 5: Servicios Vantage por Nodo
    ws_svc = wb.create_sheet("Servicios por Nodo")
    style_sheet_header(ws_svc, "ESTADÍSTICA DE SERVICIOS VANTAGE Y ACCIONES POR NODO LIGHTSPEED", "Desglose real de tiempo de procesamiento y ejecuciones (p. ej. Flip64 -> Vantage Transcode, DIVA, Avid, Analysis)", 10)
    svc_rows = [
        [
            r.get("node"), r.get("service_label"), r.get("action"),
            r.get("exec_24h", 0), r.get("exec_7d", 0), r.get("exec_30d", 0),
            r.get("hours_24h", 0.0), r.get("hours_7d", 0.0), r.get("hours_30d", 0.0),
            r.get("fail_30d", 0),
        ]
        for r in (payload.get("service_stats", {}).get("by_node_action") or [])
    ]
    write_table(ws_svc, 4, [
        "Nodo Lightspeed", "Servicio Vantage", "Acción Vantage",
        "Ejecuciones 24h", "Ejecuciones 7d", "Ejecuciones 30d",
        "Tiempo Proc. 24h (h)", "Tiempo Proc. 7d (h)", "Tiempo Proc. 30d (h)", "Fallos 30d"
    ], svc_rows)

    # Hoja 6: Auditoría de Workflows
    ws4 = wb.create_sheet("Auditoría Workflows")
    style_sheet_header(ws4, "CATÁLOGO COMPLETO Y AUDITORÍA DE USO DE WORKFLOWS", "Clasificación activa, servicios Vantage utilizados, candidatos Online sin uso (>30d) e inactivos", 15)
    bucket_labels = {
        "active_7d": "Activo (<= 7 días)",
        "active_30d": "Usado (8–30 días)",
        "unused_30d": "Sin uso > 30 días (31–90d)",
        "unused_90d": "Sin uso > 90 días",
    }
    wf_rows = [
        [
            w.get("name"), w.get("category"), w.get("state_label"),
            ", ".join(
                f"{sv['service_label']} ({'/'.join(a['name'] for a in sv.get('actions', [])[:2])})"
                for sv in (w.get("vantage_services") or []) if not sv.get("is_core")
            ) or "Workflow Logic",
            "SÍ (Candidato a apagar)" if w.get("is_online_unused") else "No",
            bucket_labels.get(w.get("bucket"), w.get("bucket")),
            w.get("days_inactive"), w.get("last_job_at") or "Sin ejecución registrada",
            w.get("updated_at") or "--",
            w.get("jobs_24h", 0), w.get("jobs_7d", 0), w.get("jobs_30d", 0),
            w.get("failed_30d", 0), w.get("compute_hours_30d", 0.0),
            ", ".join(f"{nu['node']} ({nu['compute_hours_30d']}h)" for nu in (w.get("nodes_used") or [])) or "--",
        ]
        for w in (payload.get("workflows") or [])
    ]
    write_table(ws4, 4, [
        "Workflow", "Categoría", "Estado Vantage", "Servicios Vantage (Acciones)",
        "Online Sin Uso (>30d)", "Clasificación de Uso",
        "Días Inactivo", "Última Ejecución", "Última Modificación",
        "Jobs 24h", "Jobs 7d", "Jobs 30d", "Fallos 30d", "Tiempo Proc. 30d (h)", "Nodos de Ejecución"
    ], wf_rows)

    # Hoja 5: Fallos Recientes y Bitácora SOA
    ws5 = wb.create_sheet("Fallos y Bitácora")
    style_sheet_header(ws5, "TRABAJOS FALLIDOS RECIENTES Y EVENTOS DEL DOMINIO SOA", "Últimos eventos registrados en VANTAGE-DB-SNA", 6)
    fail_rows = [
        [j.get("updated"), j.get("job_name"), j.get("workflow_name"), j.get("category"), j.get("run_sec"), j.get("queue_sec")]
        for j in (payload.get("jobs", {}).get("recent_failed") or [])
    ]
    write_table(ws5, 4, ["Fecha / Hora", "Archivo / Job", "Workflow", "Categoría", "Duración (s)", "Cola (s)"], fail_rows or [["--", "Sin trabajos fallidos recientes", "--", "--", 0, 0]])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class VantageRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Silenciar ruido de polling frecuente
        pass

    def _send_json(self, status_code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, file_path, cache_header="no-cache"):
        if not os.path.isfile(file_path):
            self.send_error(404, "Archivo no encontrado")
            return
        ctype, _ = mimetypes.guess_type(file_path)
        if file_path.endswith(".woff2"):
            ctype = "font/woff2"
        elif file_path.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif file_path.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif file_path.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        with open(file_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache_header)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _normalize_path(self):
        parsed = urlparse(self.path)
        p = parsed.path
        # Soportar tanto acceso raíz en localhost:8100/ como prefijo /vantage/ detrás de Nginx
        if p == "/vantage":
            p = "/"
        elif p.startswith("/vantage/"):
            p = p[len("/vantage"):]
        return p, parse_qs(parsed.query)

    def do_GET(self):
        path, _ = self._normalize_path()

        # Bloqueo estricto de archivos sensibles / ocultos
        base_name = os.path.basename(path.strip("/"))
        _, ext = os.path.splitext(base_name.lower())
        if base_name.startswith(".") or base_name in BLOCKED_FILES or ext in BLOCKED_EXTS:
            self._send_json(403, {"error": "Acceso denegado a recurso protegido."})
            return

        if path in ("/", "/index.html"):
            self._serve_file(os.path.join(BASE_DIR, "index.html"), cache_header="no-store")
            return

        if path == "/api/data":
            snap = _load_cached_snapshot()
            with _state_lock:
                scanning = _scan_state["scanning"]
                last_err = _scan_state["last_error"]
            if snap is None:
                if not scanning:
                    trigger_async_scan(reason="first_request")
                self._send_json(200, {
                    "status": "initializing",
                    "scanning": True,
                    "message": "Recolectando telemetría inicial de los 5 servidores Vantage...",
                })
                return
            resp = dict(snap)
            resp["scanning"] = scanning
            resp["last_scan_error"] = last_err
            resp["snmp_live"] = _snmp_poller.get_snapshot()
            resp["sso_user"] = self.headers.get("X-TU-User") or "localhost"
            resp["sso_role"] = self.headers.get("X-TU-Role") or "admin"
            self._send_json(200, resp)
            return

        if path == "/api/snmp":
            self._send_json(200, _snmp_poller.get_snapshot())
            return

        if path == "/api/scan/log":
            with _state_lock:
                self._send_json(200, {
                    "scanning": _scan_state["scanning"],
                    "started_at": _scan_state["started_at"],
                    "finished_at": _scan_state["finished_at"],
                    "last_error": _scan_state["last_error"],
                    "logs": list(_scan_state["logs"]),
                })
            return

        if path == "/api/scan":
            started = trigger_async_scan(reason="manual_get")
            self._send_json(200, {"ok": True, "started": started, "scanning": True})
            return

        if path.startswith("/api/export/"):
            snap = _load_cached_snapshot()
            if not snap:
                self._send_json(503, {"error": "Aún no hay telemetría disponible para exportar."})
                return
            xlsx_bytes = build_excel_report(snap)
            safe_ts = datetime.now().strftime("%Y%m%d_%H%M")
            fname = f"Vantage_Monitor_SanAngel_{safe_ts}.xlsx"
            fname = re.sub(r'[^A-Za-z0-9._-]', '_', fname)
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(xlsx_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(xlsx_bytes)
            return

        # Recursos compartidos offline desde Master-Portal-Index cuando se ejecuta en localhost
        if path == "/brand-shared.css":
            shared_css = os.path.join(PORTAL_INDEX_DIR, "brand-shared.css")
            if os.path.isfile(shared_css):
                self._serve_file(shared_css, cache_header="public, max-age=300")
                return

        if path in ("/favicon_vantage.png", "/favicon.ico", "/favicon.png"):
            fav_custom = os.path.join(BASE_DIR, "favicon_vantage.png")
            if os.path.isfile(fav_custom):
                self._serve_file(fav_custom, cache_header="public, max-age=86400")
                return

        if path == "/favicon_tu.png":
            fav = os.path.join(PORTAL_INDEX_DIR, "favicon_tu.png")
            if os.path.isfile(fav):
                self._serve_file(fav, cache_header="public, max-age=86400")
                return

        if path.startswith("/fonts/"):
            rel_font = os.path.normpath(path.lstrip("/"))
            if not rel_font.startswith("fonts"):
                self.send_error(403)
                return
            font_file = os.path.join(PORTAL_INDEX_DIR, rel_font)
            if os.path.isfile(font_file):
                self._serve_file(font_file, cache_header="public, max-age=604800")
                return

        if path == "/auth/sso_widget.js":
            # En localhost sin Gateway Nginx devolver stub limpio; en producción Nginx sirve Portal-Auth :8079
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"/* Localhost standalone mode: SSO widget managed by Gateway in prod */\n")
            return

        # Archivos estáticos propios (logo.png, chart.umd.min.js, xlsx*.js)
        clean_rel = os.path.normpath(path.lstrip("/"))
        if ".." in clean_rel or clean_rel.startswith("/"):
            self.send_error(403)
            return
        local_target = os.path.join(BASE_DIR, clean_rel)
        if os.path.isfile(local_target):
            self._serve_file(local_target, cache_header="public, max-age=3600")
            return

        self.send_error(404, "Recurso no encontrado")

    def do_POST(self):
        path, _ = self._normalize_path()
        if path == "/api/scan":
            started = trigger_async_scan(reason="manual_ui")
            self._send_json(200, {"ok": True, "started": started, "scanning": True})
            return
        self._send_json(404, {"error": "Endpoint no encontrado"})


def main():
    _snmp_poller.start()
    sched = threading.Thread(target=_scheduler_loop, daemon=True)
    sched.start()
    with ThreadedHTTPServer((HOST, PORT), VantageRequestHandler) as httpd:
        print(f"[Vantage Monitor] Escuchando en http://{HOST}:{PORT}/ (Ctrl+C para detener)", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
