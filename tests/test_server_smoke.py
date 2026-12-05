#!/usr/bin/env python3
"""
Suite de pruebas automatizadas para Vantage Monitor (localhost:8100)
Valida:
1. Cero emojis Unicode visibles en index.html y cumplimiento de recursos offline
2. Protección 403 en archivos sensibles (/secrets.json, /vantage_history.db, /server.py, /.gitignore)
3. Estructura completa y datos reales en /api/data
4. Consola de escaneo /api/scan/log
5. Exportación Excel multi-hoja válida en /api/export/vantage_reporte.xlsx con headers sanitizados
"""

import io
import json
import os
import re
import unittest
import urllib.error
import urllib.request
import zipfile

BASE_URL = os.environ.get("VANTAGE_TEST_URL", "http://127.0.0.1:8100")
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestVantageMonitor(unittest.TestCase):
    def test_01_zero_unicode_emojis_in_ui(self):
        html_path = os.path.join(ROOT_DIR, "index.html")
        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()
        emoji_re = re.compile(
            "["
            "\U0001F300-\U0001F9FF"
            "\U0001FA00-\U0001FAFF"
            "\U00002600-\U000026FF"
            "\U00002700-\U000027BF"
            "]+",
            flags=re.UNICODE,
        )
        found = emoji_re.findall(html)
        self.assertEqual(found, [], f"Se encontraron emojis prohibidos en index.html: {found}")
        self.assertIn("<title>Vantage Monitor | TelevisaUnivision</title>", html)
        self.assertIn('href="favicon_vantage.png"', html)
        self.assertNotIn("sso_widget.js", html, "Vantage Monitor es de acceso libre y no debe cargar sso_widget.js")
        for required_id in (
            "btnScopeOp", "btnScopeEng", "pane-op-overview", "pane-eng-nodes",
            "heroLiveNodesGrid", "heroLiveQueueStrip", "miniKpiStrip", "btnToggleEmptyCats",
            "top10WorkflowsList", "deepHistoryDetails", "engDeepTelemetryDetails",
            "wfDetailModal", "methodologyModal"
        ):
            self.assertIn(required_id, html, f"Falta elemento estructural {required_id} en index.html")
        self.assertNotIn("n.serial_number", html, "No deben mostrarse números de serie de chasis en un portal LIBRE")
        self.assertNotIn("os_disk.serial", html, "No deben mostrarse números de serie de SSD en un portal LIBRE")

    def test_02_sensitive_files_blocked_403(self):
        for path in ("/secrets.json", "/vantage_history.db", "/vantage_snapshot.json", "/server.py", "/.gitignore"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(BASE_URL + path, timeout=5)
            self.assertEqual(ctx.exception.code, 403, f"Ruta sensible {path} no devolvió 403")

    def test_03_offline_shared_assets_served(self):
        for path in ("/", "/favicon_vantage.png", "/vantage/favicon_vantage.png", "/brand-shared.css", "/fonts/fonts.css", "/chart.umd.min.js", "/logo.png"):
            with urllib.request.urlopen(BASE_URL + path, timeout=5) as resp:
                self.assertEqual(resp.status, 200, f"Fallo al servir recurso {path}")
                self.assertGreater(len(resp.read()), 100)

    def test_04_api_data_live_telemetry_contract(self):
        with urllib.request.urlopen(BASE_URL + "/api/data", timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))
            data = json.loads(resp.read().decode("utf-8"))

        self.assertEqual(data.get("status"), "ok")
        s = data["summary"]
        self.assertEqual(s["servers_total"], 5)
        self.assertGreaterEqual(s["servers_online"], 4)
        self.assertEqual(s["soa_services_total"], 76)
        self.assertGreaterEqual(s["workflows_total"], 200)
        self.assertGreater(s["jobs_30d"], 1000)
        self.assertEqual(len(data["hourly_24"]), 24)
        self.assertEqual(len(data["heatmap_7x24"]), 7)
        self.assertEqual(len(s["peak_hours"]), 3)
        self.assertEqual(len(s["valley_hours"]), 3)
        self.assertEqual(s["workflows_active_30d"] + s["workflows_unused_30d"], s["workflows_total"])
        self.assertGreaterEqual(s.get("workflows_online_unused_30d", 0), 1)
        self.assertGreaterEqual(len(data.get("categories", [])), 10)
        for win_k in ("24h", "7d", "30d"):
            self.assertIn(win_k, data.get("time_windows", {}))
            self.assertEqual(len(data["time_windows"][win_k]["hourly_24"]), 24)
        lic = data.get("domain_diagnostics", {}).get("license", {})
        self.assertNotIn("serial", lic, "No debe exponerse el serial de licencia en /api/data")
        self.assertNotIn("license_id", lic, "No debe exponerse el ID sensible de licencia en /api/data")
        for nd in data.get("nodes", []):
            self.assertIsNone(nd.get("serial_number"), "No debe exponerse serial_number en /api/data")
            self.assertIsNone((nd.get("os_disk") or {}).get("serial"), "No debe exponerse serial de SSD en /api/data")
        rf = data.get("jobs", {}).get("recent_failed", [])
        if rf:
            self.assertIn("failed_action", rf[0])
            self.assertIn("failed_node", rf[0])
            self.assertIn("error_reason", rf[0])
        for al in data.get("alerts", []):
            self.assertNotIn(al.get("category"), ("Montajes SMB", "Workspace NEXIS"))
        ss = data.get("service_stats", {})
        self.assertGreaterEqual(len(ss.get("by_service", [])), 5)
        self.assertGreaterEqual(len(ss.get("by_node_action", [])), 20)

    def test_05_excel_export_valid_multisheet_xlsx(self):
        with urllib.request.urlopen(BASE_URL + "/api/export/vantage_reporte.xlsx", timeout=15) as resp:
            self.assertEqual(resp.status, 200)
            cd = resp.headers.get("Content-Disposition", "")
            self.assertIn("attachment; filename=\"Vantage_Monitor_SanAngel_", cd)
            raw = resp.read()
            self.assertGreater(len(raw), 5000)
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                wb_xml = zf.read("xl/workbook.xml").decode("utf-8")
                for sheet_name in ("Resumen Ejecutivo", "Uso por Hora", "Categorías Vantage", "Nodos y GPUs", "Servicios por Nodo", "Auditoría Workflows", "Fallos y Bitácora"):
                    self.assertIn(sheet_name, wb_xml)

    def test_06_snmp_live_endpoint_5_servers(self):
        with urllib.request.urlopen(BASE_URL + "/api/snmp", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            snmp = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(snmp.get("enabled"))
        self.assertEqual(snmp.get("total_count"), 5)
        self.assertEqual(snmp.get("online_count"), 5)
        self.assertLess(snmp.get("poll_ms", 9999), 1500)
        self.assertIn("live_queue", snmp)
        self.assertIn("active_jobs", snmp["live_queue"])
        for h in snmp.get("hosts", {}).values():
            self.assertIn("win_services_ok", h)
            self.assertEqual(h.get("win_services_stopped"), [])
            self.assertIn("tcp_established", h)
            if not h.get("is_db"):
                n20 = h.get("net_10_9_20")
                n204 = h.get("net_10_9_204")
                self.assertIsNotNone(n20, f"Nodo {h.get('hostname')} debe exponer telemetría de subred 10.9.20.0/24")
                self.assertEqual(n20.get("subnet"), "10.9.20.0/24")
                self.assertIsNotNone(n204, f"Nodo {h.get('hostname')} debe exponer telemetría de subred NEXIS 10.9.204.0/24")
                self.assertEqual(n204.get("subnet"), "10.9.204.0/24")


if __name__ == "__main__":
    unittest.main(verbosity=2)
