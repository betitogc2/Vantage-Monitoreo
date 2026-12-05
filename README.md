# Vantage Monitor — TelevisaUnivision San Ángel

Tablero NOC de supervisión integral, auditoría de workflows y telemetría SNMPv2c en tiempo real para el clúster **Telestream Vantage 8.2 UP3** (`VANTAGE-DB-SNA` + 4 nodos `Lightspeed G10`).

- **URL de Producción (Gateway Nginx):** `http://10.76.11.104/vantage/` (**Suite Infraestructura · Acceso Libre**)
- **Servicio Interno:** `127.0.0.1:8100` (`C:\DASHBOARDS\VANTAGE_MONITOR`, tarea `\Vantage_MonitorDashboard`)
- **Documentación Técnica Completa:** consultar `MEMORIA_TECNICA_VANTAGE.md`.

## Arquitectura y Fuentes de Telemetría
- **Base SQL Central (`10.76.11.230` · `VANTAGE-DB-SNA\VANTAGE`):** catálogo de workflows (`dbo.Procedure`, `dbo.Category`), historial y cola en vivo (`dbo.Transaction`, `dbo.HistoricTransactionData`, `dbo.ExecutionTime`), uso de **Servicios de Vantage por nodo** (`dbo.Session`, `dbo.Action`, `dbo.Method`, `dbo.Facility`), carga por nodo (`dbo.Machine`), vigencia de mantenimiento (`dbo.License`, sin exponer seriales) y eventos SOA (`dbo.ErrorLog`).
- **Vantage SDK REST (`:8676/Rest/Workflows` y `/Rest/Services`):** estado de los `227` workflows y los `76` servicios SOA.
- **Motor SNMPv2c en Vivo (`snmp_live.py`, `UDP :161` cada `5s`):** implementación ASN.1 BER en Python puro (`~21 ms` para los 5 servidores) que mide CPU promedio y pico por hilo, RAM, discos `C:`/`D:`, tráfico físico `10GbE` (`RX/TX Mbps`), errores/descartes L2, sesiones TCP/retransmisiones y estado instantáneo `O(1)` de los servicios Windows de Vantage y SQL.
- **Sondeo físico WinRM (`:5985`) en los 5 servidores:** las `8` GPUs NVIDIA (`nvidia-smi`), errores físicos de I/O en SSD (`iaStorE` Event ID `4155`) y sincronía NTP (`10.9.20.170`).
- **Persistencia Histórica Local (`vantage_history.db`, SQLite WAL):** conserva series horarias y fechas de última ejecución por encima de la ventana rotativa de 30 días de Vantage (`> 30 días` y `> 90 días`).

## Diseño de Dos Ámbitos Independientes
1. **Operación & Workflows (Vista por defecto):**
   - Selector dinámico de ventana temporal (`24 horas`, `7 días`, `30 días`).
   - Ranking inmediato **Top 10 Workflows** (por volumen de trabajos o **Tiempo de Procesamiento**) y desglose por **Categoría**.
   - Curva horaria `00:00–23:59`, ranking de horas pico vs. valle y mapa de calor `7×24`.
   - Catálogo interactivo de workflows con filtro directo de **Online sin uso (`>30d` y `>90d`)** y modal de detalle por workflow.
   - Cola en vivo e historial de clips completados y fallidos, sin mezclar alertas técnicas de infraestructura.
2. **Ingeniería & Infraestructura:**
   - Panel **Telemetría en Vivo SNMPv2c (`5s`)** con barras en tiempo real de CPU, RAM, red `10GbE` y watchdog de servicios Windows.
   - Módulo **Servicios de Vantage Más Usados por Nodo** (`Vantage Transcode / Flip64`, `Vantage DIVA`, `Vantage Avid`, `Vantage Analysis`, `Vantage Transport`, etc.) por **Tiempo de Procesamiento** o ejecuciones.
   - Semáforo preventivo plegable (`SSD iaStorE RMA`, `NTP`, paridad de cores, `WDDM`/`TCC`, vigencia de licencia sin serial ni ruido de unidades `letterpath` de NEXIS).
   - Tarjetas físicas de los 5 equipos, 8 GPUs NVIDIA, salud SQL (`.mdf`/`.ldf`/respaldos) y bitácora SOA.

## Ejecución Local y Pruebas
```bash
python3 server.py
python3 -m unittest discover -s tests -v
```

## Rutas y Endpoints
- `GET /` (o `/vantage/` detrás de Nginx): Interfaz NOC homologada (`favicon_vantage.png` personalizado, 100% offline, cero emojis).
- `GET /api/data`: Snapshot consolidado de telemetría + `snmp_live`.
- `GET /api/snmp`: Telemetría SNMPv2c en tiempo real (`5s`).
- `POST /api/scan` y `GET /api/scan/log`: Sondeo bajo demanda y bitácora en vivo.
- `GET /api/export/vantage_reporte.xlsx`: Reporte ejecutivo Excel multi-hoja (7 pestañas).
