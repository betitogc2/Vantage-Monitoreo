# MEMORIA TÉCNICA DE INGENIERÍA
## SISTEMA DE MONITOREO CENTRALIZADO, AUDITORÍA DE WORKFLOWS Y TELEMETRÍA SNMPv2c EN TIEMPO REAL
### VANTAGE MONITOR | TELEVISAUNIVISION, SAN ÁNGEL

---

| **Ficha Técnica** | **Detalle de Proyecto** |
| :--- | :--- |
| **Proyecto** | **Vantage Monitor** |
| **Organización** | TelevisaUnivision, S.A. de C.V. |
| **Sede** | Estudios San Ángel, Ciudad de México |
| **Área Responsable** | Coordinación de Ingeniería de Postproducción |
| **Versión del Sistema** | **2.2.0 (UI/UX Pro Max NOC Hybrid Edition)** |
| **URL de Acceso (LAN)** | `http://10.76.11.104/vantage/` |
| **Grupo en Portal Central** | **Suite Infraestructura** (`grp-infra` · **Acceso Libre**, sin SSO) |
| **Host Servidor Gateway** | `10.76.11.104` (Windows Server — Nginx `:80` → `127.0.0.1:8100`) |
| **Ruta en Servidor** | `C:\DASHBOARDS\VANTAGE_MONITOR\` |
| **Tarea Programada Windows** | `\Vantage_MonitorDashboard` (`NT AUTHORITY\SYSTEM`, `AtStartup`) |
| **Favicon Corporativo** | `favicon_vantage.png` (`128×128` RGBA, acento Violeta-Índigo `#A855F7 → #6366F1`) |

---

## 1. RESUMEN EJECUTIVO

**Vantage Monitor** es la plataforma centralizada de observabilidad operativa y telemetría de infraestructura en tiempo real para el clúster **Telestream Vantage 8.2 UP3** de TelevisaUnivision San Ángel (`1` servidor maestro SQL + `4` nodos de procesamiento `Lightspeed Live G10`).

El sistema fue diseñado bajo estándares **UI/UX Pro Max** y los lineamientos corporativos de homologación visual (`#121316` grafito NOC, cabecera `#000000`, tipografía 100% offline `Inter Local` / `JetBrains Mono Local`, cero emojis Unicode y responsividad móvil `<= 768px`), separando estrictamente la información en **dos ámbitos independientes** para no mezclar indicadores de operación diaria con diagnósticos de ingeniería:

1. **Operación & Workflows (Vista principal por defecto · Periodo inicial `24 horas`):**
   - **Línea 1 (Hero en Tiempo Real):** **4 tarjetas limpias en vivo** (1 por nodo `Lightspeed G10`: `LSG10-1` a `LSG10-4`) con actualización cada `5 s` de **CPU**, **RAM**, **GPU** (`SM`, `NVENC`/`NVDEC`, `VRAM` y temperatura cada `10 s`) y **Carga de Red `10.9.20.0/24` (`10 GbE`)**, además de alerta por excepción si `C:` o `D:\Media` superan `80%` y estado en vivo en el pie de tarjeta indicando cuántos clips y qué acción (`Flip64`, `Analyze`, `DIVA`) ejecuta cada nodo en ese instante.
   - **Línea 2 (Tira Dinámica "Procesando Ahora Mismo"):** Sondeo SQL ligero cada **`10 s`** (`live_queue` en `/api/snmp`) que muestra en tiempo real los clips activos con su nodo `LSG10-X`, acción en curso, barra de avance `%`, tiempo transcurrido real y detector automático de **trabajos atorados** (`ATORADO` cuando acumula `>= 45 min` sin avance de paso o `>= 2 h` de ejecución); en reposo (`0` clips) se contrae a una línea verde compacta.
   - **Línea 3 (4 Mini-KPIs Operativos):** *Carga Procesada*, *Tasa de Éxito y Fallos (24h)*, *Hora Pico vs. Valle* (con tráfico `10.9.204.0/24` NEXIS en vivo) e *Higiene de Workflows (Online sin uso >30d)*.
   - **Línea 4 y 5 (Analítica Depurada sin Duplicación):** **Top 5 Workflows con Mayor Carga** + **Curva Horaria `00:00–23:59 CST`** gobernados por un único selector global (`24h | 7d | 30d`), **Categorías Activas** (ocultando por defecto las categorías con `0` jobs mediante el filtro *Mostrar sin uso*), divulgación progresiva `<details>` para `Mapa de Calor 7×24` + `Tendencia 30d`, y **Diagnóstico de Causa Raíz en Fallos** (extrayendo nodo, acción fallida y mensaje limpio desde `dbo.Execution.Status`).
2. **Ingeniería & Infraestructura (Jerarquía Invertida por Prioridad Técnica):**
   - **1) KPIs + Semáforo Preventivo en Primer Plano:** alertas críticas y advertencias (`iaStorE` en SSD `C:`, ocupación de `D:\Media`, paridad de cores, NTP y soporte) inmediatamente visibles al abrir la vista.
   - **2) Las 5 Tarjetas Físicas de Servidor (Sin Seriales Expuestos):** monitoreo simultáneo de **ambas redes `10 GbE`** en cada `LSG10` (**`10.9.20.0/24` Producción/DIVA** y **`10.9.204.0/24` Red Media Avid NEXIS**), GPUs NVIDIA depuradas y servicios SOA mostrados por excepción.
   - **3) Servicios de Vantage Más Usados por Nodo** (`Flip64 → Vantage Transcode`, `DIVA`, `Avid`, `Analysis`) y acordeón de **Telemetría SNMPv2c L2/TCP + Balanceo Físico**.

---

## 2. INVENTARIO DEL CLÚSTER MONITOREADO

| Nodo | Hostname | Dirección IP | Rol Operativo | Hardware Clave | Protocolos Consultados |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `db` | **VANTAGE-DB-SNA** | `10.76.11.230` | Base de Datos Maestra (`SQL\VANTAGE`) | Windows Server · SQL Server (`Vantage` DB) | WinRM `:5985` (SQL Local) + SNMPv2c `UDP :161` |
| `n1` | **LSG10-1-N19-42** | `10.9.20.41` | Nodo Lightspeed G10 #1 + SDK Master | Dual Xeon (`48` hilos) · `2×` NVIDIA GPU · `10GbE` | WinRM `:5985` + REST `:8676` + SNMPv2c `UDP :161` |
| `n2` | **LSG10-2-N19-41** | `10.9.20.42` | Nodo Lightspeed G10 #2 | Dual Xeon (`48` hilos) · `2×` NVIDIA GPU · `10GbE` | WinRM `:5985` + REST `:8676` + SNMPv2c `UDP :161` |
| `n3` | **LSG10-3-N19-40** | `10.9.20.154` | Nodo Lightspeed G10 #3 | Dual Xeon (`48` hilos) · `2×` NVIDIA GPU · `10GbE` | WinRM `:5985` + REST `:8676` + SNMPv2c `UDP :161` |
| `n4` | **LSG10-4-N19-39** | `10.9.20.155` | Nodo Lightspeed G10 #4 | Dual Xeon (`48` hilos) · `2×` NVIDIA GPU · `10GbE` | WinRM `:5985` + REST `:8676` + SNMPv2c `UDP :161` |

---

## 3. ARQUITECTURA DE SOFTWARE Y RECOLECCIÓN HÍBRIDA

```mermaid
flowchart LR
  subgraph Cluster["Clúster Telestream Vantage (5 Equipos)"]
    SQL["VANTAGE-DB-SNA<br/>10.76.11.230<br/>SQL Server + SNMP :161"]
    LSG["4x Lightspeed G10<br/>10.9.20.41 / .42 / .154 / .155<br/>WinRM :5985 · SDK :8676 · SNMP :161"]
  end

  subgraph Gateway["Servidor Central Gateway (10.76.11.104)"]
    COL["collector.py<br/>Ciclo profundo cada 5 min"]
    SNMP["snmp_live.py<br/>Sondeo UDP :161 cada 5 seg (~21 ms)"]
    DB[("vantage_history.db<br/>SQLite WAL")]
    SRV["server.py<br/>127.0.0.1:8100"]
    NGX["Nginx Reverse Proxy :80<br/>Ruta pública /vantage/ (LIBRE)"]
  end

  SQL --> COL
  LSG --> COL
  SQL --> SNMP
  LSG --> SNMP
  COL --> DB
  COL --> SRV
  SNMP --> SRV
  SRV --> NGX
```

### 3.1 Las 4 Fuentes de Telemetría
1. **Motor SQL Maestro (`collector.py` → `VANTAGE-DB-SNA\VANTAGE`):**
   - Consulta de solo lectura (`WITH (NOLOCK)`) sobre `dbo.Procedure`, `dbo.Category`, `dbo.Transaction`, `dbo.HistoricTransactionData`, `dbo.ExecutionTime`, `dbo.Session`, `dbo.Action`, `dbo.Method`, `dbo.Facility`, `dbo.Machine`, `dbo.License` y `dbo.ErrorLog`.
   - Consolida ventanas móviles exactas de **`24 horas`**, **`7 días`** y **`30 días`**.
   - **Atribución de Servicios Vantage por Nodo y Workflow:** cruza `dbo.ExecutionTime` + `dbo.Session` + `dbo.Action` + `dbo.Method` + `dbo.Facility` para medir ejecuciones, **Tiempo de Procesamiento** (suma real de duración de ejecución de sesiones/acciones) y fallos por servicio (`Vantage Transcode` / `Flip64`, `Vantage DIVA`, `Vantage Avid`, `Vantage Analysis`, `Vantage Transport`, `Vantage Workflow`, `Vantage Metadata`, `Vantage Timed Text`) en cada uno de los 4 nodos `LSG10`.
2. **Vantage SDK REST (`:8676/Rest/Workflows` y `/Rest/Services`):**
   - Estado operativo (`Online`, `Paused`, `Offline`) de los `227` workflows registrados y los `76` servicios SOA distribuidos en el dominio Vantage.
3. **Auditoría Profunda de Host (`WinRM :5985`, cada 5 min o bajo demanda):**
   - Telemetría de GPUs NVIDIA (`nvidia-smi`: uso SM, VRAM, encoder/decoder NVENC/NVDEC, temperatura y modo de driver `TCC`/`WDDM`), errores físicos de almacenamiento RAID/SSD (`iaStorE` Event ID `4155`), sincronía NTP contra `10.9.20.170` y salud de archivos `.mdf`/`.ldf` y respaldos SQL.
   - Scripts PowerShell planos (`< 2,050` caracteres, sin `Invoke-Expression`) compatibles con políticas Cortex XDR / AMSI.
4. **Motor SNMPv2c en Tiempo Real (`snmp_live.py`, `UDP :161` cada 5 segundos):**
   - Codificador/decodificador ASN.1 BER `SNMPv2c` escrito en **Python puro (`socket.SOCK_DGRAM`)** sin dependencias externas (`GetRequest`, `GetNextRequest`, `GetBulkRequest`).
   - Sondea los 5 servidores en paralelo en **`~21 ms`** totales:
     - **CPU promedio y pico por hilo** (`HOST-RESOURCES-MIB::hrProcessorLoad`, `48` hilos lógicos por nodo).
     - **RAM y volúmenes locales `C:` / `D:`** (`hrStorageTable`).
     - **Tráfico físico `10GbE` (`RX / TX Mbps`), errores y descartes L2** (`IF-MIB`, filtrando clones virtuales Windows `WFP`/`QoS` y compensando la ventana de caché de `10s` de `inetmib1.dll`).
     - **Conexiones TCP establecidas y retransmisiones/s** (`TCP-MIB`).
     - **Watchdog instantáneo `O(1)` de servicios Windows críticos** (`LANMANAGER-MIB::svSvcOperatingState` mediante `GetNextRequest` directo por OID ASCII de cada servicio: `12` servicios Vantage/SOA por nodo Lightspeed y `4` servicios SQL/Agente en `VANTAGE-DB-SNA`).

---

## 4. REGLAS DE PRIVACIDAD, SEGURIDAD Y DEPURACIÓN DE RUIDO

1. **Acceso Público en LAN (`LIBRE`):**
   - Ubicado dentro del bloque **Suite Infraestructura** en `Master-Portal-Index`, configurado expresamente **sin `auth_request` de SSO** en Nginx (`/vantage/`) ni carga de `sso_widget.js`, permitiendo visualización directa desde cualquier estación o pantalla NOC.
2. **Ocultamiento Estricto de Seriales y Secretos (Portal `LIBRE`):**
   - El número de serie e identificador interno de la licencia Telestream, así como los **números de serie físicos (`S/N`) de chasis y discos SSD**, fueron **eliminados desde origen** en `collector.py`, `vantage_snapshot.json`, alertas y UI para evitar exposición de identificadores de activo/RMA en un portal de acceso abierto.
   - Las credenciales WinRM/SNMP residen exclusivamente en `secrets.json` en el servidor (`C:\DASHBOARDS\VANTAGE_MONITOR\secrets.json`), excluido en `.gitignore` y bloqueado con `HTTP 403` tanto en Nginx como en `server.py` (`BLOCKED_FILES` / `BLOCKED_EXTS`).
3. **Exclusión de Unidades `letterpath` de Avid NEXIS:**
   - Se eliminó el reporte de unidades de letra desconectadas (`BadShares` / `letterpath`) de Avid NEXIS en las tarjetas y alertas de infraestructura, dado que Vantage opera por rutas UNC nativas y la supervisión dedicada de NEXIS vive en `/nexis/` (`Avid NEXIS Monitor`).

---

## 5. ESTRUCTURA DE ARCHIVOS Y ENDPOINTS HTTP

### 5.1 Archivos del Proyecto (`Vantage-Monitoreo/`)
| Archivo | Propósito |
| :--- | :--- |
| `server.py` | Servidor HTTP multihilo (`127.0.0.1:8100`), planificador automático (`300s`), integración con `SnmpLivePoller` y generador de reportes Excel (`.xlsx` de 7 hojas). |
| `collector.py` | Recolector híbrido SQL + SDK REST + WinRM + persistencia histórica SQLite WAL (`vantage_history.db`). |
| `snmp_live.py` | Motor SNMPv2c ASN.1 BER en Python puro con historial circular en memoria (`60` muestras × `5s` = `5 min`). |
| `index.html` | Interfaz NOC de dos ámbitos (`Operación & Workflows` / `Ingeniería & Infraestructura`), 100% offline con `Chart.js` local. |
| `favicon_vantage.png` | Favicon personalizado (`128×128` RGBA, emblema DAG `V` en violeta-índigo `#A855F7 → #6366F1`). |
| `instalar_servicio_vantage.ps1` | Script PowerShell para registrar y endurecer la tarea programada `\Vantage_MonitorDashboard` en `10.76.11.104`. |
| `tests/test_server_smoke.py` | Suite automatizada de pruebas smoke HTTP, validación de seguridad `403`, exportación `.xlsx` y paridad de IDs DOM/JS. |

### 5.2 Endpoints Expuestos (`127.0.0.1:8100` / Nginx `/vantage/`)
| Método y Ruta | Descripción |
| :--- | :--- |
| `GET /vantage/` | Interfaz web principal (`Cache-Control: no-store`). |
| `GET /vantage/api/data` | Snapshot completo del clúster + último estado `snmp_live`. |
| `GET /vantage/api/snmp` | Telemetría SNMPv2c ligera en tiempo real (consultada cada `5s` por la UI). |
| `POST /vantage/api/scan` | Dispara un ciclo asíncrono inmediato de recolección profunda (`collector.py`). |
| `GET /vantage/api/scan/log` | Bitácora en vivo del escaneo en curso para el drawer `.scan-log-drawer`. |
| `GET /vantage/api/export/vantage_reporte.xlsx` | Descarga libro Excel corporativo de **7 hojas**: *Resumen Ejecutivo*, *Por Categoría*, *Servicios por Nodo*, *Catálogo Workflows*, *Sin Uso Candidatos*, *Infraestructura Nodos* y *Fallos Recientes*. |

---

## 6. OPERACIÓN Y MANTENIMIENTO EN SERVIDOR (`10.76.11.104`)

- **Verificar estado del servicio:**
  ```powershell
  Get-ScheduledTask -TaskName "Vantage_MonitorDashboard"
  netstat -ano | findstr ":8100 "
  ```
- **Reiniciar el servicio limpiamente:**
  ```powershell
  Stop-ScheduledTask -TaskName "Vantage_MonitorDashboard"
  Start-ScheduledTask -TaskName "Vantage_MonitorDashboard"
  ```
- **Validar y recargar Gateway Nginx:**
  ```powershell
  C:\nginx\nginx.exe -p C:\nginx -t
  ```

---

## 7. HOJA DE RUTA / TAREAS PENDIENTES REGISTRADAS

- **Histórico Mensual Permanente (Post-Despliegue en `10.76.11.104`):**
  Dado que SQL Server de Vantage purga automáticamente `dbo.HistoricTransactionData` en una ventana rotativa de ~30 días, queda programada como siguiente evolución sobre la base permanente `C:\DASHBOARDS\VANTAGE_MONITOR\vantage_history.db` la consolidación de cierres diarios/mensuales (`monthly_rollups` por workflow, categoría y servicio por nodo) para habilitar comparativas **Mes a Mes** en UI y Excel conforme el servidor acumule histórico 24/7.
