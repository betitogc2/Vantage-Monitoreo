#!/usr/bin/env python3
"""
Telestream Vantage Cluster Telemetry Collector & SQLite Historical Engine
Coordinación de Ingeniería de Postproducción — TelevisaUnivision San Ángel
"""

import concurrent.futures
import html as html_lib
import json
import os
import re
import sqlite3
import threading
import time
import urllib.request
from datetime import datetime, timedelta

try:
    import winrm
except ImportError:
    winrm = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRETS_FILE = os.path.join(BASE_DIR, "secrets.json")
DB_FILE = os.path.join(BASE_DIR, "vantage_history.db")
SNAPSHOT_FILE = os.path.join(BASE_DIR, "vantage_snapshot.json")

_db_lock = threading.Lock()


def load_secrets():
    env_path = os.environ.get("VANTAGE_SECRETS_JSON") or SECRETS_FILE
    if not os.path.exists(env_path):
        raise FileNotFoundError(f"No se encontró archivo de credenciales: {env_path}")
    with open(env_path, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db():
    with _db_lock:
        conn = sqlite3.connect(DB_FILE, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        cur = conn.cursor()

        cur.execute("""
        CREATE TABLE IF NOT EXISTS hourly_history (
            date_iso TEXT NOT NULL,
            hour INTEGER NOT NULL,
            dow INTEGER NOT NULL,
            total_jobs INTEGER DEFAULT 0,
            completed_jobs INTEGER DEFAULT 0,
            failed_jobs INTEGER DEFAULT 0,
            stopped_jobs INTEGER DEFAULT 0,
            compute_sec REAL DEFAULT 0,
            queue_sec REAL DEFAULT 0,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (date_iso, hour)
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS workflow_history (
            workflow_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT DEFAULT 'Sin categoría',
            state_code INTEGER DEFAULT 0,
            created_at TEXT,
            updated_at TEXT,
            last_job_at TEXT,
            total_seen_jobs INTEGER DEFAULT 0,
            last_30d_jobs INTEGER DEFAULT 0,
            last_30d_failed INTEGER DEFAULT 0,
            last_30d_compute_sec REAL DEFAULT 0,
            first_seen_at TEXT NOT NULL,
            recorded_at TEXT NOT NULL
        )
        """)

        cur.execute("""
        CREATE TABLE IF NOT EXISTS node_snapshots (
            recorded_at TEXT NOT NULL,
            node_ip TEXT NOT NULL,
            hostname TEXT NOT NULL,
            cpu_pct REAL DEFAULT 0,
            ram_used_pct REAL DEFAULT 0,
            c_free_gb REAL DEFAULT 0,
            d_free_gb REAL DEFAULT 0,
            gpu_avg_util REAL DEFAULT 0,
            gpu_max_temp REAL DEFAULT 0,
            active_sessions INTEGER DEFAULT 0,
            PRIMARY KEY (recorded_at, node_ip)
        )
        """)

        cur.execute("CREATE INDEX IF NOT EXISTS idx_hourly_date ON hourly_history(date_iso);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_node_snap_time ON node_snapshots(recorded_at);")
        conn.commit()
        conn.close()


def _make_winrm_session(ip, user, password, timeout_sec=40):
    if winrm is None:
        raise RuntimeError("Módulo pywinrm no instalado en el entorno Python actual.")
    return winrm.Session(
        f"http://{ip}:5985/wsman",
        auth=(user, password),
        transport="ntlm",
        read_timeout_sec=timeout_sec + 10,
        operation_timeout_sec=timeout_sec,
    )


def _run_ps_json(session, ip, ps_script):
    res = session.run_ps(ps_script)
    stdout = res.std_out.decode("utf-8", errors="replace").strip()
    stderr = res.std_err.decode("utf-8", errors="replace").strip()
    if res.status_code != 0 and not stdout:
        raise RuntimeError(f"WinRM error ({res.status_code}) en {ip}: {stderr[:280]}")
    return json.loads(stdout)


def _fetch_sdk_json(ip, port, path, timeout=5):
    url = f"http://{ip}:{port}{path}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


# Bloques PowerShell compactos (< 2,200 chars cada uno, sin Invoke-Expression ni compresión ofuscada)
PS_SQL_1 = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object System.Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;")
$c.Open()
function Q($s){
  $m=$c.CreateCommand();$m.CommandTimeout=30;$m.CommandText=$s
  $a=New-Object System.Data.SqlClient.SqlDataAdapter($m)
  $t=New-Object System.Data.DataTable;[void]$a.Fill($t)
  $r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o}
  return $r
}
$o=@{
  Machines=Q "SELECT Identifier,Name,Processors,[References],Created,Updated FROM dbo.Machine"
  SessionsByNode=Q "SELECT m.Identifier AS MachineId,m.Name AS NodeName,COUNT(*) AS ActiveSessions FROM dbo.[Session] s JOIN dbo.Machine m ON s.Machine=m.Identifier GROUP BY m.Identifier,m.Name"
  WatchersCount=@(Q "SELECT COUNT(*) AS C FROM dbo.[Transaction] WHERE Deleted IS NULL AND State=0 AND [Transaction]='00000000-0000-0000-0000-000000000000'")[0].C
  DbFiles=Q "SELECT name,type_desc,CAST(size*8.0/1024/1024 AS DECIMAL(10,2)) AS SizeGB FROM sys.database_files"
  DbProps=Q "SELECT recovery_model_desc,state_desc,log_reuse_wait_desc FROM sys.databases WHERE name='Vantage'"
  SqlMem=Q "SELECT value_in_use FROM sys.configurations WHERE name='max server memory (MB)'"
  LastBackup=Q "SELECT TOP 1 backup_finish_date AS LastFullBackup FROM msdb.dbo.backupset WHERE database_name='Vantage' AND type='D' ORDER BY backup_finish_date DESC"
  LicenseRow=Q "SELECT TOP 1 Updated,CAST(License AS NVARCHAR(MAX)) AS LicenseXml FROM dbo.License"
  Categories=Q "SELECT Identifier,Name FROM dbo.Category"
  Procedures=Q "SELECT Identifier,Category,State,Mode,Created,Updated,SUBSTRING(CAST([Procedure] AS NVARCHAR(MAX)),1,420) AS XmlHead FROM dbo.[Procedure]"
}
$c.Close()
$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_2A = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=35;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o};return $r}
$cte="WITH AJ AS (SELECT [Transaction] J,Started S,Updated U,[Procedure] P,State St,Name N,CAST(ISNULL(JobRunTimeInTicks,0) AS FLOAT)/1e7 R,CAST(ISNULL(JobQueuedTimeInTicks,0) AS FLOAT)/1e7 W FROM dbo.HistoricTransactionData UNION ALL SELECT Identifier,Started,Updated,[Procedure],State,Name,CAST(ISNULL(JobRunTimeInTicks,0) AS FLOAT)/1e7,CAST(ISNULL(JobQueuedTimeInTicks,0) AS FLOAT)/1e7 FROM dbo.[Transaction] WHERE Deleted IS NULL AND (State<>0 OR ([Transaction]<>'00000000-0000-0000-0000-000000000000' AND Total>1))) "
$o=@{
  WorkflowStats=Q ($cte+"SELECT P AS WorkflowId,COUNT(*) Jobs30d,SUM(CASE WHEN S>=DATEADD(hour,-24,GETDATE()) THEN 1 ELSE 0 END) Jobs24h,SUM(CASE WHEN S>=DATEADD(day,-7,GETDATE()) THEN 1 ELSE 0 END) Jobs7d,SUM(CASE WHEN St=5 THEN 1 ELSE 0 END) Completed30d,SUM(CASE WHEN St=4 THEN 1 ELSE 0 END) Failed30d,SUM(CASE WHEN St=4 AND S>=DATEADD(hour,-24,GETDATE()) THEN 1 ELSE 0 END) Failed24h,SUM(CASE WHEN St=4 AND S>=DATEADD(day,-7,GETDATE()) THEN 1 ELSE 0 END) Failed7d,SUM(CASE WHEN St=7 THEN 1 ELSE 0 END) Stopped30d,CAST(SUM(R) AS DECIMAL(12,2)) TotalRunSec,CAST(SUM(CASE WHEN S>=DATEADD(hour,-24,GETDATE()) THEN R ELSE 0 END) AS DECIMAL(12,2)) RunSec24h,CAST(SUM(CASE WHEN S>=DATEADD(day,-7,GETDATE()) THEN R ELSE 0 END) AS DECIMAL(12,2)) RunSec7d,CAST(AVG(NULLIF(R,0)) AS DECIMAL(10,2)) AvgRunSec,CAST(AVG(W) AS DECIMAL(10,2)) AvgQueueSec,MAX(U) LastJobAt FROM AJ WHERE S IS NOT NULL GROUP BY P")
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_2C = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=35;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o};return $r}
$o=@{
  NodeExecLoad=Q "SELECT m.Identifier MachineId,m.Name NodeName,COUNT(*) Actions30d,CAST(SUM(CAST(et.TotalRunTimeInTicks AS FLOAT))/1e7/3600.0 AS DECIMAL(10,2)) ComputeHours30d,SUM(CASE WHEN et.Created>=DATEADD(day,-7,GETDATE()) THEN 1 ELSE 0 END) Actions7d,CAST(SUM(CASE WHEN et.Created>=DATEADD(day,-7,GETDATE()) THEN CAST(et.TotalRunTimeInTicks AS FLOAT) ELSE 0 END)/1e7/3600.0 AS DECIMAL(10,2)) ComputeHours7d,SUM(CASE WHEN et.Created>=DATEADD(hour,-24,GETDATE()) THEN 1 ELSE 0 END) Actions24h,CAST(SUM(CASE WHEN et.Created>=DATEADD(hour,-24,GETDATE()) THEN CAST(et.TotalRunTimeInTicks AS FLOAT) ELSE 0 END)/1e7/3600.0 AS DECIMAL(10,2)) ComputeHours24h,SUM(CASE WHEN et.State=4 THEN 1 ELSE 0 END) FailedActions30d FROM dbo.ExecutionTime et JOIN dbo.Machine m ON et.Machine=m.Identifier GROUP BY m.Identifier,m.Name"
  WfNodeMap=Q "SELECT et.[Procedure] WorkflowId,m.Name NodeName,COUNT(*) Actions30d,CAST(SUM(CAST(et.TotalRunTimeInTicks AS FLOAT))/1e7/3600.0 AS DECIMAL(10,2)) ComputeHours30d FROM dbo.ExecutionTime et JOIN dbo.Machine m ON et.Machine=m.Identifier WHERE et.[Procedure] IS NOT NULL GROUP BY et.[Procedure],m.Name"
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_2D = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=35;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o};return $r}
$o=@{
  WfServiceMap=Q "SELECT m.[Procedure] WorkflowId,ISNULL(f.Name,'Common') ServiceName,a.Name ActionName,COUNT(*) StepCnt FROM dbo.Method m JOIN dbo.Action a ON m.Action=a.Identifier LEFT JOIN dbo.Facility f ON a.Facility=f.Identifier GROUP BY m.[Procedure],ISNULL(f.Name,'Common'),a.Name"
  NodeServiceStats=Q "WITH AK AS (SELECT Kind,MAX(Name) ActionName,MAX(CAST(Facility AS VARCHAR(36))) FacId FROM dbo.Action GROUP BY Kind) SELECT m.Name NodeName,ISNULL(f.Name,'Common') ServiceName,ISNULL(ak.ActionName,'Accion') ActionName,COUNT(*) Exec30d,SUM(CASE WHEN et.Created>=DATEADD(day,-7,GETDATE()) THEN 1 ELSE 0 END) Exec7d,SUM(CASE WHEN et.Created>=DATEADD(hour,-24,GETDATE()) THEN 1 ELSE 0 END) Exec24h,CAST(SUM(CAST(et.TotalRunTimeInTicks AS FLOAT))/1e7/3600.0 AS DECIMAL(10,2)) Hours30d,CAST(SUM(CASE WHEN et.Created>=DATEADD(day,-7,GETDATE()) THEN CAST(et.TotalRunTimeInTicks AS FLOAT) ELSE 0 END)/1e7/3600.0 AS DECIMAL(10,2)) Hours7d,CAST(SUM(CASE WHEN et.Created>=DATEADD(hour,-24,GETDATE()) THEN CAST(et.TotalRunTimeInTicks AS FLOAT) ELSE 0 END)/1e7/3600.0 AS DECIMAL(10,2)) Hours24h,SUM(CASE WHEN et.State=4 THEN 1 ELSE 0 END) Fail30d FROM dbo.ExecutionTime et JOIN dbo.Machine m ON et.Machine=m.Identifier LEFT JOIN AK ak ON et.Kind=ak.Kind LEFT JOIN dbo.Facility f ON CAST(f.Identifier AS VARCHAR(36))=ak.FacId GROUP BY m.Name,ISNULL(f.Name,'Common'),ISNULL(ak.ActionName,'Accion')"
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_2B = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=35;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o};return $r}
$cte="WITH AJ AS (SELECT Started S,State St,CAST(ISNULL(JobRunTimeInTicks,0) AS FLOAT)/1e7 R,CAST(ISNULL(JobQueuedTimeInTicks,0) AS FLOAT)/1e7 W FROM dbo.HistoricTransactionData UNION ALL SELECT Started,State,CAST(ISNULL(JobRunTimeInTicks,0) AS FLOAT)/1e7,CAST(ISNULL(JobQueuedTimeInTicks,0) AS FLOAT)/1e7 FROM dbo.[Transaction] WHERE Deleted IS NULL AND (State<>0 OR ([Transaction]<>'00000000-0000-0000-0000-000000000000' AND Total>1))) "
$o=@{
  HourlyByDate=Q ($cte+"SELECT CONVERT(VARCHAR(10),S,23) DateIso,DATEPART(HOUR,S) Hr,(DATEPART(WEEKDAY,S)+@@DATEFIRST+5)%7 DowMon0,COUNT(*) TotalJobs,SUM(CASE WHEN St=5 THEN 1 ELSE 0 END) CompletedJobs,SUM(CASE WHEN St=4 THEN 1 ELSE 0 END) FailedJobs,SUM(CASE WHEN St=7 THEN 1 ELSE 0 END) StoppedJobs,CAST(SUM(R) AS DECIMAL(12,2)) ComputeSec,CAST(AVG(W) AS DECIMAL(10,2)) AvgQueueSec FROM AJ WHERE S IS NOT NULL AND S>=DATEADD(day,-45,GETDATE()) GROUP BY CONVERT(VARCHAR(10),S,23),DATEPART(HOUR,S),(DATEPART(WEEKDAY,S)+@@DATEFIRST+5)%7 ORDER BY DateIso,Hr")
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_3A = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=30;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o};return $r}
$cte="WITH AJ AS (SELECT [Transaction] JobId,Started,Updated,[Procedure] WorkflowId,State,Name JobName,CAST(ISNULL(JobRunTimeInTicks,0) AS FLOAT)/1e7 RunSec,CAST(ISNULL(JobQueuedTimeInTicks,0) AS FLOAT)/1e7 QueueSec FROM dbo.HistoricTransactionData WHERE State IN (4,5) UNION ALL SELECT Identifier,Started,Updated,[Procedure],State,Name,CAST(ISNULL(JobRunTimeInTicks,0) AS FLOAT)/1e7,CAST(ISNULL(JobQueuedTimeInTicks,0) AS FLOAT)/1e7 FROM dbo.[Transaction] WHERE Deleted IS NULL AND State IN (4,5)) "
$o=@{
  ActiveMediaJobs=Q "SELECT TOP 30 t.Identifier JobId,t.Name JobName,t.Started,t.Updated,t.State,t.[Current] StepCurrent,t.Total StepTotal,t.[Procedure] WorkflowId,DATEDIFF(SECOND,t.Started,GETDATE()) ElapsedSec,DATEDIFF(SECOND,t.Updated,GETDATE()) IdleSec,act.ActionName,act.ServiceName,act.NodeName FROM dbo.[Transaction] t WITH (NOLOCK) OUTER APPLY (SELECT TOP 1 a.Name ActionName,f.Name ServiceName,mc.Name NodeName FROM dbo.Execution e WITH (NOLOCK) JOIN dbo.[Session] ss WITH (NOLOCK) ON ss.Execution=e.Identifier LEFT JOIN dbo.Machine mc WITH (NOLOCK) ON mc.Identifier=ss.Machine LEFT JOIN dbo.Method md WITH (NOLOCK) ON md.Identifier=e.Method LEFT JOIN dbo.Action a WITH (NOLOCK) ON a.Identifier=md.Action LEFT JOIN dbo.Facility f WITH (NOLOCK) ON f.Identifier=a.Facility WHERE e.[Transaction]=t.Identifier ORDER BY ss.Updated DESC) act WHERE t.Deleted IS NULL AND t.State IN (0,1,2,3) AND (t.[Transaction]<>'00000000-0000-0000-0000-000000000000' OR t.Total>1) ORDER BY t.Updated DESC"
  RecentFailedJobs=Q ($cte+"SELECT TOP 100 JobId,JobName,Started,Updated,WorkflowId,CAST(RunSec AS DECIMAL(10,1)) RunSec,CAST(QueueSec AS DECIMAL(10,1)) QueueSec FROM AJ WHERE State=4 ORDER BY Updated DESC")
  RecentCompletedJobs=Q ($cte+"SELECT TOP 150 JobId,JobName,Started,Updated,WorkflowId,CAST(RunSec AS DECIMAL(10,1)) RunSec,CAST(QueueSec AS DECIMAL(10,1)) QueueSec FROM AJ WHERE State=5 ORDER BY Updated DESC")
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_3C = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=30;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]="$($w[$k])"};$r+=$o};return $r}
$cte="WITH FJ AS (SELECT TOP 100 JobId,Updated FROM (SELECT [Transaction] JobId,Updated FROM dbo.HistoricTransactionData WHERE State=4 UNION ALL SELECT Identifier JobId,Updated FROM dbo.[Transaction] WHERE Deleted IS NULL AND State=4) u ORDER BY Updated DESC) "
$o=@{
  FailedDiag=Q ($cte+"SELECT fj.JobId,ISNULL(a.Name,ak.ActionName) FailedAction,mc.Name NodeName,SUBSTRING(CAST(e.Status AS NVARCHAR(MAX)),1,1400) StatusXml FROM FJ fj OUTER APPLY (SELECT TOP 1 ex.Status,ex.Method FROM dbo.Execution ex WITH (NOLOCK) WHERE ex.[Transaction]=fj.JobId AND ex.State IN (3,4) ORDER BY ex.Updated DESC) e OUTER APPLY (SELECT TOP 1 et.Machine,et.Kind FROM dbo.ExecutionTime et WITH (NOLOCK) WHERE et.[Transaction]=fj.JobId AND et.State=3 ORDER BY et.Created DESC) et LEFT JOIN dbo.Machine mc WITH (NOLOCK) ON mc.Identifier=et.Machine LEFT JOIN dbo.Method md WITH (NOLOCK) ON md.Identifier=e.Method LEFT JOIN dbo.Action a WITH (NOLOCK) ON a.Identifier=md.Action OUTER APPLY (SELECT TOP 1 Name ActionName FROM dbo.Action WHERE Kind=et.Kind) ak")
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_SQL_3B = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($s){$m=$c.CreateCommand();$m.CommandTimeout=30;$m.CommandText=$s;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]=if($w[$k] -is [DateTime]){([DateTime]$w[$k]).ToString('yyyy-MM-dd HH:mm:ss')}else{"$($w[$k])"}};$r+=$o};return $r}
$o=@{
  ErrorSummary7d=Q "SELECT Level,SourceName,COUNT(*) Cnt,MAX(Created) Latest FROM dbo.ErrorLog WHERE Created>=DATEADD(day,-7,GETDATE()) GROUP BY Level,SourceName ORDER BY Level ASC,Cnt DESC"
  RecentErrors=Q 'SELECT TOP 60 Level,SourceName,Created,Machine,CAST(Event AS NVARCHAR(700)) EvtXml FROM dbo.ErrorLog WHERE Created>=DATEADD(day,-7,GETDATE()) AND CAST(Event AS NVARCHAR(700)) NOT LIKE ''%message="False"%'' ORDER BY Created DESC'
  MonitorSpamCount=@(Q 'SELECT COUNT(*) C FROM dbo.ErrorLog WHERE SourceName=''Monitor'' AND CAST(Event AS NVARCHAR(400)) LIKE ''%message="False"%''')[0].C
}
$c.Close();$o|ConvertTo-Json -Depth 4 -Compress
"""

PS_HOST_1 = r"""
$ErrorActionPreference='SilentlyContinue'
$cs=Get-CimInstance Win32_ComputerSystem
$os=Get-CimInstance Win32_OperatingSystem
$csp=Get-CimInstance Win32_ComputerSystemProduct
$encl=Get-CimInstance Win32_SystemEnclosure
$cpuSample=(Get-Counter '\Processor Information(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 1).CounterSamples[0].CookedValue
$cpus=@(Get-CimInstance Win32_Processor)
$vols=@(Get-CimInstance Win32_LogicalDisk | ?{$_.DriveType -in 3,4} | Select DeviceID,DriveType,VolumeName,ProviderName,@{N='SizeGB';E={[math]::Round($_.Size/1GB,2)}},@{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,2)}},@{N='UsedPct';E={if($_.Size){[math]::Round((($_.Size-$_.FreeSpace)/$_.Size)*100,1)}else{0}}})
$osDisk=Get-CimInstance Win32_DiskDrive | ?{$_.Index -eq 0} | Select -First 1 Model,SerialNumber,FirmwareRevision
$nics=@(Get-NetAdapter | ?{$_.Status -eq 'Up'} | Select Name,InterfaceDescription,LinkSpeed)
[PSCustomObject]@{
  Hostname=$env:COMPUTERNAME
  Model="$($cs.Manufacturer) $($cs.Model)".Trim()
  SerialNumber="$($csp.IdentifyingNumber)".Trim()
  ChassisSerial="$($encl.SerialNumber)".Trim()
  OS="$($os.Caption)".Trim()
  LastBoot=$os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss')
  UptimeHours=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,1)
  CpuName=if($cpus.Count){$cpus[0].Name.Trim()}else{''}
  PhysicalCores=($cpus|Measure NumberOfCores -Sum).Sum
  LogicalCores=($cpus|Measure NumberOfLogicalProcessors -Sum).Sum
  CpuPct=[math]::Round([double]$cpuSample,1)
  TotalRamGB=[math]::Round($os.TotalVisibleMemorySize/1MB,2)
  FreeRamGB=[math]::Round($os.FreePhysicalMemory/1MB,2)
  UtcMs=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  Volumes=$vols; OsDisk=$osDisk; ActiveNics=$nics
}|ConvertTo-Json -Depth 4 -Compress
"""

PS_HOST_2 = r"""
$ErrorActionPreference='SilentlyContinue'
$w32=(& w32tm /query /status 2>&1 | Out-String).Trim()
$vSvcs=@(Get-Service | ?{$_.Name -like 'Vantage*' -or $_.DisplayName -like 'Vantage*'})
$vRun=@($vSvcs | ?{$_.Status -eq 'Running'}).Count
$af=Get-Service 'AvidFosFS'; $sq=Get-Service 'MSSQL$VANTAGE'; $wt=Get-Service 'w32time'
$gpus=@()
if(Test-Path 'C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe'){
  $lines=& 'C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe' --query-gpu=index,name,driver_model.current,pcie.link.gen.current,pcie.link.width.current,temperature.gpu,fan.speed,power.draw,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits
  foreach($ln in $lines){
    $p=$ln -split ',\s*'
    if($p.Count -ge 11){$gpus+=[PSCustomObject]@{index=[int]$p[0];name=$p[1];mode=$p[2];pcie_gen=$p[3];pcie_width=$p[4];temp_c=[float]$p[5];fan_pct=[float]$p[6];power_w=[float]$p[7];util_pct=[float]$p[8];mem_used_mib=[float]$p[9];mem_total_mib=[float]$p[10]}}
  }
}
$ioAll=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='iaStorE';Id=4155} -MaxEvents 100)
$s7=(Get-Date).AddDays(-7)
$io7=@($ioAll | ?{$_.TimeCreated -ge $s7}).Count
$ioLast=if($ioAll.Count){$ioAll[0].TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}else{$null}
[PSCustomObject]@{
  W32Status=$w32; W32Running=($wt -and $wt.Status -eq 'Running')
  VantageWinRunning=$vRun; VantageWinTotal=$vSvcs.Count
  AvidFosRunning=($af -and $af.Status -eq 'Running')
  SqlRunning=($sq -and $sq.Status -eq 'Running')
  GPUs=$gpus; DiskIoErrorsTotal=$ioAll.Count; DiskIoErrors7d=$io7; DiskIoLastError=$ioLast
}|ConvertTo-Json -Depth 4 -Compress
"""


def _format_vantage_service(raw_name):
    s = (raw_name or "Common").strip()
    if s == "Common":
        return "Workflow Logic (Core)", True
    return f"Vantage {s}", False


def _parse_xml_attr(xml_str, attr_name, default=""):
    if not xml_str:
        return default
    m = re.search(rf'\b{re.escape(attr_name)}="([^"]*)"', xml_str)
    if not m:
        return default
    val = m.group(1)
    return (
        val.replace("&quot;", '"')
        .replace("&apos;", "'")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#x0A;", " ")
        .replace("&#x0D;", "")
        .strip()
    )


def _parse_license(lic_rows):
    if not lic_rows:
        return {}
    row = lic_rows[0] if isinstance(lic_rows, list) else lic_rows
    xml_s = row.get("LicenseXml", "")
    # Por seguridad operativa no se extrae ni expone el número de serie ni ID sensible de la licencia
    info = {
        "issued": _parse_xml_attr(xml_s, "issued", "")[:10],
        "max_machines": 4,
        "expiration": "Perpetua",
        "maintenance_expiration": "",
        "days_to_maintenance_expiration": None,
        "features_count": len(re.findall(r"<Feature\b", xml_s)),
    }
    m_max = re.search(r"<Machine>\s*<Maximum>(\d+)</Maximum>", xml_s)
    if m_max:
        info["max_machines"] = int(m_max.group(1))
    m_maint = re.search(r"<Maintenance>\s*<Expiration>([^<]+)</Expiration>", xml_s)
    if m_maint:
        maint_iso = m_maint.group(1).strip()[:10]
        info["maintenance_expiration"] = maint_iso
        try:
            exp_dt = datetime.strptime(maint_iso, "%Y-%m-%d").date()
            info["days_to_maintenance_expiration"] = (exp_dt - datetime.now().date()).days
        except Exception:
            pass
    return info


def _parse_ntp_info(w32_text, w32_running, drift_sec):
    source = "Sin sincronía"
    stratum = 0
    last_sync = "--"
    for line in (w32_text or "").splitlines():
        if line.startswith("Source:"):
            source = line.split(":", 1)[1].strip()
        elif line.startswith("Stratum:"):
            m = re.search(r"(\d+)", line)
            if m:
                stratum = int(m.group(1))
        elif line.startswith("Last Successful Sync Time:"):
            last_sync = line.split(":", 1)[1].strip()
    ntp_ok = bool(w32_running and "10.9.20.170" in source and abs(drift_sec) < 15.0)
    return {
        "source": source,
        "stratum": stratum,
        "last_sync": last_sync,
        "drift_sec": drift_sec,
        "ok": ntp_ok,
    }


def collect_cluster_telemetry(log_cb=None):
    def log(level, msg):
        if log_cb:
            log_cb(level, msg)

    t_start = time.time()
    init_db()
    secrets = load_secrets()
    db_cfg = secrets["domain_db"]
    nodes_cfg = secrets["nodes"]

    log("info", f"Iniciando auditoría integral del dominio Vantage ({db_cfg['hostname']} + {len(nodes_cfg)} nodos Lightspeed G10)...")

    all_hosts = [
        {"id": "vantage-db", "name": db_cfg["hostname"], "ip": db_cfg["ip"], "role": "SQL Domain & Web Portal", "user": db_cfg["user"], "password": db_cfg["password"], "is_db": True}
    ] + [
        {"id": n["id"], "name": n["name"], "ip": n["ip"], "role": f"Nodo Lightspeed #{idx+1}", "user": n["user"], "password": n["password"], "sdk_port": n.get("sdk_port", 8676), "is_db": False}
        for idx, n in enumerate(nodes_cfg)
    ]

    host_results = {}
    sql_raw = None
    sdk_workflows = {}
    sdk_services = []

    def probe_single_host(h):
        ip = h["ip"]
        try:
            t0 = time.time()
            sess = _make_winrm_session(ip, h["user"], h["password"], timeout_sec=35)
            p1 = _run_ps_json(sess, ip, PS_HOST_1)
            local_ms = int(time.time() * 1000)
            p2 = _run_ps_json(sess, ip, PS_HOST_2)
            p1.update(p2)
            p1["_probe_sec"] = round(time.time() - t0, 2)
            p1["_drift_sec"] = round((p1.get("UtcMs", local_ms) - local_ms) / 1000.0, 2)
            log("ok", f"Nodo {h['name']} ({ip}): ONLINE · CPU {p1.get('CpuPct')}% · probe {p1['_probe_sec']}s")
            return ip, {"online": True, "data": p1}
        except Exception as e:
            log("err", f"Nodo {h['name']} ({ip}): sin respuesta WinRM ({e})")
            return ip, {"online": False, "error": str(e)}

    def probe_sql_domain():
        ip = db_cfg["ip"]
        t0 = time.time()
        sess = _make_winrm_session(ip, db_cfg["user"], db_cfg["password"], timeout_sec=40)
        merged = {}
        for part_ps in (PS_SQL_1, PS_SQL_2A, PS_SQL_2C, PS_SQL_2D, PS_SQL_2B, PS_SQL_3A, PS_SQL_3C, PS_SQL_3B):
            merged.update(_run_ps_json(sess, ip, part_ps))
        log("ok", f"Base SQL {db_cfg['sql_instance']} consultada en {round(time.time() - t0, 2)}s")
        return merged

    def probe_sdk_rest():
        for n in nodes_cfg:
            try:
                wf_resp = _fetch_sdk_json(n["ip"], n.get("sdk_port", 8676), "/Rest/Workflows", timeout=5)
                sv_resp = _fetch_sdk_json(n["ip"], n.get("sdk_port", 8676), "/Rest/Services", timeout=5)
                log("ok", f"Vantage SDK REST ({n['ip']}:8676): {len(wf_resp.get('Workflows', []))} workflows y {len(sv_resp.get('Services', []))} servicios SOA leídos")
                return wf_resp.get("Workflows", []), sv_resp.get("Services", [])
            except Exception as e:
                log("warn", f"SDK REST en {n['ip']}:8676 no disponible ({e}), intentando siguiente nodo...")
        return [], []

    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as ex:
        fut_hosts = [ex.submit(probe_single_host, h) for h in all_hosts]
        fut_sql = ex.submit(probe_sql_domain)
        fut_sdk = ex.submit(probe_sdk_rest)

        for f in concurrent.futures.as_completed(fut_hosts):
            ip, res = f.result()
            host_results[ip] = res

        try:
            sql_raw = fut_sql.result()
        except Exception as e:
            log("err", f"Fallo al consultar SQL Server en {db_cfg['ip']}: {e}")

        try:
            wf_list, sv_list = fut_sdk.result()
            sdk_workflows = {w["Identifier"].lower(): w for w in wf_list if w.get("Identifier")}
            sdk_services = sv_list
        except Exception as e:
            log("warn", f"Error parcial en SDK REST: {e}")

    prev_snapshot = None
    if os.path.exists(SNAPSHOT_FILE):
        try:
            with open(SNAPSHOT_FILE, "r", encoding="utf-8") as pf:
                prev_snapshot = json.load(pf)
        except Exception:
            prev_snapshot = None

    now_dt = datetime.now()
    now_iso = now_dt.strftime("%Y-%m-%d %H:%M:%S")

    if sql_raw is not None:
        _persist_sql_to_history_db(sql_raw, sdk_workflows, now_iso)

    hourly_24, heatmap_7x24, daily_trend, peak_hours, valley_hours, wf_db_map, time_windows = _load_historical_analytics(now_dt)

    workflows = []
    wf_name_by_id = {}
    wf_cat_by_id = {}
    wf_nodes_map = {}
    wf_services_map = {}

    if sql_raw is not None:
        ws_raw = sql_raw.get("WfServiceMap") or []
        if isinstance(ws_raw, dict):
            ws_raw = [ws_raw]
        wf_svc_tmp = {}
        for ws in ws_raw:
            wid_k = (ws.get("WorkflowId") or "").lower()
            if not wid_k:
                continue
            raw_svc = (ws.get("ServiceName") or "Common").strip()
            svc_label, is_core = _format_vantage_service(raw_svc)
            act_name = (ws.get("ActionName") or "Acción").strip()
            steps = int(ws.get("StepCnt") or 1)
            entry = wf_svc_tmp.setdefault(wid_k, {}).setdefault(raw_svc, {
                "service": raw_svc,
                "service_label": svc_label,
                "is_core": is_core,
                "actions": [],
            })
            entry["actions"].append({"name": act_name, "steps": steps})
        for wid_k, sdict in wf_svc_tmp.items():
            slist = list(sdict.values())
            for item in slist:
                item["actions"].sort(key=lambda a: (-a["steps"], a["name"]))
            slist.sort(key=lambda x: (1 if x["is_core"] else 0, x["service_label"]))
            wf_services_map[wid_k] = slist

        wn_raw = sql_raw.get("WfNodeMap") or []
        if isinstance(wn_raw, dict):
            wn_raw = [wn_raw]
        for wn in wn_raw:
            wid_k = (wn.get("WorkflowId") or "").lower()
            if not wid_k:
                continue
            wf_nodes_map.setdefault(wid_k, []).append({
                "node": wn.get("NodeName") or "",
                "actions_30d": int(wn.get("Actions30d") or 0),
                "compute_hours_30d": round(float(wn.get("ComputeHours30d") or 0.0), 2),
            })
        for wid_k in wf_nodes_map:
            wf_nodes_map[wid_k].sort(key=lambda x: (x["compute_hours_30d"], x["actions_30d"]), reverse=True)

        cats_raw = sql_raw.get("Categories") or []
        if isinstance(cats_raw, dict):
            cats_raw = [cats_raw]
        cat_map = {c["Identifier"].lower(): c.get("Name", "Sin categoría").strip() for c in cats_raw if c.get("Identifier")}

        procs_raw = sql_raw.get("Procedures") or []
        if isinstance(procs_raw, dict):
            procs_raw = [procs_raw]

        wf_stats_raw = sql_raw.get("WorkflowStats") or []
        if isinstance(wf_stats_raw, dict):
            wf_stats_raw = [wf_stats_raw]
        stats_map = {w["WorkflowId"].lower(): w for w in wf_stats_raw if w.get("WorkflowId")}

        for p in procs_raw:
            wid = (p.get("Identifier") or "").lower()
            if not wid:
                continue
            sdk_w = sdk_workflows.get(wid, {})
            xml_head = p.get("XmlHead", "")
            name = sdk_w.get("Name") or _parse_xml_attr(xml_head, "name") or f"Workflow {wid[:8]}"
            desc = sdk_w.get("Description") or _parse_xml_attr(xml_head, "description") or ""
            cat_id = (p.get("Category") or "").lower()
            category = cat_map.get(cat_id, "General / Sin Categoría")

            state_code = int(p.get("State") or 0)
            state_label = {1: "Online", 0: "Offline", 2: "Diseño / Pausa"}.get(state_code, f"Estado {state_code}")

            st = stats_map.get(wid, {})
            hist_wf = wf_db_map.get(wid, {})

            jobs_30d = int(st.get("Jobs30d") or 0)
            jobs_7d = int(st.get("Jobs7d") or 0)
            jobs_24h = int(st.get("Jobs24h") or 0)
            completed_30d = int(st.get("Completed30d") or 0)
            failed_30d = int(st.get("Failed30d") or 0)
            failed_7d = int(st.get("Failed7d") or 0)
            failed_24h = int(st.get("Failed24h") or 0)
            stopped_30d = int(st.get("Stopped30d") or 0)
            run_sec_30d = float(st.get("TotalRunSec") or 0.0)
            run_sec_7d = float(st.get("RunSec7d") or 0.0)
            run_sec_24h = float(st.get("RunSec24h") or 0.0)
            avg_run_sec = float(st.get("AvgRunSec") or 0.0)
            avg_queue_sec = float(st.get("AvgQueueSec") or 0.0)

            created_at = p.get("Created") or ""
            updated_at = p.get("Updated") or ""
            last_job_at = st.get("LastJobAt") or hist_wf.get("last_job_at") or ""

            ref_date_str = last_job_at or updated_at or created_at
            days_inactive = 999
            if ref_date_str:
                try:
                    ref_dt = datetime.strptime(ref_date_str[:19], "%Y-%m-%d %H:%M:%S")
                    days_inactive = max(0, (now_dt - ref_dt).days)
                except Exception:
                    pass

            has_executions = bool(last_job_at)
            if not has_executions and days_inactive <= 30:
                days_inactive = 31

            if has_executions and days_inactive <= 7:
                bucket = "active_7d"
            elif has_executions and days_inactive <= 30:
                bucket = "active_30d"
            elif days_inactive > 90:
                bucket = "unused_90d"
            else:
                bucket = "unused_30d"

            is_online_unused = bool(state_code == 1 and bucket in ("unused_30d", "unused_90d"))
            is_online_unused_90d = bool(state_code == 1 and bucket == "unused_90d")

            denom = completed_30d + failed_30d
            success_rate = round((completed_30d / denom) * 100.0, 1) if denom > 0 else (100.0 if jobs_30d > 0 else None)

            wf_name_by_id[wid] = name
            wf_cat_by_id[wid] = category

            workflows.append({
                "id": wid,
                "name": name,
                "category": category,
                "description": desc,
                "state_code": state_code,
                "state_label": state_label,
                "created_at": created_at,
                "updated_at": updated_at,
                "last_job_at": last_job_at or None,
                "reference_date": ref_date_str or None,
                "has_executions": has_executions,
                "days_inactive": days_inactive,
                "bucket": bucket,
                "is_online_unused": is_online_unused,
                "is_online_unused_90d": is_online_unused_90d,
                "jobs_24h": jobs_24h,
                "jobs_7d": jobs_7d,
                "jobs_30d": jobs_30d,
                "completed_30d": completed_30d,
                "failed_24h": failed_24h,
                "failed_7d": failed_7d,
                "failed_30d": failed_30d,
                "stopped_30d": stopped_30d,
                "success_rate_pct": success_rate,
                "compute_hours_24h": round(run_sec_24h / 3600.0, 2),
                "compute_hours_7d": round(run_sec_7d / 3600.0, 2),
                "compute_hours_30d": round(run_sec_30d / 3600.0, 2),
                "avg_run_sec": round(avg_run_sec, 1),
                "avg_queue_sec": round(avg_queue_sec, 1),
                "nodes_used": wf_nodes_map.get(wid, []),
                "vantage_services": wf_services_map.get(wid, []),
                "service_names": [sv["service_label"] for sv in wf_services_map.get(wid, []) if not sv["is_core"]],
            })
    elif prev_snapshot:
        workflows = prev_snapshot.get("workflows", [])
        for w in workflows:
            wf_name_by_id[w["id"]] = w["name"]
            wf_cat_by_id[w["id"]] = w["category"]

    workflows.sort(key=lambda x: (x["jobs_30d"], x["compute_hours_30d"]), reverse=True)

    machines_by_name = {}
    machine_name_by_id = {}
    sessions_by_name = {}
    exec_load_by_name = {}
    soa_by_machine_id = {}

    if sql_raw is not None:
        m_rows = sql_raw.get("Machines") or []
        if isinstance(m_rows, dict):
            m_rows = [m_rows]
        for m in m_rows:
            mname = (m.get("Name") or "").upper()
            mid = (m.get("Identifier") or "").lower()
            machines_by_name[mname] = m
            machine_name_by_id[mid] = mname

        s_rows = sql_raw.get("SessionsByNode") or []
        if isinstance(s_rows, dict):
            s_rows = [s_rows]
        for sr in s_rows:
            sessions_by_name[(sr.get("NodeName") or "").upper()] = int(sr.get("ActiveSessions") or 0)

        el_rows = sql_raw.get("NodeExecLoad") or []
        if isinstance(el_rows, dict):
            el_rows = [el_rows]
        for el in el_rows:
            exec_load_by_name[(el.get("NodeName") or "").upper()] = {
                "actions_30d": int(el.get("Actions30d") or 0),
                "compute_hours_30d": float(el.get("ComputeHours30d") or 0.0),
                "actions_7d": int(el.get("Actions7d") or 0),
                "compute_hours_7d": float(el.get("ComputeHours7d") or 0.0),
                "actions_24h": int(el.get("Actions24h") or 0),
                "compute_hours_24h": float(el.get("ComputeHours24h") or 0.0),
                "failed_actions_30d": int(el.get("FailedActions30d") or 0),
            }

    for sv in sdk_services:
        mid = (sv.get("Machine") or "").lower()
        soa_by_machine_id.setdefault(mid, []).append({
            "id": sv.get("Identifier"),
            "type": sv.get("ServiceTypeName", "Service"),
            "state": int(sv.get("State") or 0),
            "online": int(sv.get("State") or 0) == 0,
        })

    total_cluster_compute_30d = sum(v["compute_hours_30d"] for v in exec_load_by_name.values()) or 1.0
    total_cluster_compute_7d = sum(v["compute_hours_7d"] for v in exec_load_by_name.values()) or 1.0
    total_cluster_compute_24h = sum(v["compute_hours_24h"] for v in exec_load_by_name.values()) or 1.0

    # Estadística de Servicios Vantage y Acciones (p. ej. Flip64 -> Vantage Transcode) por Nodo
    service_stats = {"by_service": [], "by_node_action": []}
    top_services_by_node = {}
    if sql_raw is not None:
        nss_raw = sql_raw.get("NodeServiceStats") or []
        if isinstance(nss_raw, dict):
            nss_raw = [nss_raw]
        wf_count_by_svc = {}
        for w in workflows:
            for sv in (w.get("vantage_services") or []):
                wf_count_by_svc[sv["service"]] = wf_count_by_svc.get(sv["service"], 0) + 1

        by_svc_agg = {}
        by_node_action = []
        node_svc_tmp = {}

        for nr in nss_raw:
            nname = (nr.get("NodeName") or "").upper()
            raw_svc = (nr.get("ServiceName") or "Common").strip()
            svc_label, is_core = _format_vantage_service(raw_svc)
            act_name = (nr.get("ActionName") or "Acción").strip()
            ex24 = int(nr.get("Exec24h") or 0)
            ex7 = int(nr.get("Exec7d") or 0)
            ex30 = int(nr.get("Exec30d") or 0)
            h24 = float(nr.get("Hours24h") or 0.0)
            h7 = float(nr.get("Hours7d") or 0.0)
            h30 = float(nr.get("Hours30d") or 0.0)
            fl30 = int(nr.get("Fail30d") or 0)

            by_node_action.append({
                "node": nname,
                "service": raw_svc,
                "service_label": svc_label,
                "action": act_name,
                "is_core": is_core,
                "exec_24h": ex24,
                "exec_7d": ex7,
                "exec_30d": ex30,
                "hours_24h": round(h24, 2),
                "hours_7d": round(h7, 2),
                "hours_30d": round(h30, 2),
                "fail_30d": fl30,
            })

            sa = by_svc_agg.setdefault(raw_svc, {
                "service": raw_svc,
                "service_label": svc_label,
                "is_core": is_core,
                "workflows_count": wf_count_by_svc.get(raw_svc, 0),
                "exec_24h": 0,
                "exec_7d": 0,
                "exec_30d": 0,
                "hours_24h": 0.0,
                "hours_7d": 0.0,
                "hours_30d": 0.0,
                "fail_30d": 0,
                "actions_map": {},
                "by_node": {},
            })
            sa["exec_24h"] += ex24
            sa["exec_7d"] += ex7
            sa["exec_30d"] += ex30
            sa["hours_24h"] += h24
            sa["hours_7d"] += h7
            sa["hours_30d"] += h30
            sa["fail_30d"] += fl30
            sa["actions_map"][act_name] = sa["actions_map"].get(act_name, 0) + ex30

            bn = sa["by_node"].setdefault(nname, {
                "exec_24h": 0, "exec_7d": 0, "exec_30d": 0,
                "hours_24h": 0.0, "hours_7d": 0.0, "hours_30d": 0.0,
            })
            bn["exec_24h"] += ex24
            bn["exec_7d"] += ex7
            bn["exec_30d"] += ex30
            bn["hours_24h"] = round(bn["hours_24h"] + h24, 2)
            bn["hours_7d"] = round(bn["hours_7d"] + h7, 2)
            bn["hours_30d"] = round(bn["hours_30d"] + h30, 2)

            if not is_core:
                ns_item = node_svc_tmp.setdefault(nname, {}).setdefault(raw_svc, {
                    "service": raw_svc,
                    "service_label": svc_label,
                    "exec_30d": 0,
                    "hours_30d": 0.0,
                })
                ns_item["exec_30d"] += ex30
                ns_item["hours_30d"] = round(ns_item["hours_30d"] + h30, 2)

        by_service_list = []
        for sa in by_svc_agg.values():
            top_acts = [k for k, _ in sorted(sa["actions_map"].items(), key=lambda kv: kv[1], reverse=True)]
            del sa["actions_map"]
            sa["top_actions"] = top_acts
            sa["hours_24h"] = round(sa["hours_24h"], 2)
            sa["hours_7d"] = round(sa["hours_7d"], 2)
            sa["hours_30d"] = round(sa["hours_30d"], 2)
            by_service_list.append(sa)

        by_service_list.sort(key=lambda x: (1 if x["is_core"] else 0, -x["hours_30d"], -x["exec_30d"]))
        by_node_action.sort(key=lambda x: (1 if x["is_core"] else 0, -x["hours_30d"], -x["exec_30d"]))
        service_stats = {"by_service": by_service_list, "by_node_action": by_node_action}

        for nname, ndict in node_svc_tmp.items():
            top_services_by_node[nname] = sorted(
                ndict.values(), key=lambda x: (x["hours_30d"], x["exec_30d"]), reverse=True
            )[:4]
    elif prev_snapshot:
        service_stats = prev_snapshot.get("service_stats", service_stats)

    nodes_out = []
    alerts = []

    for h in all_hosts:
        ip = h["ip"]
        hname_upper = h["name"].upper()
        hres = host_results.get(ip, {"online": False})
        online = hres.get("online", False)
        hd = hres.get("data", {}) if online else {}

        m_sql = machines_by_name.get(hname_upper, {})
        mid = (m_sql.get("Identifier") or "").lower()
        reg_cores = int(m_sql.get("Processors") or 0)
        soa_list = sorted(soa_by_machine_id.get(mid, []), key=lambda s: s["type"])
        soa_online = sum(1 for s in soa_list if s["online"])
        soa_total = len(soa_list) if soa_list else int(m_sql.get("References") or 0)
        if not soa_list and soa_total > 0:
            soa_online = soa_total

        nload = exec_load_by_name.get(hname_upper, {
            "actions_30d": 0, "compute_hours_30d": 0.0,
            "actions_7d": 0, "compute_hours_7d": 0.0,
            "actions_24h": 0, "compute_hours_24h": 0.0, "failed_actions_30d": 0
        })
        share_pct = round((nload["compute_hours_30d"] / total_cluster_compute_30d) * 100.0, 1) if not h["is_db"] else 0.0
        share_7d_pct = round((nload["compute_hours_7d"] / total_cluster_compute_7d) * 100.0, 1) if not h["is_db"] else 0.0
        share_24h_pct = round((nload["compute_hours_24h"] / total_cluster_compute_24h) * 100.0, 1) if not h["is_db"] else 0.0

        total_ram = float(hd.get("TotalRamGB") or 0.0)
        free_ram = float(hd.get("FreeRamGB") or 0.0)
        used_ram = round(max(0.0, total_ram - free_ram), 2)
        ram_pct = round((used_ram / total_ram) * 100.0, 1) if total_ram > 0 else 0.0

        vols_raw = hd.get("Volumes") or []
        if isinstance(vols_raw, dict):
            vols_raw = [vols_raw]
        local_vols = [v for v in vols_raw if int(v.get("DriveType") or 3) == 3]

        c_vol = next((v for v in local_vols if v.get("DeviceID") == "C:"), None)
        d_vol = next((v for v in local_vols if v.get("DeviceID") == "D:"), None)

        ntp = _parse_ntp_info(hd.get("W32Status", ""), hd.get("W32Running", False), hd.get("_drift_sec", 0.0)) if online else {
            "source": "N/A", "stratum": 0, "last_sync": "--", "drift_sec": 0.0, "ok": False
        }

        gpus = hd.get("GPUs") or []
        if isinstance(gpus, dict):
            gpus = [gpus]
        os_disk = hd.get("OsDisk") or {}
        io_err_total = int(hd.get("DiskIoErrorsTotal") or 0)
        io_err_7d = int(hd.get("DiskIoErrors7d") or 0)
        phys_cores = int(hd.get("PhysicalCores") or reg_cores or 0)

        if not online:
            alerts.append({
                "severity": "critical",
                "category": "Conectividad",
                "host": h["name"],
                "title": f"Servidor {h['name']} ({ip}) sin respuesta WinRM",
                "detail": hres.get("error", "Timeout de gestión remota :5985"),
            })
        else:
            if io_err_total > 0:
                sev = "critical" if io_err_total >= 20 or io_err_7d > 0 else "warning"
                alerts.append({
                    "severity": sev,
                    "category": "Hardware SSD / RMA",
                    "host": h["name"],
                    "title": f"SSD de arranque C: en {h['name']} registra {io_err_total} errores I/O (iaStorE 4155)",
                    "detail": f"Modelo {os_disk.get('Model','SSD')} · {io_err_7d} eventos en los últimos 7 días (último: {hd.get('DiskIoLastError','--')}). Unidad sin espejo RAID.",
                })
            if not ntp["ok"]:
                alerts.append({
                    "severity": "critical" if abs(ntp["drift_sec"]) >= 60 else "warning",
                    "category": "Sincronía NTP",
                    "host": h["name"],
                    "title": f"Desfase o servicio NTP anómalo en {h['name']} ({ntp['drift_sec']}s)",
                    "detail": f"Fuente actual: {ntp['source']} · Última sync: {ntp['last_sync']}",
                })
            if c_vol and float(c_vol.get("UsedPct") or 0) >= 80.0:
                alerts.append({
                    "severity": "critical" if float(c_vol["UsedPct"]) >= 90 else "warning",
                    "category": "Disco Sistema",
                    "host": h["name"],
                    "title": f"Volumen C: al {c_vol['UsedPct']}% en {h['name']} ({c_vol['FreeGB']} GB libres)",
                    "detail": f"Capacidad total {c_vol['SizeGB']} GB.",
                })
            if d_vol and float(d_vol.get("UsedPct") or 0) >= 80.0:
                alerts.append({
                    "severity": "critical" if float(d_vol["UsedPct"]) >= 90 else "warning",
                    "category": "RAID Temporal D:",
                    "host": h["name"],
                    "title": f"RAID temporal D:\\Media al {d_vol['UsedPct']}% en {h['name']} ({d_vol['FreeGB']} GB libres)",
                    "detail": f"Capacidad total {d_vol['SizeGB']} GB; depurar temporales de transcodificación para evitar fallos en cascada.",
                })
            if not h["is_db"] and reg_cores > 0 and phys_cores > reg_cores:
                alerts.append({
                    "severity": "warning",
                    "category": "Balanceo Array",
                    "host": h["name"],
                    "title": f"Nodo {h['name']} registrado con {reg_cores} cores en Vantage (tiene {phys_cores} físicos)",
                    "detail": "Subregistro en dbo.Machine reduce el peso de asignación en TaskScheduling frente a los demás nodos.",
                })
            tcc_gpus = [g for g in gpus if str(g.get("mode", "")).upper() == "TCC"]
            if tcc_gpus:
                alerts.append({
                    "severity": "info",
                    "category": "Configuración GPU",
                    "host": h["name"],
                    "title": f"{len(tcc_gpus)}× GPU NVIDIA en modo TCC en {h['name']} (resto del clúster usa WDDM)",
                    "detail": "Revisar si algún perfil Lightspeed/DirectX requiere WDDM (se observaron excepciones previas en TranscodeRender.exe).",
                })

        nics_list = hd.get("ActiveNics") or []
        if isinstance(nics_list, dict):
            nics_list = [nics_list]

        node_entry = {
            "id": h["id"],
            "hostname": hd.get("Hostname") or h["name"],
            "ip": ip,
            "role": h["role"],
            "is_db": h["is_db"],
            "online": online,
            "model": hd.get("Model", "Supermicro SYS-1029U-TR4T" if not h["is_db"] else "Nutanix AHV"),
            "os": hd.get("OS", ""),
            "last_boot": hd.get("LastBoot", ""),
            "uptime_hours": hd.get("UptimeHours", 0),
            "cpu_name": hd.get("CpuName", ""),
            "physical_cores": phys_cores,
            "logical_cores": int(hd.get("LogicalCores") or 0),
            "registered_cores": reg_cores,
            "cpu_pct": float(hd.get("CpuPct") or 0.0),
            "ram_total_gb": total_ram,
            "ram_used_gb": used_ram,
            "ram_free_gb": free_ram,
            "ram_pct": ram_pct,
            "c_drive": c_vol,
            "d_drive": d_vol,
            "os_disk": {
                "model": (os_disk.get("Model") or "").strip(),
                "firmware": (os_disk.get("FirmwareRevision") or "").strip(),
                "io_errors_total": io_err_total,
                "io_errors_7d": io_err_7d,
                "last_io_error": hd.get("DiskIoLastError"),
            },
            "nics": nics_list,
            "ntp": ntp,
            "gpus": gpus,
            "vantage_win_running": int(hd.get("VantageWinRunning") or 0),
            "vantage_win_total": int(hd.get("VantageWinTotal") or 0),
            "avid_fos_ok": bool(hd.get("AvidFosRunning")),
            "sql_running": bool(hd.get("SqlRunning")),
            "soa_services_online": soa_online,
            "soa_services_total": soa_total,
            "soa_services": soa_list,
            "active_sessions": sessions_by_name.get(hname_upper, 0),
            "actions_24h": nload["actions_24h"],
            "compute_hours_24h": nload["compute_hours_24h"],
            "actions_7d": nload["actions_7d"],
            "compute_hours_7d": nload["compute_hours_7d"],
            "actions_30d": nload["actions_30d"],
            "compute_hours_30d": nload["compute_hours_30d"],
            "failed_actions_30d": nload["failed_actions_30d"],
            "cluster_share_24h_pct": share_24h_pct,
            "cluster_share_7d_pct": share_7d_pct,
            "cluster_share_pct": share_pct,
            "top_services_30d": top_services_by_node.get(hname_upper, []),
        }
        nodes_out.append(node_entry)

    _persist_node_snapshots(now_iso, nodes_out)

    active_jobs = []
    recent_failed = []
    recent_completed = []
    license_info = {}
    db_health = {}
    error_summary_7d = []
    recent_domain_errors = []
    watchers_count = 0
    monitor_spam_count = 0

    if sql_raw is not None:
        watchers_count = int(sql_raw.get("WatchersCount") or 0)
        monitor_spam_count = int(sql_raw.get("MonitorSpamCount") or 0)
        license_info = _parse_license(sql_raw.get("LicenseRow"))

        if license_info.get("days_to_maintenance_expiration") is not None:
            d_left = license_info["days_to_maintenance_expiration"]
            if d_left <= 45:
                alerts.append({
                    "severity": "critical" if d_left <= 15 else "warning",
                    "category": "Licencia Telestream",
                    "host": db_cfg["hostname"],
                    "title": f"Mantenimiento de licencia Vantage vence en {d_left} días ({license_info['maintenance_expiration']})",
                    "detail": f"Licencia base perpetua para {license_info.get('max_machines',4)} nodos ({license_info.get('features_count',0)} módulos); actualizaciones y ComponentPacs requieren soporte vigente.",
                })

        dbf_rows = sql_raw.get("DbFiles") or []
        if isinstance(dbf_rows, dict):
            dbf_rows = [dbf_rows]
        mdf_gb = next((float(r["SizeGB"]) for r in dbf_rows if r.get("type_desc") == "ROWS"), 0.0)
        ldf_gb = next((float(r["SizeGB"]) for r in dbf_rows if r.get("type_desc") == "LOG"), 0.0)

        dbp = sql_raw.get("DbProps") or {}
        if isinstance(dbp, list):
            dbp = dbp[0] if dbp else {}
        mem_r = sql_raw.get("SqlMem") or {}
        if isinstance(mem_r, list):
            mem_r = mem_r[0] if mem_r else {}
        bkp_r = sql_raw.get("LastBackup") or {}
        if isinstance(bkp_r, list):
            bkp_r = bkp_r[0] if bkp_r else {}

        last_bkp = bkp_r.get("LastFullBackup", "")
        bkp_age_days = None
        if last_bkp:
            try:
                bkp_age_days = (now_dt - datetime.strptime(last_bkp[:19], "%Y-%m-%d %H:%M:%S")).days
            except Exception:
                pass

        db_health = {
            "instance": db_cfg["sql_instance"],
            "database": db_cfg["database"],
            "state": dbp.get("state_desc", "ONLINE"),
            "recovery_model": dbp.get("recovery_model_desc", "SIMPLE"),
            "log_reuse_wait": dbp.get("log_reuse_wait_desc", "NOTHING"),
            "mdf_gb": mdf_gb,
            "ldf_gb": ldf_gb,
            "max_server_memory_mb": int(mem_r.get("value_in_use") or 0),
            "last_full_backup": last_bkp or "Sin registro",
            "backup_age_days": bkp_age_days,
        }

        fdiag_map = {}
        fd_raw = sql_raw.get("FailedDiag") or []
        if isinstance(fd_raw, dict):
            fd_raw = [fd_raw]
        for fd in fd_raw:
            jid = (fd.get("JobId") or "").lower()
            if not jid:
                continue
            sxml = fd.get("StatusXml") or ""
            xml_node = _parse_xml_attr(sxml, "executedOn", "")
            m_err = re.search(r'\berror="([^"]*)', sxml)
            raw_err = m_err.group(1) if m_err else ""
            clean_err = re.sub(r"\s+", " ", html_lib.unescape(raw_err)).strip()
            clean_err = re.split(r"\bat\s+System\.|\bServer stack trace:", clean_err)[0].strip()
            if clean_err.lower().startswith("error:"):
                clean_err = clean_err[6:].strip()
            fdiag_map[jid] = {
                "failed_action": (fd.get("FailedAction") or "").strip() or None,
                "failed_node": (fd.get("NodeName") or xml_node or "").strip() or None,
                "error_reason": clean_err[:200] if clean_err else None,
            }

        def _map_jobs(raw_list, is_active=False, is_failed=False):
            if not raw_list:
                return []
            if isinstance(raw_list, dict):
                raw_list = [raw_list]
            out_j = []
            for j in raw_list:
                jid_raw = j.get("JobId", "")
                jid = jid_raw.lower()
                wid = (j.get("WorkflowId") or "").lower()
                st_code = int(j.get("State") or 0) if "State" in j else None
                step_cur = int(j.get("StepCurrent") or 0)
                step_tot = max(1, int(j.get("StepTotal") or 1))
                elapsed_s = max(0, int(float(j.get("ElapsedSec") or 0))) if is_active else round(float(j.get("RunSec") or 0.0), 1)
                idle_s = max(0, int(float(j.get("IdleSec") or 0))) if is_active else 0
                item = {
                    "job_id": jid_raw,
                    "job_name": j.get("JobName", ""),
                    "workflow_id": wid,
                    "workflow_name": wf_name_by_id.get(wid, f"Workflow {wid[:8]}" if wid else "Desconocido"),
                    "category": wf_cat_by_id.get(wid, "General"),
                    "started": j.get("Started", ""),
                    "updated": j.get("Updated", ""),
                    "state_code": st_code,
                    "progress_pct": round((step_cur / step_tot) * 100) if "StepTotal" in j else 100,
                    "run_sec": elapsed_s,
                    "queue_sec": round(float(j.get("QueueSec") or 0.0), 1),
                }
                if is_active:
                    svc_raw = (j.get("ServiceName") or "").strip()
                    svc_lbl, _ = _format_vantage_service(svc_raw) if svc_raw else ("En cola", True)
                    item["node_name"] = (j.get("NodeName") or "").strip() or None
                    item["action_name"] = (j.get("ActionName") or "").strip() or None
                    item["service_label"] = svc_lbl
                    item["idle_sec"] = idle_s
                    item["is_stuck"] = bool(idle_s >= 2700 or elapsed_s >= 7200)
                if is_failed:
                    diag = fdiag_map.get(jid, {})
                    item["failed_action"] = diag.get("failed_action")
                    item["failed_node"] = diag.get("failed_node")
                    item["error_reason"] = diag.get("error_reason")
                out_j.append(item)
            return out_j

        active_jobs = _map_jobs(sql_raw.get("ActiveMediaJobs"), is_active=True)
        recent_failed = _map_jobs(sql_raw.get("RecentFailedJobs"), is_failed=True)
        recent_completed = _map_jobs(sql_raw.get("RecentCompletedJobs"))

        es_raw = sql_raw.get("ErrorSummary7d") or []
        if isinstance(es_raw, dict):
            es_raw = [es_raw]
        for es in es_raw:
            lvl = int(es.get("Level") or 3)
            error_summary_7d.append({
                "level": lvl,
                "level_label": {1: "Error", 2: "Warning", 3: "Info"}.get(lvl, f"Nivel {lvl}"),
                "source": es.get("SourceName", ""),
                "count": int(es.get("Cnt") or 0),
                "latest": es.get("Latest", ""),
            })
            if lvl == 1:
                alerts.append({
                    "severity": "warning",
                    "category": f"Vantage {es.get('SourceName')}",
                    "host": "Dominio SOA",
                    "title": f"Servicio '{es.get('SourceName')}' reportó {es.get('Cnt')} error(es) Nivel 1 en los últimos 7 días",
                    "detail": f"Último evento: {es.get('Latest','')}. Revisar pestaña Diagnóstico / Bitácora SOA.",
                })

        re_raw = sql_raw.get("RecentErrors") or []
        if isinstance(re_raw, dict):
            re_raw = [re_raw]
        for er in re_raw:
            exml = er.get("EvtXml", "")
            msg = _parse_xml_attr(exml, "message", exml[:220])
            lvl_num = int(er.get("Level") or 3)
            mid = (er.get("Machine") or "").lower()
            recent_domain_errors.append({
                "created": er.get("Created", ""),
                "level": lvl_num,
                "level_label": {1: "Error", 2: "Warning", 3: "Info"}.get(lvl_num, "Info"),
                "source": er.get("SourceName", ""),
                "node": machine_name_by_id.get(mid, "Dominio"),
                "message": msg,
            })

    sev_rank = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: sev_rank.get(a["severity"], 9))

    proc_nodes = [n for n in nodes_out if not n["is_db"]]
    busiest_node = max(proc_nodes, key=lambda n: (n["compute_hours_30d"], n["actions_30d"]), default=None)

    all_gpus = [g for n in proc_nodes for g in n.get("gpus", [])]
    active_gpus = sum(1 for g in all_gpus if float(g.get("util_pct") or 0) > 0)
    avg_gpu_temp = round(sum(float(g.get("temp_c") or 0) for g in all_gpus) / len(all_gpus), 1) if all_gpus else 0.0

    wf_online = sum(1 for w in workflows if w["state_code"] == 1)
    wf_offline = sum(1 for w in workflows if w["state_code"] == 0)
    wf_draft = sum(1 for w in workflows if w["state_code"] not in (0, 1))
    wf_recent_7d = sum(1 for w in workflows if w["bucket"] == "active_7d")
    wf_active_30d = sum(1 for w in workflows if w["bucket"] in ("active_7d", "active_30d"))
    wf_unused_30_only = sum(1 for w in workflows if w["bucket"] == "unused_30d")
    wf_unused_90 = sum(1 for w in workflows if w["bucket"] == "unused_90d")
    wf_unused_over_30_total = wf_unused_30_only + wf_unused_90
    wf_online_unused_30 = sum(1 for w in workflows if w.get("is_online_unused"))
    wf_online_unused_90 = sum(1 for w in workflows if w.get("is_online_unused_90d"))

    # Agrupación analítica por Categoría / Área de Producción
    cat_agg = {}
    for w in workflows:
        cname = w["category"]
        ca = cat_agg.setdefault(cname, {
            "name": cname,
            "workflows_total": 0,
            "workflows_online": 0,
            "workflows_active_30d": 0,
            "workflows_online_unused": 0,
            "jobs_24h": 0,
            "jobs_7d": 0,
            "jobs_30d": 0,
            "failed_24h": 0,
            "failed_7d": 0,
            "failed_30d": 0,
            "compute_hours_24h": 0.0,
            "compute_hours_7d": 0.0,
            "compute_hours_30d": 0.0,
        })
        ca["workflows_total"] += 1
        if w["state_code"] == 1:
            ca["workflows_online"] += 1
        if w["bucket"] in ("active_7d", "active_30d"):
            ca["workflows_active_30d"] += 1
        if w.get("is_online_unused"):
            ca["workflows_online_unused"] += 1
        ca["jobs_24h"] += w.get("jobs_24h", 0)
        ca["jobs_7d"] += w.get("jobs_7d", 0)
        ca["jobs_30d"] += w.get("jobs_30d", 0)
        ca["failed_24h"] += w.get("failed_24h", 0)
        ca["failed_7d"] += w.get("failed_7d", 0)
        ca["failed_30d"] += w.get("failed_30d", 0)
        ca["compute_hours_24h"] += w.get("compute_hours_24h", 0.0)
        ca["compute_hours_7d"] += w.get("compute_hours_7d", 0.0)
        ca["compute_hours_30d"] += w.get("compute_hours_30d", 0.0)

    tot_cat_ch_24 = sum(c["compute_hours_24h"] for c in cat_agg.values()) or 1.0
    tot_cat_ch_7 = sum(c["compute_hours_7d"] for c in cat_agg.values()) or 1.0
    tot_cat_ch_30 = sum(c["compute_hours_30d"] for c in cat_agg.values()) or 1.0

    categories_out = []
    for c in cat_agg.values():
        c["compute_hours_24h"] = round(c["compute_hours_24h"], 2)
        c["compute_hours_7d"] = round(c["compute_hours_7d"], 2)
        c["compute_hours_30d"] = round(c["compute_hours_30d"], 2)
        c["share_compute_24h_pct"] = round((c["compute_hours_24h"] / tot_cat_ch_24) * 100.0, 1) if c["compute_hours_24h"] > 0 else 0.0
        c["share_compute_7d_pct"] = round((c["compute_hours_7d"] / tot_cat_ch_7) * 100.0, 1) if c["compute_hours_7d"] > 0 else 0.0
        c["share_compute_30d_pct"] = round((c["compute_hours_30d"] / tot_cat_ch_30) * 100.0, 1) if c["compute_hours_30d"] > 0 else 0.0
        c["success_rate_24h_pct"] = round(((c["jobs_24h"] - c["failed_24h"]) / c["jobs_24h"]) * 100.0, 1) if c["jobs_24h"] > 0 else None
        c["success_rate_7d_pct"] = round(((c["jobs_7d"] - c["failed_7d"]) / c["jobs_7d"]) * 100.0, 1) if c["jobs_7d"] > 0 else None
        c["success_rate_30d_pct"] = round(((c["jobs_30d"] - c["failed_30d"]) / c["jobs_30d"]) * 100.0, 1) if c["jobs_30d"] > 0 else None
        categories_out.append(c)

    categories_out.sort(key=lambda x: (x["compute_hours_30d"], x["jobs_30d"], x["workflows_total"]), reverse=True)
    top_cat = categories_out[0] if categories_out else None

    w24 = time_windows.get("24h", {})
    w7 = time_windows.get("7d", {})
    w30 = time_windows.get("30d", {})

    jobs_24h_total = w24.get("total_jobs") or sum(w["jobs_24h"] for w in workflows)
    jobs_7d_total = w7.get("total_jobs") or sum(w.get("jobs_7d", 0) for w in workflows)
    jobs_30d_total = w30.get("total_jobs") or sum(d["total_jobs"] for d in daily_trend[-30:])
    completed_30d_total = w30.get("completed_jobs") or sum(d["completed_jobs"] for d in daily_trend[-30:])
    failed_30d_total = w30.get("failed_jobs") or sum(d["failed_jobs"] for d in daily_trend[-30:])
    stopped_30d_total = w30.get("stopped_jobs") or sum(d["stopped_jobs"] for d in daily_trend[-30:])
    compute_30d_hours = round(w30.get("compute_hours") or sum(d["compute_hours"] for d in daily_trend[-30:]), 1)
    denom_30d = completed_30d_total + failed_30d_total
    global_sr = round((completed_30d_total / denom_30d) * 100.0, 2) if denom_30d > 0 else 100.0

    soa_online_total = sum(n["soa_services_online"] for n in proc_nodes)
    soa_count_total = sum(n["soa_services_total"] for n in proc_nodes)
    servers_online = sum(1 for n in nodes_out if n["online"])

    summary = {
        "domain_host": db_cfg["hostname"],
        "domain_ip": db_cfg["ip"],
        "sql_instance": db_cfg["sql_instance"],
        "vantage_version": "8.2 UP3 (8.2.296.0)",
        "servers_online": servers_online,
        "servers_total": len(nodes_out),
        "nodes_online": sum(1 for n in proc_nodes if n["online"]),
        "nodes_total": len(proc_nodes),
        "soa_services_online": soa_online_total,
        "soa_services_total": soa_count_total,
        "workflows_total": len(workflows),
        "workflows_online": wf_online,
        "workflows_offline": wf_offline,
        "workflows_draft": wf_draft,
        "workflows_recent_7d": wf_recent_7d,
        "workflows_active_30d": wf_active_30d,
        "workflows_unused_30d": wf_unused_over_30_total,
        "workflows_unused_30_90d": wf_unused_30_only,
        "workflows_unused_90d": wf_unused_90,
        "workflows_online_unused_30d": wf_online_unused_30,
        "workflows_online_unused_90d": wf_online_unused_90,
        "categories_total": len(categories_out),
        "top_category": {
            "name": top_cat["name"],
            "compute_hours_30d": top_cat["compute_hours_30d"],
            "share_compute_30d_pct": top_cat["share_compute_30d_pct"],
            "jobs_30d": top_cat["jobs_30d"],
        } if top_cat else None,
        "active_media_jobs": len(active_jobs),
        "active_watchers": watchers_count,
        "jobs_24h": jobs_24h_total,
        "jobs_7d": jobs_7d_total,
        "jobs_30d": jobs_30d_total,
        "completed_30d": completed_30d_total,
        "failed_24h": w24.get("failed_jobs", 0),
        "failed_7d": w7.get("failed_jobs", 0),
        "failed_30d": failed_30d_total,
        "stopped_30d": stopped_30d_total,
        "success_rate_24h": w24.get("success_rate_pct", 100.0),
        "success_rate_7d": w7.get("success_rate_pct", 100.0),
        "success_rate_30d": global_sr,
        "compute_hours_24h": round(w24.get("compute_hours", 0.0), 1),
        "compute_hours_7d": round(w7.get("compute_hours", 0.0), 1),
        "compute_hours_30d": compute_30d_hours,
        "peak_hours": peak_hours,
        "valley_hours": valley_hours,
        "busiest_node": {
            "hostname": busiest_node["hostname"],
            "ip": busiest_node["ip"],
            "compute_hours_30d": busiest_node["compute_hours_30d"],
            "actions_30d": busiest_node["actions_30d"],
            "share_pct": busiest_node["cluster_share_pct"],
        } if busiest_node else None,
        "gpus_total": len(all_gpus),
        "gpus_active": active_gpus,
        "gpu_avg_temp_c": avg_gpu_temp,
        "alerts_critical": sum(1 for a in alerts if a["severity"] == "critical"),
        "alerts_warning": sum(1 for a in alerts if a["severity"] == "warning"),
        "alerts_info": sum(1 for a in alerts if a["severity"] == "info"),
        "monitor_spam_count": monitor_spam_count,
        "scan_duration_sec": round(time.time() - t_start, 2),
        "updated_at": now_iso,
    }

    payload = {
        "status": "ok" if (servers_online > 0 or len(workflows) > 0) else "degraded",
        "updated_at": now_iso,
        "summary": summary,
        "alerts": alerts,
        "time_windows": time_windows,
        "categories": categories_out,
        "service_stats": service_stats,
        "hourly_24": hourly_24,
        "heatmap_7x24": heatmap_7x24,
        "daily_trend": daily_trend,
        "nodes": nodes_out,
        "workflows": workflows,
        "jobs": {
            "active": active_jobs,
            "recent_failed": recent_failed,
            "recent_completed": recent_completed,
        },
        "domain_diagnostics": {
            "license": license_info,
            "database": db_health,
            "error_summary_7d": error_summary_7d,
            "recent_errors": recent_domain_errors,
            "monitor_spam_count": monitor_spam_count,
        },
    }

    # Protección anti-sobrescritura: no pisar un snapshot válido previo si la red local cayó por completo
    if servers_online > 0 or len(workflows) > 0 or prev_snapshot is None:
        with open(SNAPSHOT_FILE, "w", encoding="utf-8") as sf:
            json.dump(payload, sf, ensure_ascii=False, indent=2)

    log("ok", f"Auditoría completada en {summary['scan_duration_sec']}s · {summary['servers_online']}/{summary['servers_total']} equipos online · {len(workflows)} workflows auditados.")
    return payload


def _persist_sql_to_history_db(sql_raw, sdk_workflows, now_iso):
    hourly_rows = sql_raw.get("HourlyByDate") or []
    if isinstance(hourly_rows, dict):
        hourly_rows = [hourly_rows]

    procs_raw = sql_raw.get("Procedures") or []
    if isinstance(procs_raw, dict):
        procs_raw = [procs_raw]

    cats_raw = sql_raw.get("Categories") or []
    if isinstance(cats_raw, dict):
        cats_raw = [cats_raw]
    cat_map = {c["Identifier"].lower(): c.get("Name", "Sin categoría").strip() for c in cats_raw if c.get("Identifier")}

    wf_stats_raw = sql_raw.get("WorkflowStats") or []
    if isinstance(wf_stats_raw, dict):
        wf_stats_raw = [wf_stats_raw]
    stats_map = {w["WorkflowId"].lower(): w for w in wf_stats_raw if w.get("WorkflowId")}

    today_iso = now_iso[:10]

    with _db_lock:
        conn = sqlite3.connect(DB_FILE, timeout=30)
        cur = conn.cursor()

        for hr in hourly_rows:
            d_iso = hr.get("DateIso")
            if not d_iso:
                continue
            hour = int(hr.get("Hr") or 0)
            dow = int(hr.get("DowMon0") or 0)
            tot = int(hr.get("TotalJobs") or 0)
            comp = int(hr.get("CompletedJobs") or 0)
            fail = int(hr.get("FailedJobs") or 0)
            stop = int(hr.get("StoppedJobs") or 0)
            c_sec = float(hr.get("ComputeSec") or 0.0)
            q_sec = float(hr.get("AvgQueueSec") or 0.0)

            cur.execute("SELECT total_jobs FROM hourly_history WHERE date_iso = ? AND hour = ?", (d_iso, hour))
            existing = cur.fetchone()
            if existing and existing[0] > tot and d_iso != today_iso:
                continue

            cur.execute("""
                INSERT OR REPLACE INTO hourly_history
                (date_iso, hour, dow, total_jobs, completed_jobs, failed_jobs, stopped_jobs, compute_sec, queue_sec, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (d_iso, hour, dow, tot, comp, fail, stop, c_sec, q_sec, now_iso))

        for p in procs_raw:
            wid = (p.get("Identifier") or "").lower()
            if not wid:
                continue
            sdk_w = sdk_workflows.get(wid, {})
            name = sdk_w.get("Name") or _parse_xml_attr(p.get("XmlHead", ""), "name") or wid[:8]
            cat = cat_map.get((p.get("Category") or "").lower(), "General / Sin Categoría")
            st = stats_map.get(wid, {})
            new_last_job = st.get("LastJobAt") or None
            jobs_30d = int(st.get("Jobs30d") or 0)
            fail_30d = int(st.get("Failed30d") or 0)
            c_sec_30d = float(st.get("TotalRunSec") or 0.0)

            cur.execute("SELECT last_job_at, total_seen_jobs, first_seen_at FROM workflow_history WHERE workflow_id = ?", (wid,))
            prev = cur.fetchone()
            if prev:
                prev_last_job, prev_seen, first_seen = prev
                best_last_job = max(filter(None, [prev_last_job, new_last_job]), default=None)
                best_seen = max(prev_seen or 0, jobs_30d)
            else:
                best_last_job = new_last_job
                best_seen = jobs_30d
                first_seen = now_iso

            cur.execute("""
                INSERT OR REPLACE INTO workflow_history
                (workflow_id, name, category, state_code, created_at, updated_at, last_job_at,
                 total_seen_jobs, last_30d_jobs, last_30d_failed, last_30d_compute_sec, first_seen_at, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                wid, name, cat, int(p.get("State") or 0),
                p.get("Created"), p.get("Updated"), best_last_job,
                best_seen, jobs_30d, fail_30d, c_sec_30d, first_seen, now_iso
            ))

        conn.commit()
        conn.close()


def _persist_node_snapshots(now_iso, nodes_out):
    with _db_lock:
        conn = sqlite3.connect(DB_FILE, timeout=30)
        cur = conn.cursor()
        for n in nodes_out:
            if not n.get("online"):
                continue
            gpus = n.get("gpus") or []
            g_util = round(sum(float(g.get("util_pct") or 0) for g in gpus) / len(gpus), 1) if gpus else 0.0
            g_temp = max((float(g.get("temp_c") or 0) for g in gpus), default=0.0)
            c_free = float((n.get("c_drive") or {}).get("FreeGB") or 0.0)
            d_free = float((n.get("d_drive") or {}).get("FreeGB") or 0.0)
            cur.execute("""
                INSERT OR REPLACE INTO node_snapshots
                (recorded_at, node_ip, hostname, cpu_pct, ram_used_pct, c_free_gb, d_free_gb, gpu_avg_util, gpu_max_temp, active_sessions)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (now_iso, n["ip"], n["hostname"], n["cpu_pct"], n["ram_pct"], c_free, d_free, g_util, g_temp, n["active_sessions"]))
        cutoff = (datetime.now() - timedelta(days=14)).strftime("%Y-%m-%d %H:%M:%S")
        cur.execute("DELETE FROM node_snapshots WHERE recorded_at < ?", (cutoff,))
        conn.commit()
        conn.close()


def _build_window_analytics(filtered_rows, label, fixed_days=None):
    dow_names = ["Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo"]
    by_hr = {h: {"hour": h, "label": f"{h:02d}:00", "total_jobs": 0, "completed_jobs": 0, "failed_jobs": 0, "stopped_jobs": 0, "compute_sec": 0.0} for h in range(24)}
    heatmap = {d: [0] * 24 for d in range(7)}
    heatmap_hours = {d: [0.0] * 24 for d in range(7)}
    seen_dates = set()

    tot_jobs = 0
    comp_jobs = 0
    fail_jobs = 0
    stop_jobs = 0
    comp_sec_all = 0.0

    for r in filtered_rows:
        h = int(r["hour"])
        d = int(r["dow"]) % 7
        seen_dates.add(r["date_iso"])
        tj = int(r["total_jobs"] or 0)
        cj = int(r["completed_jobs"] or 0)
        fj = int(r["failed_jobs"] or 0)
        sj = int(r["stopped_jobs"] or 0)
        csec = float(r["compute_sec"] or 0.0)

        tot_jobs += tj
        comp_jobs += cj
        fail_jobs += fj
        stop_jobs += sj
        comp_sec_all += csec

        by_hr[h]["total_jobs"] += tj
        by_hr[h]["completed_jobs"] += cj
        by_hr[h]["failed_jobs"] += fj
        by_hr[h]["stopped_jobs"] += sj
        by_hr[h]["compute_sec"] += csec

        heatmap[d][h] += tj
        heatmap_hours[d][h] = round(heatmap_hours[d][h] + (csec / 3600.0), 2)

    days_denom = max(1, fixed_days if fixed_days is not None else len(seen_dates))
    hourly_24 = []
    for h in range(24):
        item = by_hr[h]
        c_hrs = round(item["compute_sec"] / 3600.0, 2)
        hourly_24.append({
            "hour": h,
            "label": item["label"],
            "range_label": f"{h:02d}:00 – {h:02d}:59",
            "total_jobs": item["total_jobs"],
            "avg_daily_jobs": round(item["total_jobs"] / days_denom, 1),
            "completed_jobs": item["completed_jobs"],
            "failed_jobs": item["failed_jobs"],
            "compute_hours": c_hrs,
            "avg_daily_compute_min": round((item["compute_sec"] / 60.0) / days_denom, 1),
        })

    sorted_desc = sorted(hourly_24, key=lambda x: (x["total_jobs"], x["compute_hours"]), reverse=True)
    sorted_asc = sorted(hourly_24, key=lambda x: (x["total_jobs"], x["compute_hours"]))
    peak_hours = sorted_desc[:3]
    valley_hours = sorted_asc[:3]

    heatmap_out = [
        {
            "dow": d,
            "day_name": dow_names[d],
            "jobs_by_hour": heatmap[d],
            "compute_hours_by_hour": heatmap_hours[d],
            "total_jobs": sum(heatmap[d]),
        }
        for d in range(7)
    ]

    denom_sr = comp_jobs + fail_jobs
    sr_pct = round((comp_jobs / denom_sr) * 100.0, 2) if denom_sr > 0 else 100.0

    return {
        "label": label,
        "days_count": days_denom,
        "total_jobs": tot_jobs,
        "completed_jobs": comp_jobs,
        "failed_jobs": fail_jobs,
        "stopped_jobs": stop_jobs,
        "compute_hours": round(comp_sec_all / 3600.0, 1),
        "success_rate_pct": sr_pct,
        "hourly_24": hourly_24,
        "peak_hours": peak_hours,
        "valley_hours": valley_hours,
        "heatmap_7x24": heatmap_out,
    }


def _load_historical_analytics(now_dt=None):
    if now_dt is None:
        now_dt = datetime.now()
    with _db_lock:
        conn = sqlite3.connect(DB_FILE, timeout=30)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("SELECT * FROM hourly_history ORDER BY date_iso ASC, hour ASC")
        rows = cur.fetchall()

        cur.execute("SELECT workflow_id, last_job_at, total_seen_jobs FROM workflow_history")
        wf_db_map = {r["workflow_id"]: dict(r) for r in cur.fetchall()}
        conn.close()

    by_date = {}
    for r in rows:
        dt_iso = r["date_iso"]
        dd = by_date.setdefault(dt_iso, {
            "date": dt_iso, "total_jobs": 0, "completed_jobs": 0,
            "failed_jobs": 0, "stopped_jobs": 0, "compute_sec": 0.0
        })
        dd["total_jobs"] += int(r["total_jobs"] or 0)
        dd["completed_jobs"] += int(r["completed_jobs"] or 0)
        dd["failed_jobs"] += int(r["failed_jobs"] or 0)
        dd["stopped_jobs"] += int(r["stopped_jobs"] or 0)
        dd["compute_sec"] += float(r["compute_sec"] or 0.0)

    daily_trend = []
    for dt_iso in sorted(by_date.keys()):
        dd = by_date[dt_iso]
        daily_trend.append({
            "date": dt_iso,
            "total_jobs": dd["total_jobs"],
            "completed_jobs": dd["completed_jobs"],
            "failed_jobs": dd["failed_jobs"],
            "stopped_jobs": dd["stopped_jobs"],
            "compute_hours": round(dd["compute_sec"] / 3600.0, 2),
        })

    # Anclar las ventanas a la fecha más reciente con actividad registrada (o now_dt)
    anchor_dt = now_dt
    if rows:
        max_date_iso = max(r["date_iso"] for r in rows)
        if max_date_iso > now_dt.strftime("%Y-%m-%d"):
            try:
                anchor_dt = datetime.strptime(max_date_iso + " 23:00:00", "%Y-%m-%d %H:%M:%S")
            except Exception:
                pass

    slots_24h = {
        ((anchor_dt - timedelta(hours=offset)).strftime("%Y-%m-%d"), (anchor_dt - timedelta(hours=offset)).hour)
        for offset in range(24)
    }
    cutoff_7d = (anchor_dt.date() - timedelta(days=6)).isoformat()
    cutoff_30d = (anchor_dt.date() - timedelta(days=29)).isoformat()

    rows_24h = [r for r in rows if (r["date_iso"], int(r["hour"])) in slots_24h]
    rows_7d = [r for r in rows if r["date_iso"] >= cutoff_7d]
    rows_30d = [r for r in rows if r["date_iso"] >= cutoff_30d] or list(rows)

    win_24h = _build_window_analytics(rows_24h, "Últimas 24 horas", fixed_days=1)
    win_7d = _build_window_analytics(rows_7d, "Últimos 7 días")
    win_30d = _build_window_analytics(rows_30d, "Últimos 30 días")

    time_windows = {
        "24h": win_24h,
        "7d": win_7d,
        "30d": win_30d,
    }

    return (
        win_30d["hourly_24"],
        win_30d["heatmap_7x24"],
        daily_trend,
        win_30d["peak_hours"],
        win_30d["valley_hours"],
        wf_db_map,
        time_windows,
    )


if __name__ == "__main__":
    data = collect_cluster_telemetry(lambda lvl, m: print(f"[{lvl.upper()}] {m}"))
    print("SUMMARY:", json.dumps(data["summary"], indent=2, ensure_ascii=False))
