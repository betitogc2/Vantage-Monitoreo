# =============================================================================
# TELEVISAUNIVISION - INGENIERIA DE POSTPRODUCCION SAN ANGEL
# Instalacion de Vantage Monitor (127.0.0.1:8100) como Tarea Permanente
# =============================================================================

$TaskName = "Vantage_MonitorDashboard"
$WorkDir = "C:\DASHBOARDS\VANTAGE_MONITOR"
$ScriptPath = "C:\DASHBOARDS\VANTAGE_MONITOR\server.py"
$PythonExe = "C:\DASHBOARDS\VANTAGE_MONITOR\.venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    $PythonExe = "C:\Users\Administrator\AppData\Local\Programs\Python\Python312\python.exe"
}

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "`"$ScriptPath`"" -WorkingDirectory $WorkDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
                                        -DontStopIfGoingOnBatteries `
                                        -StartWhenAvailable `
                                        -RestartCount 5 `
                                        -RestartInterval (New-TimeSpan -Minutes 1) `
                                        -ExecutionTimeLimit ([System.TimeSpan]::Zero) `
                                        -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName `
                       -Action $Action `
                       -Trigger $Trigger `
                       -Principal $Principal `
                       -Settings $Settings `
                       -Description "Servidor multisesion permanente en 127.0.0.1:8100 para Vantage Monitor (Cluster Telestream Vantage - TelevisaUnivision)."

Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 3
(Get-ScheduledTask -TaskName $TaskName).State
