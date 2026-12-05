#!/usr/bin/env python3
"""
Motor SNMPv2c de Baja Latencia en Python Puro (Cero Dependencias Externas)
Compatible 100% con Windows Server y macOS sin requerir binarios Net-SNMP ni C-extensions.
Sondea cada 5s por UDP :161 CPU real, RAM, discos C:/D:, Uptime y tráfico 10GbE (Mbps RX/TX).
"""

import concurrent.futures
import os
import random
import re
import socket
import threading
import time
from collections import deque
from datetime import datetime

from collector import _format_vantage_service, _parse_xml_attr, load_secrets

try:
    import winrm
except ImportError:
    winrm = None

PS_LIVE_QUEUE = r"""
$ErrorActionPreference='SilentlyContinue'
$c=New-Object Data.SqlClient.SqlConnection("Server=VANTAGE-DB-SNA\VANTAGE;Database=Vantage;Integrated Security=True;");$c.Open()
function Q($q){$m=$c.CreateCommand();$m.CommandTimeout=10;$m.CommandText=$q;$a=New-Object Data.SqlClient.SqlDataAdapter($m);$t=New-Object Data.DataTable;[void]$a.Fill($t);$r=@();foreach($w in $t.Rows){$o=@{};foreach($k in $t.Columns){$o[$k.ColumnName]="$($w[$k])"};$r+=$o};return $r}
$o=@{
  Active=Q "SELECT TOP 25 t.Identifier JobId,t.Name JobName,t.[Procedure] WfId,t.State TState,t.[Current] StepCur,t.Total StepTot,DATEDIFF(SECOND,t.Started,GETDATE()) ElapsedSec,DATEDIFF(SECOND,t.Updated,GETDATE()) IdleSec,SUBSTRING(CAST(p.[Procedure] AS NVARCHAR(MAX)),1,420) XmlHead,cat.Name CatName,act.ActionName,act.ServiceName,act.NodeName FROM dbo.[Transaction] t WITH (NOLOCK) LEFT JOIN dbo.[Procedure] p WITH (NOLOCK) ON p.Identifier=t.[Procedure] LEFT JOIN dbo.Category cat WITH (NOLOCK) ON cat.Identifier=p.Category OUTER APPLY (SELECT TOP 1 a.Name ActionName,f.Name ServiceName,mc.Name NodeName FROM dbo.Execution e WITH (NOLOCK) JOIN dbo.[Session] ss WITH (NOLOCK) ON ss.Execution=e.Identifier LEFT JOIN dbo.Machine mc WITH (NOLOCK) ON mc.Identifier=ss.Machine LEFT JOIN dbo.Method md WITH (NOLOCK) ON md.Identifier=e.Method LEFT JOIN dbo.Action a WITH (NOLOCK) ON a.Identifier=md.Action LEFT JOIN dbo.Facility f WITH (NOLOCK) ON f.Identifier=a.Facility WHERE e.[Transaction]=t.Identifier ORDER BY ss.Updated DESC) act WHERE t.Deleted IS NULL AND t.State IN (0,1,2,3) AND (t.[Transaction]<>'00000000-0000-0000-0000-000000000000' OR t.Total>1) ORDER BY t.Updated DESC"
  Sessions=Q "SELECT m.Name NodeName,COUNT(*) Cnt FROM dbo.[Session] s WITH (NOLOCK) JOIN dbo.Machine m WITH (NOLOCK) ON m.Identifier=s.Machine GROUP BY m.Name"
}
$c.Close();$o|ConvertTo-Json -Depth 3 -Compress
"""

# OIDs estándar RFC1213 / HOST-RESOURCES-MIB / IF-MIB (64-bit HC counters) / IP-MIB
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_HR_SYS_UPTIME = "1.3.6.1.2.1.25.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IP_ADENT_IFINDEX = "1.3.6.1.2.1.4.20.1.2"
OID_HR_PROC_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_HR_STOR_DESCR = "1.3.6.1.2.1.25.2.3.1.3"
OID_HR_STOR_UNIT = "1.3.6.1.2.1.25.2.3.1.4"
OID_HR_STOR_SIZE = "1.3.6.1.2.1.25.2.3.1.5"
OID_HR_STOR_USED = "1.3.6.1.2.1.25.2.3.1.6"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_OPER = "1.3.6.1.2.1.2.2.1.8"
OID_IF_HSPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_IN_OCT32 = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCT32 = "1.3.6.1.2.1.2.2.1.16"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
OID_IF_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT = "1.3.6.1.2.1.31.1.1.10"
OID_TCP_CURR_ESTAB = "1.3.6.1.2.1.6.9.0"
OID_TCP_RETRANS_SEGS = "1.3.6.1.2.1.6.12.0"
OID_LANMGR_SVC_STATE = "1.3.6.1.4.1.77.1.2.3.1.3"

NODE_CRITICAL_WIN_SERVICES = [
    "Vantage Transcode Service",
    "Vantage Diva Service",
    "Vantage Avid Service",
    "Vantage Analysis Service",
    "Vantage Transport Service",
    "Vantage Monitor Service",
    "Vantage Communicate Service",
    "Vantage Metadata Service",
    "Vantage Publish Service",
    "Vantage Sdk Service",
    "Avid Fos FS",
    "Windows Time",
]

DB_CRITICAL_WIN_SERVICES = [
    "SQL Server (VANTAGE)",
    "SQL Server Agent (VANTAGE)",
    "World Wide Web Publishing Service",
    "Windows Time",
]

VIRTUAL_IF_RE = re.compile(
    r"loopback|isatap|teredo|kernel debug|lightweight filter|packet scheduler|"
    r"\bqos\b|\bwfp\b|pseudo|miniport|virtual switch|6to4|ras async",
    re.IGNORECASE,
)


# ============================================================================
# CODIFICADOR / DECODIFICADOR ASN.1 BER MINIMALISTA PARA SNMPv2c
# ============================================================================
def _ber_len(length):
    if length < 0x80:
        return bytes([length])
    out = []
    n = length
    while n > 0:
        out.append(n & 0xFF)
        n >>= 8
    out.reverse()
    return bytes([0x80 | len(out)] + out)


def _ber_tlv(tag, body_bytes):
    return bytes([tag]) + _ber_len(len(body_bytes)) + body_bytes


def _ber_int(val):
    if val == 0:
        return _ber_tlv(0x02, b"\x00")
    neg = val < 0
    n = abs(val)
    raw = []
    while n > 0:
        raw.append(n & 0xFF)
        n >>= 8
    raw.reverse()
    if not neg and (raw[0] & 0x80):
        raw.insert(0, 0x00)
    return _ber_tlv(0x02, bytes(raw))


def _ber_str(s):
    b = s.encode("utf-8") if isinstance(s, str) else bytes(s)
    return _ber_tlv(0x04, b)


def _ber_null():
    return b"\x05\x00"


def _ber_oid(oid_str):
    parts = [int(x) for x in oid_str.strip(".").split(".") if x]
    if len(parts) < 2:
        raise ValueError(f"OID inválido: {oid_str}")
    body = bytearray([40 * parts[0] + parts[1]])
    for sub in parts[2:]:
        if sub == 0:
            body.append(0)
        else:
            chunks = []
            v = sub
            while v > 0:
                chunks.append(v & 0x7F)
                v >>= 7
            chunks.reverse()
            for i in range(len(chunks) - 1):
                body.append(chunks[i] | 0x80)
            body.append(chunks[-1])
    return _ber_tlv(0x06, bytes(body))


def _decode_ber_len(buf, idx):
    first = buf[idx]
    idx += 1
    if first < 0x80:
        return first, idx
    num_bytes = first & 0x7F
    length = 0
    for _ in range(num_bytes):
        length = (length << 8) | buf[idx]
        idx += 1
    return length, idx


def _decode_ber_tlv(buf, idx=0):
    tag = buf[idx]
    idx += 1
    length, idx = _decode_ber_len(buf, idx)
    val_bytes = buf[idx: idx + length]
    next_idx = idx + length
    return tag, val_bytes, next_idx


def _decode_uint(b):
    v = 0
    for byte in b:
        v = (v << 8) | byte
    return v


def _decode_int(b):
    if not b:
        return 0
    v = _decode_uint(b)
    if b[0] & 0x80:
        v -= 1 << (8 * len(b))
    return v


def _decode_oid(b):
    if not b:
        return ""
    first = b[0]
    first_a = min(2, first // 40)
    first_b = first - (40 * first_a)
    nums = [str(first_a), str(first_b)]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            nums.append(str(val))
            val = 0
    return ".".join(nums)


def _decode_value(tag, val_bytes):
    if tag == 0x02:  # INTEGER
        return _decode_int(val_bytes)
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
        return _decode_uint(val_bytes)
    if tag == 0x04:  # OCTET STRING
        return val_bytes.decode("utf-8", errors="replace").rstrip("\x00").strip()
    if tag == 0x06:  # OID
        return _decode_oid(val_bytes)
    if tag in (0x80, 0x81, 0x82):  # NoSuchObject, NoSuchInstance, EndOfMibView
        return ("__END__", tag)
    return None


def _build_snmp_packet(community, pdu_tag, req_id, non_rep_or_err, max_rep_or_idx, oids):
    varbinds = b"".join(_ber_tlv(0x30, _ber_oid(o) + _ber_null()) for o in oids)
    vb_seq = _ber_tlv(0x30, varbinds)
    pdu_body = _ber_int(req_id) + _ber_int(non_rep_or_err) + _ber_int(max_rep_or_idx) + vb_seq
    pdu = _ber_tlv(pdu_tag, pdu_body)
    msg = _ber_tlv(0x30, _ber_int(1) + _ber_str(community) + pdu)  # version=1 => SNMPv2c
    return msg


def _parse_snmp_response(packet):
    tag, msg_body, _ = _decode_ber_tlv(packet, 0)
    if tag != 0x30:
        raise ValueError("Respuesta SNMP no es SEQUENCE")
    _, _, idx = _decode_ber_tlv(msg_body, 0)  # version
    _, _, idx = _decode_ber_tlv(msg_body, idx)  # community
    pdu_tag, pdu_body, _ = _decode_ber_tlv(msg_body, idx)
    if pdu_tag != 0xA2:
        raise ValueError(f"PDU inesperado: {hex(pdu_tag)}")

    _, req_b, p_idx = _decode_ber_tlv(pdu_body, 0)
    _, err_b, p_idx = _decode_ber_tlv(pdu_body, p_idx)
    _, _, p_idx = _decode_ber_tlv(pdu_body, p_idx)  # error-index
    vb_tag, vb_body, _ = _decode_ber_tlv(pdu_body, p_idx)
    if _decode_int(err_b) != 0:
        raise RuntimeError(f"SNMP error-status {_decode_int(err_b)}")
    if vb_tag != 0x30:
        return _decode_int(req_b), []

    results = []
    v_idx = 0
    while v_idx < len(vb_body):
        _, pair_b, v_idx = _decode_ber_tlv(vb_body, v_idx)
        _, oid_b, sub_i = _decode_ber_tlv(pair_b, 0)
        val_tag, val_b, _ = _decode_ber_tlv(pair_b, sub_i)
        results.append((_decode_oid(oid_b), _decode_value(val_tag, val_b)))
    return _decode_int(req_b), results


def snmp_get(sock, ip, community, oids, timeout=1.2, port=161):
    out = {}
    sock.settimeout(timeout)
    # Dividir en lotes de 20 OIDs para evitar fragmentación UDP
    for i in range(0, len(oids), 20):
        chunk = oids[i: i + 20]
        req_id = random.randint(10000, 2000000000)
        pkt = _build_snmp_packet(community, 0xA0, req_id, 0, 0, chunk)
        sock.sendto(pkt, (ip, port))
        resp_pkt, _ = sock.recvfrom(65535)
        _, pairs = _parse_snmp_response(resp_pkt)
        for k, v in pairs:
            if not (isinstance(v, tuple) and v[0] == "__END__"):
                out[k] = v
    return out


def snmp_check_win_services(sock, ip, community, service_names, timeout=1.2, port=161):
    """Verifica en 1 solo paquete UDP GetNextRequest (O(1)) si los servicios Windows están activos."""
    if not service_names:
        return 0, 0, []
    sock.settimeout(timeout)
    target_oids = []
    pred_oids = []
    for sname in service_names:
        b = list(sname.encode("ascii", errors="replace"))
        t_oid = f"{OID_LANMGR_SVC_STATE}.{len(b)}." + ".".join(str(x) for x in b)
        p_bytes = b[:-1] + [max(0, b[-1] - 1)]
        p_oid = f"{OID_LANMGR_SVC_STATE}.{len(b)}." + ".".join(str(x) for x in p_bytes)
        target_oids.append(t_oid)
        pred_oids.append(p_oid)

    req_id = random.randint(10000, 2000000000)
    pkt = _build_snmp_packet(community, 0xA1, req_id, 0, 0, pred_oids)  # 0xA1 = GetNextRequest
    sock.sendto(pkt, (ip, port))
    resp_pkt, _ = sock.recvfrom(65535)
    _, pairs = _parse_snmp_response(resp_pkt)

    ok_cnt = 0
    stopped = []
    for idx, sname in enumerate(service_names):
        if idx < len(pairs):
            ret_oid, ret_val = pairs[idx]
            if ret_oid == target_oids[idx] and ret_val == 1:
                ok_cnt += 1
            else:
                stopped.append(sname)
        else:
            stopped.append(sname)
    return ok_cnt, len(service_names), stopped


def snmp_walk_subtree(sock, ip, community, root_oid, max_rep=32, timeout=1.2, port=161):
    prefix = root_oid.rstrip(".") + "."
    out = {}
    cur_oid = root_oid.rstrip(".")
    sock.settimeout(timeout)

    for _ in range(25):  # Límite seguro de páginas
        req_id = random.randint(10000, 2000000000)
        pkt = _build_snmp_packet(community, 0xA5, req_id, 0, max_rep, [cur_oid])
        sock.sendto(pkt, (ip, port))
        resp_pkt, _ = sock.recvfrom(65535)
        _, pairs = _parse_snmp_response(resp_pkt)
        if not pairs:
            break
        stop = False
        progressed = False
        for oid_s, val in pairs:
            if isinstance(val, tuple) and val[0] == "__END__":
                stop = True
                break
            if not oid_s.startswith(prefix):
                stop = True
                break
            if oid_s == cur_oid:
                stop = True
                break
            out[oid_s[len(prefix):]] = val
            cur_oid = oid_s
            progressed = True
        if stop or not progressed:
            break
    return out


# ============================================================================
# MOTOR DE SONDEO CONTINUO CADA 5 SEGUNDOS (SNMP LIVE POLLER)
# ============================================================================
class SnmpLivePoller:
    def __init__(self, interval_sec=5.0, history_len=60, gpu_interval_sec=10.0, queue_interval_sec=10.0):
        self.interval_sec = interval_sec
        self.gpu_interval_sec = gpu_interval_sec
        self.queue_interval_sec = queue_interval_sec
        self._lock = threading.Lock()
        self._gpu_lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._meta_cache = {}  # ip -> {discovered_at, stor_map, nic_map}
        self._prev_counters = {}  # ip -> {mono_ts, nics: {if_idx: (in_oct, out_oct)}}
        self._gpu_cache = {}  # ip -> gpu_live dict
        self._queue_cache = {"updated_at": None, "active_count": 0, "stuck_count": 0, "active_jobs": [], "by_node": {}}
        self._winrm_sessions = {}  # ip -> winrm.Session
        self._db_winrm_session = None
        self._latest = {
            "enabled": True,
            "interval_sec": interval_sec,
            "updated_at": None,
            "poll_ms": 0.0,
            "online_count": 0,
            "total_count": 0,
            "cluster_cpu_pct": 0.0,
            "cluster_rx_mbps": 0.0,
            "cluster_tx_mbps": 0.0,
            "cluster_10_9_20_rx_mbps": 0.0,
            "cluster_10_9_20_tx_mbps": 0.0,
            "cluster_10_9_204_rx_mbps": 0.0,
            "cluster_10_9_204_tx_mbps": 0.0,
            "hosts": {},
        }
        self._history = deque(maxlen=history_len)
        self._started = False

    def start(self):
        if self._started:
            return
        self._started = True
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()
        if winrm is not None:
            tg = threading.Thread(target=self._gpu_loop, daemon=True)
            tg.start()
            tq = threading.Thread(target=self._queue_loop, daemon=True)
            tq.start()

    def _get_gpu_cached(self, ip):
        with self._gpu_lock:
            val = self._gpu_cache.get(ip)
            return dict(val) if val else None

    def _poll_gpu_one_node(self, node_cfg):
        ip = node_cfg["ip"]
        sess = self._winrm_sessions.get(ip)
        if sess is None:
            sess = winrm.Session(
                f"http://{ip}:5985/wsman",
                auth=(node_cfg["user"], node_cfg["password"]),
                transport="ntlm",
                read_timeout_sec=8,
                operation_timeout_sec=6,
            )
            self._winrm_sessions[ip] = sess
        cmd = (
            r'cmd /c ""C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe" '
            r'--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu '
            r'--format=csv,noheader,nounits & '
            r'"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe" dmon -c 1 -s u"'
        )
        try:
            r = sess.run_cmd(cmd)
            out = r.std_out.decode("utf-8", errors="replace").strip()
            if not out:
                return None
            q_map = {}
            d_map = {}
            in_dmon = False
            for raw_ln in out.splitlines():
                ln = raw_ln.strip()
                if not ln:
                    continue
                if ln.startswith("#"):
                    in_dmon = True
                    continue
                if not in_dmon and "," in ln:
                    parts = [p.strip() for p in ln.split(",")]
                    if len(parts) >= 6 and parts[0].isdigit():
                        idx = int(parts[0])
                        q_map[idx] = {
                            "index": idx,
                            "name": parts[1].replace("NVIDIA ", "").strip(),
                            "sm_pct": float(parts[2] or 0),
                            "mem_used_mib": float(parts[3] or 0),
                            "mem_total_mib": float(parts[4] or 0),
                            "temp_c": float(parts[5] or 0),
                        }
                else:
                    cols = ln.split()
                    if len(cols) >= 5 and cols[0].isdigit():
                        idx = int(cols[0])
                        def _num(s):
                            return float(s) if s.replace(".", "", 1).isdigit() else 0.0
                        d_map[idx] = {
                            "sm_pct": _num(cols[1]),
                            "mem_ctrl_pct": _num(cols[2]),
                            "enc_pct": _num(cols[3]),
                            "dec_pct": _num(cols[4]),
                        }
            if not q_map:
                return None
            gpus = []
            for idx in sorted(q_map.keys()):
                q = q_map[idx]
                d = d_map.get(idx, {})
                sm = max(q["sm_pct"], d.get("sm_pct", 0.0))
                enc = d.get("enc_pct", 0.0)
                dec = d.get("dec_pct", 0.0)
                act = max(sm, enc, dec)
                gpus.append({
                    "index": idx,
                    "name": q["name"],
                    "sm_pct": round(sm, 1),
                    "enc_pct": round(enc, 1),
                    "dec_pct": round(dec, 1),
                    "active_pct": round(act, 1),
                    "mem_used_mib": round(q["mem_used_mib"], 1),
                    "mem_total_mib": round(q["mem_total_mib"], 1),
                    "temp_c": int(round(q["temp_c"])),
                })
            vram_used_gb = round(sum(g["mem_used_mib"] for g in gpus) / 1024.0, 2)
            vram_total_gb = round(sum(g["mem_total_mib"] for g in gpus) / 1024.0, 1)
            return {
                "updated_at": datetime.now().strftime("%H:%M:%S"),
                "gpu_count": len(gpus),
                "model": gpus[0]["name"] if gpus else "GPU",
                "active_pct": round(max(g["active_pct"] for g in gpus), 1),
                "avg_pct": round(sum(g["active_pct"] for g in gpus) / len(gpus), 1),
                "sm_pct": round(max(g["sm_pct"] for g in gpus), 1),
                "enc_pct": round(max(g["enc_pct"] for g in gpus), 1),
                "dec_pct": round(max(g["dec_pct"] for g in gpus), 1),
                "vram_used_gb": vram_used_gb,
                "vram_total_gb": vram_total_gb,
                "vram_pct": round((vram_used_gb / vram_total_gb) * 100.0, 1) if vram_total_gb > 0 else 0.0,
                "max_temp_c": max(g["temp_c"] for g in gpus),
                "gpus": gpus,
            }
        except Exception:
            self._winrm_sessions.pop(ip, None)
            return None

    def poll_gpus_once(self):
        if winrm is None:
            return
        try:
            secrets = load_secrets()
            nodes = secrets.get("nodes", [])
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(nodes))) as ex:
                futs = {ex.submit(self._poll_gpu_one_node, n): n["ip"] for n in nodes}
                for f in concurrent.futures.as_completed(futs):
                    ip = futs[f]
                    res = f.result()
                    if res is not None:
                        with self._gpu_lock:
                            self._gpu_cache[ip] = res
                        with self._lock:
                            if ip in self._latest.get("hosts", {}):
                                self._latest["hosts"][ip]["gpu_live"] = res
        except Exception:
            pass

    def _gpu_loop(self):
        self.poll_gpus_once()
        while True:
            time.sleep(self.gpu_interval_sec)
            self.poll_gpus_once()

    def poll_queue_once(self):
        if winrm is None:
            return
        try:
            import json as _json
            secrets = load_secrets()
            db_cfg = secrets["domain_db"]
            if self._db_winrm_session is None:
                self._db_winrm_session = winrm.Session(
                    f"http://{db_cfg['ip']}:5985/wsman",
                    auth=(db_cfg["user"], db_cfg["password"]),
                    transport="ntlm",
                    read_timeout_sec=12,
                    operation_timeout_sec=9,
                )
            res = self._db_winrm_session.run_ps(PS_LIVE_QUEUE)
            raw_out = res.std_out.decode("utf-8", errors="replace").strip()
            if not raw_out:
                return
            parsed = _json.loads(raw_out)
            act_rows = parsed.get("Active") or []
            if isinstance(act_rows, dict):
                act_rows = [act_rows]
            sess_rows = parsed.get("Sessions") or []
            if isinstance(sess_rows, dict):
                sess_rows = [sess_rows]

            by_node = {}
            for sr in sess_rows:
                nn = (sr.get("NodeName") or "").upper()
                if nn:
                    by_node[nn] = {"sessions": int(sr.get("Cnt") or 0), "active_jobs": 0, "top_action": None, "stuck_count": 0}

            jobs_live = []
            stuck_cnt = 0
            for r in act_rows:
                step_cur = int(r.get("StepCur") or 0)
                step_tot = max(1, int(r.get("StepTot") or 1))
                elap = max(0, int(r.get("ElapsedSec") or 0))
                idle = max(0, int(r.get("IdleSec") or 0))
                is_stuck = bool(idle >= 2700 or elap >= 7200)
                if is_stuck:
                    stuck_cnt += 1
                wf_id = (r.get("WfId") or "").lower()
                wf_name = _parse_xml_attr(r.get("XmlHead") or "", "name", f"Workflow {wf_id[:8]}" if wf_id else "Workflow")
                node_nm = (r.get("NodeName") or "").strip()
                act_nm = (r.get("ActionName") or "").strip()
                svc_raw = (r.get("ServiceName") or "").strip()
                svc_lbl, _ = _format_vantage_service(svc_raw) if svc_raw else ("En cola", True)

                if node_nm:
                    nu = node_nm.upper()
                    bn = by_node.setdefault(nu, {"sessions": 0, "active_jobs": 0, "top_action": None, "stuck_count": 0})
                    bn["active_jobs"] += 1
                    if not bn["top_action"] and act_nm:
                        bn["top_action"] = act_nm
                    if is_stuck:
                        bn["stuck_count"] += 1

                jobs_live.append({
                    "job_id": r.get("JobId", ""),
                    "job_name": r.get("JobName", ""),
                    "workflow_id": wf_id,
                    "workflow_name": wf_name,
                    "category": r.get("CatName") or "General",
                    "progress_pct": round((step_cur / step_tot) * 100),
                    "run_sec": elap,
                    "idle_sec": idle,
                    "is_stuck": is_stuck,
                    "node_name": node_nm or None,
                    "action_name": act_nm or None,
                    "service_label": svc_lbl,
                    "state_code": int(r.get("TState") or 0),
                })

            q_snap = {
                "updated_at": datetime.now().strftime("%H:%M:%S"),
                "active_count": len(jobs_live),
                "stuck_count": stuck_cnt,
                "active_jobs": jobs_live,
                "by_node": by_node,
            }
            with self._queue_lock:
                self._queue_cache = q_snap
        except Exception:
            self._db_winrm_session = None

    def _queue_loop(self):
        self.poll_queue_once()
        while True:
            time.sleep(self.queue_interval_sec)
            self.poll_queue_once()

    def get_snapshot(self):
        with self._lock:
            snap = dict(self._latest)
            snap["history"] = list(self._history)
        with self._queue_lock:
            snap["live_queue"] = dict(self._queue_cache)
        return snap

    def _discover_host_indices(self, sock, ip, community):
        stor_descr = snmp_walk_subtree(sock, ip, community, OID_HR_STOR_DESCR)
        stor_unit = snmp_walk_subtree(sock, ip, community, OID_HR_STOR_UNIT)
        stor_size = snmp_walk_subtree(sock, ip, community, OID_HR_STOR_SIZE)

        stor_map = {}
        for idx, desc in stor_descr.items():
            d_low = str(desc).lower()
            unit = int(stor_unit.get(idx) or 4096)
            size_units = int(stor_size.get(idx) or 0)
            total_gb = round((size_units * unit) / (1024 ** 3), 2)
            if "physical memory" in d_low:
                stor_map["ram"] = {"idx": idx, "unit": unit, "size_units": size_units, "total_gb": total_gb}
            elif d_low.startswith("c:"):
                stor_map["c"] = {"idx": idx, "unit": unit, "size_units": size_units, "total_gb": total_gb}
            elif d_low.startswith("d:"):
                stor_map["d"] = {"idx": idx, "unit": unit, "size_units": size_units, "total_gb": total_gb}

        if_descr = snmp_walk_subtree(sock, ip, community, OID_IF_DESCR)
        if_oper = snmp_walk_subtree(sock, ip, community, OID_IF_OPER)
        if_hspeed = snmp_walk_subtree(sock, ip, community, OID_IF_HSPEED)
        hc_present = set(snmp_walk_subtree(sock, ip, community, OID_IF_HC_IN).keys())
        ip_adent = snmp_walk_subtree(sock, ip, community, OID_IP_ADENT_IFINDEX)

        ips_by_if = {}
        for ipv4_addr, if_i in ip_adent.items():
            ips_by_if.setdefault(str(if_i), []).append(str(ipv4_addr))

        nic_map = {}
        for idx, desc in if_descr.items():
            oper = int(if_oper.get(idx) or 2)
            if oper != 1:
                continue
            clean_desc = str(desc).rstrip(".").strip()
            if VIRTUAL_IF_RE.search(clean_desc):
                continue
            speed_mbps = int(if_hspeed.get(idx) or 0)
            bound_ips = ips_by_if.get(str(idx), [])
            nic_map[idx] = {
                "idx": idx,
                "name": clean_desc,
                "speed_mbps": speed_mbps,
                "use_hc64": idx in hc_present,
                "ips": bound_ips,
                "is_10_9_20": any(a.startswith("10.9.20.") for a in bound_ips),
            }

        return {
            "discovered_at": time.monotonic(),
            "stor_map": stor_map,
            "nic_map": nic_map,
        }

    def _poll_one_host(self, host_cfg, community):
        ip = host_cfg["ip"]
        t0 = time.monotonic()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            meta = self._meta_cache.get(ip)
            if not meta or (t0 - meta["discovered_at"]) > 120.0:
                meta = self._discover_host_indices(sock, ip, community)
                self._meta_cache[ip] = meta

            stor_map = meta["stor_map"]
            nic_map = meta["nic_map"]

            oids = [OID_SYS_UPTIME, OID_HR_SYS_UPTIME, OID_SYS_NAME, OID_TCP_CURR_ESTAB, OID_TCP_RETRANS_SEGS]
            for sk in ("ram", "c", "d"):
                if sk in stor_map:
                    oids.append(f"{OID_HR_STOR_USED}.{stor_map[sk]['idx']}")
            for n_idx, nm in nic_map.items():
                if nm.get("use_hc64"):
                    oids.append(f"{OID_IF_HC_IN}.{n_idx}")
                    oids.append(f"{OID_IF_HC_OUT}.{n_idx}")
                else:
                    oids.append(f"{OID_IF_IN_OCT32}.{n_idx}")
                    oids.append(f"{OID_IF_OUT_OCT32}.{n_idx}")
                oids.append(f"{OID_IF_IN_DISCARDS}.{n_idx}")
                oids.append(f"{OID_IF_OUT_DISCARDS}.{n_idx}")
                oids.append(f"{OID_IF_IN_ERRORS}.{n_idx}")
                oids.append(f"{OID_IF_OUT_ERRORS}.{n_idx}")

            vals = snmp_get(sock, ip, community, oids, timeout=1.2)
            cpu_loads = snmp_walk_subtree(sock, ip, community, OID_HR_PROC_LOAD, max_rep=24, timeout=1.2)
            svc_targets = DB_CRITICAL_WIN_SERVICES if host_cfg["is_db"] else NODE_CRITICAL_WIN_SERVICES
            svc_ok, svc_tot, svc_stopped = snmp_check_win_services(sock, ip, community, svc_targets, timeout=1.2)
            mono_now = time.monotonic()
            lat_ms = round((mono_now - t0) * 1000.0, 1)

            cpu_list = [int(v) for v in cpu_loads.values() if isinstance(v, int)]
            cpu_avg = round(sum(cpu_list) / len(cpu_list), 1) if cpu_list else 0.0
            cpu_max_thread = max(cpu_list) if cpu_list else 0

            def _calc_vol(sk):
                if sk not in stor_map:
                    return None
                sm = stor_map[sk]
                used_u = int(vals.get(f"{OID_HR_STOR_USED}.{sm['idx']}") or 0)
                used_gb = round((used_u * sm["unit"]) / (1024 ** 3), 2)
                tot_gb = sm["total_gb"]
                free_gb = round(max(0.0, tot_gb - used_gb), 2)
                pct = round((used_gb / tot_gb) * 100.0, 1) if tot_gb > 0 else 0.0
                return {"total_gb": tot_gb, "used_gb": used_gb, "free_gb": free_gb, "used_pct": pct}

            ram_info = _calc_vol("ram")
            c_info = _calc_vol("c")
            d_info = _calc_vol("d")

            # Cálculo diferencial exacto de tráfico (compensa caché de 10s de inetmib1.dll en Windows Server)
            prev = self._prev_counters.get(ip)
            curr_nic_octs = {}
            nics_live = []
            tot_rx_mbps = 0.0
            tot_tx_mbps = 0.0
            max_speed_mbps = 0

            tot_discards = 0
            tot_errors = 0
            ports_10g = 0

            for n_idx, nm in nic_map.items():
                use_hc = nm.get("use_hc64")
                in_oid = f"{OID_IF_HC_IN if use_hc else OID_IF_IN_OCT32}.{n_idx}"
                out_oid = f"{OID_IF_HC_OUT if use_hc else OID_IF_OUT_OCT32}.{n_idx}"
                in_oct = int(vals.get(in_oid) or 0)
                out_oct = int(vals.get(out_oid) or 0)
                n_disc = int(vals.get(f"{OID_IF_IN_DISCARDS}.{n_idx}") or 0) + int(vals.get(f"{OID_IF_OUT_DISCARDS}.{n_idx}") or 0)
                n_err = int(vals.get(f"{OID_IF_IN_ERRORS}.{n_idx}") or 0) + int(vals.get(f"{OID_IF_OUT_ERRORS}.{n_idx}") or 0)
                tot_discards += n_disc
                tot_errors += n_err
                if nm["speed_mbps"] >= 10000:
                    ports_10g += 1

                prev_nic = (prev or {}).get("nics", {}).get(n_idx)
                rx_m = 0.0
                tx_m = 0.0
                changed_ts = mono_now

                if prev_nic is not None:
                    p_in, p_out, p_ts, last_rx, last_tx = prev_nic
                    dt = mono_now - p_ts
                    if (in_oct != p_in or out_oct != p_out) and dt > 0.2:
                        d_in = (in_oct - p_in) if in_oct >= p_in else ((in_oct + (1 << 32) - p_in) if not use_hc else 0)
                        d_out = (out_oct - p_out) if out_oct >= p_out else ((out_oct + (1 << 32) - p_out) if not use_hc else 0)
                        rx_m = round((d_in * 8.0) / (dt * 1_000_000.0), 2)
                        tx_m = round((d_out * 8.0) / (dt * 1_000_000.0), 2)
                        changed_ts = mono_now
                    elif dt < 12.5:
                        # Dentro de la ventana de caché de inetmib1.dll (~10s): mantener última tasa medida
                        rx_m = last_rx
                        tx_m = last_tx
                        changed_ts = p_ts
                    else:
                        rx_m = 0.0
                        tx_m = 0.0
                        changed_ts = mono_now

                curr_nic_octs[n_idx] = (in_oct, out_oct, changed_ts, rx_m, tx_m)
                tot_rx_mbps += rx_m
                tot_tx_mbps += tx_m
                max_speed_mbps = max(max_speed_mbps, nm["speed_mbps"])
                nics_live.append({
                    "name": nm["name"],
                    "ips": nm.get("ips", []),
                    "is_10_9_20": nm.get("is_10_9_20", False),
                    "speed_mbps": nm["speed_mbps"],
                    "rx_mbps": rx_m,
                    "tx_mbps": tx_m,
                    "discards": n_disc,
                    "errors": n_err,
                })

            def _pick_subnet_nic(prefix_str, subnet_cidr):
                for nic_obj in nics_live:
                    matched_ip = next((a for a in nic_obj.get("ips", []) if a.startswith(prefix_str)), None)
                    if matched_ip:
                        spd = nic_obj["speed_mbps"] or 10000
                        rx_v = nic_obj["rx_mbps"]
                        tx_v = nic_obj["tx_mbps"]
                        return {
                            "ip": matched_ip,
                            "subnet": subnet_cidr,
                            "if_name": nic_obj["name"],
                            "speed_mbps": spd,
                            "rx_mbps": rx_v,
                            "tx_mbps": tx_v,
                            "total_mbps": round(rx_v + tx_v, 2),
                            "load_pct": round((max(rx_v, tx_v) / spd) * 100.0, 2) if spd > 0 else 0.0,
                            "discards": nic_obj["discards"],
                            "errors": nic_obj["errors"],
                        }
                return None

            net_10_9_20 = _pick_subnet_nic("10.9.20.", "10.9.20.0/24")
            net_10_9_204 = _pick_subnet_nic("10.9.204.", "10.9.204.0/24")

            # Tasa diferencial de retransmisiones TCP/s y conexiones activas
            tcp_estab = int(vals.get(OID_TCP_CURR_ESTAB) or 0)
            tcp_retrans_raw = int(vals.get(OID_TCP_RETRANS_SEGS) or 0)
            tcp_retrans_s = 0.0
            prev_tcp = (prev or {}).get("tcp")
            tcp_ts = mono_now
            if prev_tcp is not None:
                p_ret, p_tts, last_ret_s = prev_tcp
                dt_t = mono_now - p_tts
                if tcp_retrans_raw != p_ret and dt_t > 0.2:
                    d_ret = (tcp_retrans_raw - p_ret) if tcp_retrans_raw >= p_ret else (tcp_retrans_raw + (1 << 32) - p_ret)
                    tcp_retrans_s = round(d_ret / dt_t, 2)
                    tcp_ts = mono_now
                elif dt_t < 12.5:
                    tcp_retrans_s = last_ret_s
                    tcp_ts = p_tts

            self._prev_counters[ip] = {
                "nics": curr_nic_octs,
                "tcp": (tcp_retrans_raw, tcp_ts, tcp_retrans_s),
            }
            ticks = int(vals.get(OID_HR_SYS_UPTIME) or vals.get(OID_SYS_UPTIME) or 0)
            uptime_hours = round(ticks / 100.0 / 3600.0, 1)

            return ip, {
                "online": True,
                "ip": ip,
                "hostname": host_cfg["name"],
                "is_db": host_cfg["is_db"],
                "latency_ms": lat_ms,
                "uptime_hours": uptime_hours,
                "cpu_pct": cpu_avg,
                "cpu_max_thread_pct": cpu_max_thread,
                "logical_threads": len(cpu_list),
                "ram": ram_info,
                "c_drive": c_info,
                "d_drive": d_info,
                "rx_mbps": round(tot_rx_mbps, 2),
                "tx_mbps": round(tot_tx_mbps, 2),
                "net_10_9_20": net_10_9_20,
                "net_10_9_204": net_10_9_204,
                "gpu_live": self._get_gpu_cached(ip),
                "max_link_mbps": max_speed_mbps,
                "ports_10g_up": ports_10g,
                "net_discards": tot_discards,
                "net_errors": tot_errors,
                "tcp_established": tcp_estab,
                "tcp_retrans_per_sec": tcp_retrans_s,
                "win_services_ok": svc_ok,
                "win_services_total": svc_tot,
                "win_services_stopped": svc_stopped,
                "nics": nics_live,
            }
        except Exception as e:
            return ip, {
                "online": False,
                "ip": ip,
                "hostname": host_cfg["name"],
                "is_db": host_cfg["is_db"],
                "error": str(e),
            }
        finally:
            sock.close()

    def poll_once(self):
        t_all = time.monotonic()
        secrets = load_secrets()
        community = os.environ.get("VANTAGE_SNMP_COMMUNITY") or secrets.get("snmp_community") or "PRTG"
        db_cfg = secrets["domain_db"]
        hosts = [
            {"ip": db_cfg["ip"], "name": db_cfg["hostname"], "is_db": True}
        ] + [
            {"ip": n["ip"], "name": n["name"], "is_db": False}
            for n in secrets["nodes"]
        ]

        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(hosts)) as ex:
            futs = [ex.submit(self._poll_one_host, h, community) for h in hosts]
            for f in concurrent.futures.as_completed(futs):
                ip, r = f.result()
                results[ip] = r

        proc_online = [r for r in results.values() if r.get("online") and not r.get("is_db")]
        online_all = [r for r in results.values() if r.get("online")]

        cluster_cpu = round(sum(r["cpu_pct"] for r in proc_online) / len(proc_online), 1) if proc_online else 0.0
        cluster_rx = round(sum(r["rx_mbps"] for r in proc_online), 2)
        cluster_tx = round(sum(r["tx_mbps"] for r in proc_online), 2)
        cluster_20_rx = round(sum((r.get("net_10_9_20") or {}).get("rx_mbps", 0.0) for r in proc_online), 2)
        cluster_20_tx = round(sum((r.get("net_10_9_20") or {}).get("tx_mbps", 0.0) for r in proc_online), 2)
        cluster_204_rx = round(sum((r.get("net_10_9_204") or {}).get("rx_mbps", 0.0) for r in proc_online), 2)
        cluster_204_tx = round(sum((r.get("net_10_9_204") or {}).get("tx_mbps", 0.0) for r in proc_online), 2)
        now_ts = datetime.now().strftime("%H:%M:%S")
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        poll_ms = round((time.monotonic() - t_all) * 1000.0, 1)

        hist_point = {
            "ts": now_ts,
            "cluster_cpu_pct": cluster_cpu,
            "cluster_rx_mbps": cluster_rx,
            "cluster_tx_mbps": cluster_tx,
            "cluster_10_9_20_rx_mbps": cluster_20_rx,
            "cluster_10_9_20_tx_mbps": cluster_20_tx,
            "nodes": {
                r["hostname"]: {
                    "cpu_pct": r["cpu_pct"],
                    "rx_mbps": r["rx_mbps"],
                    "tx_mbps": r["tx_mbps"],
                    "rx_10_9_20_mbps": (r.get("net_10_9_20") or {}).get("rx_mbps", 0.0),
                    "tx_10_9_20_mbps": (r.get("net_10_9_20") or {}).get("tx_mbps", 0.0),
                }
                for r in proc_online
            },
        }

        with self._lock:
            self._latest = {
                "enabled": True,
                "interval_sec": self.interval_sec,
                "updated_at": now_iso,
                "time_short": now_ts,
                "poll_ms": poll_ms,
                "online_count": len(online_all),
                "total_count": len(hosts),
                "cluster_cpu_pct": cluster_cpu,
                "cluster_rx_mbps": cluster_rx,
                "cluster_tx_mbps": cluster_tx,
                "cluster_10_9_20_rx_mbps": cluster_20_rx,
                "cluster_10_9_20_tx_mbps": cluster_20_tx,
                "cluster_10_9_204_rx_mbps": cluster_204_rx,
                "cluster_10_9_204_tx_mbps": cluster_204_tx,
                "hosts": results,
            }
            self._history.append(hist_point)

        return self.get_snapshot()

    def _loop(self):
        # Primera lectura inmediata + segunda a 1.5s para inicializar delta de octetos de red
        try:
            self.poll_once()
            time.sleep(1.5)
            self.poll_once()
        except Exception:
            pass
        while True:
            time.sleep(self.interval_sec)
            try:
                self.poll_once()
            except Exception:
                pass


if __name__ == "__main__":
    p = SnmpLivePoller(interval_sec=2.0)
    p.poll_once()
    time.sleep(2.0)
    import json
    print(json.dumps(p.poll_once(), indent=2, ensure_ascii=False))
