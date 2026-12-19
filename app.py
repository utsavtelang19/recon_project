import os
import re
import json
import time
import uuid
import shutil
import socket
import subprocess
import threading
import ftplib
import csv
import io
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, date, timedelta

from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash, Response
from config import (
    SECRET_KEY, DATABASE_URI, ACTIVE_DB_TYPE,
    ADMIN_USERNAME, ADMIN_EMAIL, ADMIN_PASSWORD,
    PLAN_LIMITS, PLAN_NAMES, PLAN_PRICING
)
from models import db, User, ScanLog
from auth import auth_bp, login_required, admin_required, get_current_user
from admin_routes import admin_bp

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'templates'),
    static_folder=os.path.join(BASE_DIR, 'static')
)
app.config['SECRET_KEY'] = SECRET_KEY
app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URI
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize database
db.init_app(app)

# Register Blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(admin_bp)

# Context processor for templates
@app.context_processor
def inject_global_vars():
    user = get_current_user()
    return {
        'current_user': user,
        'active_db_type': ACTIVE_DB_TYPE,
        'plan_limits': PLAN_LIMITS,
        'plan_names': PLAN_NAMES,
        'plan_pricing': PLAN_PRICING
    }

def init_database():
    """Creates database tables and seeds initial administrator if absent."""
    try:
        with app.app_context():
            db.create_all()
            # Check if any admin exists
            admin = User.query.filter_by(role='admin').first()
            if not admin:
                admin = User(
                    username=ADMIN_USERNAME,
                    email=ADMIN_EMAIL,
                    role='admin',
                    plan_tier='lifetime',
                    daily_limit=PLAN_LIMITS['lifetime'],
                    checks_today=0,
                    is_active=True
                )
                admin.set_password(ADMIN_PASSWORD)
                db.session.add(admin)
                db.session.commit()
                print(f"[Init] Created default administrator: '{ADMIN_USERNAME}'.")
            else:
                print(f"[Init] Database ready. Active Admin account exists: '{admin.username}'.")
    except Exception as e:
        print(f"[Init Database Warning] {e}")

def run_command(command_list, timeout=15):
    """Safely executes a system command and returns output string."""
    try:
        result = subprocess.run(command_list, capture_output=True, text=True, timeout=timeout)
        return result.stdout if result.stdout else result.stderr
    except subprocess.TimeoutExpired:
        return "Command timed out."
    except Exception as e:
        return f"Execution error: {str(e)}"

# ==========================================
# PAGE ROUTES
# ==========================================

@app.route('/')
@app.route('/api/index')
def home():
    user = get_current_user()
    if not user:
        return redirect(url_for('auth.login'))
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
@login_required
def dashboard():
    user = get_current_user()
    user.reset_quota_if_new_day()
    time_info = User.get_time_until_midnight()
    
    # Recent scans for current user
    user_recent_scans = ScanLog.query.filter_by(user_id=user.id).order_by(ScanLog.created_at.desc()).limit(10).all()
    
    return render_template(
        'dashboard.html',
        user=user,
        time_info=time_info,
        recent_scans=user_recent_scans
    )

@app.route('/plans')
@login_required
def plans():
    user = get_current_user()
    return render_template('plans.html', user=user, pricing=PLAN_PRICING)

@app.route('/history')
@login_required
def history():
    user = get_current_user()
    page = request.args.get('page', 1, type=int)
    scan_type = request.args.get('type', '').strip()
    query = ScanLog.query.filter_by(user_id=user.id)
    if scan_type:
        query = query.filter_by(scan_type=scan_type)
    
    pagination = query.order_by(ScanLog.created_at.desc()).paginate(page=page, per_page=15, error_out=False)
    return render_template('history.html', user=user, pagination=pagination, current_type=scan_type)

# ==========================================
# API USER / UPGRADE ENDPOINTS
# ==========================================

@app.route('/api/user/status')
@login_required
def user_status():
    user = get_current_user()
    return jsonify(user.to_dict())

@app.route('/api/user/upgrade', methods=['POST'])
@login_required
def user_upgrade():
    user = get_current_user()
    data = request.json or {}
    tier = data.get('plan_tier', '').lower()
    
    if tier not in PLAN_LIMITS:
        return jsonify({'error': f'Invalid plan tier. Available: {list(PLAN_LIMITS.keys())}'}), 400

    user.set_plan(tier)
    return jsonify({
        'success': True,
        'message': f"Congratulations! You are now subscribed to the {PLAN_NAMES[tier]} with {user.daily_limit} IP checks/day.",
        'user': user.to_dict()
    })

@app.route('/api/history/export')
@login_required
def export_history():
    user = get_current_user()
    export_format = request.args.get('format', 'csv').lower()
    scans = ScanLog.query.filter_by(user_id=user.id).order_by(ScanLog.created_at.desc()).all()

    if export_format == 'json':
        data = [s.to_dict() for s in scans]
        return Response(
            json.dumps(data, indent=2),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment;filename=recon_scan_history_{user.username}.json'}
        )
    
    # CSV default
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Timestamp', 'Target', 'Resolved IP', 'Scan Type', 'Status', 'Summary'])
    for s in scans:
        writer.writerow([s.id, s.created_at.strftime('%Y-%m-%d %H:%M:%S'), s.target, s.resolved_ip or '', s.scan_type, s.status, s.result_summary or ''])
    
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment;filename=recon_scan_history_{user.username}.csv'}
    )

# ==========================================
# SCAN API ENDPOINTS (AUTHENTICATED & QUOTA ENFORCED)
# ==========================================

def enforce_quota_and_log(target, scan_type, params=None):
    """
    Validates if user has remaining quota.
    If allowed: consumes 1 check and returns (True, None, resolved_ip)
    If denied: returns (False, error_response, None)
    """
    user = get_current_user()
    allowed, remaining, msg = user.can_scan()
    if not allowed:
        return False, jsonify({
            'error': msg,
            'code': 'QUOTA_EXCEEDED',
            'daily_limit': user.daily_limit,
            'checks_today': user.checks_today,
            'remaining_checks': 0,
            'reset_countdown': User.get_time_until_midnight()['countdown_str']
        }), 429

    # Consume quota
    user.consume_check()
    return True, None, None

def log_scan_result(target, resolved_ip, scan_type, parameters, status, summary, full_output, user_id=None):
    """Saves the scan record in database."""
    if user_id is None:
        user = get_current_user()
        user_id = user.id if user else None
    if user_id is None:
        return
    try:
        log = ScanLog(
            user_id=user_id,
            target=target,
            resolved_ip=resolved_ip,
            scan_type=scan_type,
            parameters=json.dumps(parameters) if parameters else None,
            status=status,
            result_summary=summary[:1000] if summary else None,
            full_output=full_output[:100000] if full_output else None
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        print(f"[ScanLog Error] Failed to persist scan log: {e}")

@app.route('/api/scan/metadata', methods=['POST'])
@login_required
def scan_metadata():
    data = request.json or {}
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'error': 'No target provided'}), 400

    can_proceed, err_resp, code = enforce_quota_and_log(target, 'metadata')
    if not can_proceed:
        return err_resp, code

    try:
        resolved_ip = socket.gethostbyname(target)
        status = 'SUCCESS'
    except Exception as e:
        resolved_ip = 'Could not resolve hostname'
        status = 'ERROR'

    user = get_current_user()
    log_scan_result(
        target=target,
        resolved_ip=resolved_ip,
        scan_type='metadata',
        parameters={'target': target},
        status=status,
        summary=f"Resolved IP: {resolved_ip}",
        full_output=f"Target: {target}\nResolved IP: {resolved_ip}"
    )

    return jsonify({
        'target': target,
        'resolved_ip': resolved_ip,
        'remaining_checks': user.get_remaining_checks(),
        'checks_today': user.checks_today,
        'daily_limit': user.daily_limit
    })

# ==========================================
# CROSS-PLATFORM & CLOUD-COMPATIBLE RECON ENGINES
# ==========================================

def resolve_dns_cross_platform(target):
    """Executes system dig/nslookup with tight timeouts, falling back to pure Python DNS resolution."""
    output = ""
    if os.name == 'nt':
        dns_bin = shutil.which('nslookup')
        if dns_bin:
            dns_command = [dns_bin, '-timeout=2', '-type=any', target]
            output = run_command(dns_command, timeout=6)
    else:
        dns_bin = shutil.which('dig')
        if dns_bin:
            dns_command = [dns_bin, 'any', target, '+noall', '+answer', '+time=2', '+tries=1']
            output = run_command(dns_command, timeout=6)

    low = output.lower()
    needs_fallback = (
        not output.strip()
        or 'no such file or directory' in low
        or 'execution error' in low
        or 'command timed out' in low
        or 'connection timed out' in low
        or 'no servers could be reached' in low
    )

    # Fallback to fast native Python DNS resolver (also avoids RFC 8482 ANY query stalls)
    if needs_fallback:
        lines = [f"[+] DNS Nameserver Audit for {target} (via Python Native Resolver):"]
        
        # 1. Try dnspython
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.timeout = 1.5
            resolver.lifetime = 2.0
            for rtype in ['A', 'NS', 'MX', 'TXT', 'CNAME']:
                try:
                    answers = resolver.resolve(target, rtype)
                    for rdata in answers:
                        lines.append(f"  {rtype.ljust(6)} : {rdata.to_text()}")
                except Exception:
                    pass
        except Exception:
            pass

        # 2. Standard library socket fallback
        try:
            host, aliases, addrs = socket.gethostbyname_ex(target)
            if not any(l.strip().startswith('A ') for l in lines):
                for a in addrs:
                    lines.append(f"  A      : {a}")
            if aliases:
                lines.append(f"  CNAME  : {', '.join(aliases)}")
            lines.append(f"  CANON  : {host}")
        except Exception as e:
            if len(lines) == 1:
                lines.append(f"  [-] Resolution status: {str(e)}")

        return "\n".join(lines)

    return output

def _can_use_raw_sockets():
    """Returns True if the process can open raw ICMP sockets (needed for nmap -sS/-O/-A)."""
    if os.name == 'nt':
        return True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
        return True
    except Exception:
        return False

def _is_raw_socket_error(text):
    low = (text or '').lower()
    return any(k in low for k in (
        'raw socket', 'sock_raw', 'requires root privileges',
        'operation not permitted', 'not permitted', 'permission denied',
        'lacking privilege', 'cap_net_raw', 'dnet: failed to open'
    ))

def _probe_tcp_port(resolved_ip, port, timeout=0.8):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return port if s.connect_ex((resolved_ip, port)) == 0 else None
    except Exception:
        return None
    finally:
        s.close()

def ping_cross_platform(target):
    """Executes ICMP ping with strict per-packet timeouts, falling back quickly to concurrent Python TCP RTT probing."""
    output = ""
    fallback_reason = None
    ping_bin = shutil.which('ping')

    if ping_bin:
        if os.name == 'nt':
            ping_command = [ping_bin, '-n', '3', '-w', '1500', target]
        else:
            ping_command = [ping_bin, '-c', '3', '-W', '2', target]
        output = run_command(ping_command, timeout=8)
        low = output.lower()
        if 'no such file or directory' in low or 'execution error' in low:
            fallback_reason = "ICMP ping binary unavailable"
        elif _is_raw_socket_error(output) or "couldn't open" in low or 'could not open' in low:
            fallback_reason = "ICMP raw sockets blocked by container policy"
        elif 'command timed out' in low:
            fallback_reason = "ICMP ping timed out (target or cloud firewall may drop ICMP)"
        elif '100% packet loss' in low or '0 received' in low or '100% loss' in low:
            fallback_reason = "ICMP echo blocked (100% loss)"
    else:
        fallback_reason = "ICMP ping binary not installed"

    if fallback_reason:
        try:
            resolved_ip = socket.gethostbyname(target)
        except Exception:
            resolved_ip = target

        lines = [
            f"[+] Active Host Latency Assessment: {target} ({resolved_ip})",
            f"[*] Mode: Python TCP Latency Probe ({fallback_reason})\n"
        ]

        # Probe common ports concurrently so fallback finishes in < 1s instead of ~5s
        probe_ports = [443, 80, 53, 22]
        active_port = 80
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(_probe_tcp_port, resolved_ip, p, 0.8) for p in probe_ports]
            for f in futures:
                found = f.result()
                if found is not None:
                    active_port = found
                    break

        latencies = []
        for i in range(1, 4):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            t0 = time.perf_counter()
            try:
                s.connect((resolved_ip, active_port))
                lat = (time.perf_counter() - t0) * 1000.0
                latencies.append(lat)
                lines.append(f"  Probe {i}: Reply from {resolved_ip}: port={active_port} time={lat:.2f}ms")
            except Exception:
                lat = (time.perf_counter() - t0) * 1000.0
                # Fast RST still confirms the host is online
                if lat < 1400:
                    latencies.append(lat)
                    lines.append(f"  Probe {i}: Reply from {resolved_ip}: TCP ACK time={lat:.2f}ms")
                else:
                    lines.append(f"  Probe {i}: Request to {resolved_ip} timed out.")
            finally:
                s.close()

        if latencies:
            avg_lat = sum(latencies) / len(latencies)
            lines.append(f"\n--- Latency Statistics for {target} ---")
            lines.append(f"  Packets: Sent = 3, Received = {len(latencies)}, Loss = {3 - len(latencies)}")
            lines.append(f"  Round Trip Time: Min = {min(latencies):.2f}ms, Max = {max(latencies):.2f}ms, Avg = {avg_lat:.2f}ms")
            lines.append("[+] Status: Host is ONLINE and responsive.")
        else:
            lines.append("[-] Host did not respond to ICMP or common TCP ports (443, 80, 53, 22).")

        return "\n".join(lines)

    return output

def scan_ports_cross_platform(resolved_ip):
    """Executes nmap port scan, falling back to fast Python socket port scanner if nmap binary is absent."""
    open_ports = []
    nmap_failed = False

    try:
        import nmap
        nm = nmap.PortScanner()
        # Use unprivileged TCP connect scan when container blocks raw sockets (e.g. Render)
        nmap_args = '-F -T4 --open' if _can_use_raw_sockets() else '--unprivileged -sT -Pn -F -T4 --open'
        nm.scan(hosts=resolved_ip, arguments=nmap_args)
        if resolved_ip in nm.all_hosts():
            for proto in nm[resolved_ip].all_protocols():
                lport = nm[resolved_ip][proto].keys()
                for port in sorted(lport):
                    state = nm[resolved_ip][proto][port]['state']
                    name = nm[resolved_ip][proto][port]['name']
                    open_ports.append({
                        'port': port,
                        'protocol': proto,
                        'state': state,
                        'service': name
                    })
            return open_ports, 'SUCCESS'
    except Exception as e:
        nmap_failed = True

    # Cloud Serverless Fallback: Fast concurrent Python socket port scanner
    from concurrent.futures import ThreadPoolExecutor

    COMMON_PORTS = {
        21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain',
        80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 445: 'microsoft-ds',
        993: 'imaps', 995: 'pop3s', 1433: 'ms-sql-s', 3306: 'mysql',
        3389: 'ms-wbt-server', 5432: 'postgresql', 8080: 'http-proxy', 8443: 'https-alt'
    }

    def test_port(port, service):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        try:
            if s.connect_ex((resolved_ip, port)) == 0:
                return {
                    'port': port,
                    'protocol': 'tcp',
                    'state': 'open',
                    'service': f"{service} [cloud socket probe]"
                }
        except Exception:
            pass
        finally:
            s.close()
        return None

    with ThreadPoolExecutor(max_workers=18) as executor:
        futures = [executor.submit(test_port, p, s) for p, s in COMMON_PORTS.items()]
        for f in futures:
            res = f.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x['port'])
    return open_ports, 'SUCCESS'

@app.route('/api/scan/dns', methods=['POST'])
@login_required
def scan_dns():
    data = request.json or {}
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'error': 'No target provided'}), 400
    if target.startswith('-'):
        return jsonify({'error': 'Invalid target format.'}), 400

    can_proceed, err_resp, code = enforce_quota_and_log(target, 'dns')
    if not can_proceed:
        return err_resp, code

    dns_info = resolve_dns_cross_platform(target)
    status = 'SUCCESS' if ('Record' in dns_info or 'Answer' in dns_info or 'A      :' in dns_info) else 'ERROR'

    user = get_current_user()
    log_scan_result(
        target=target,
        resolved_ip=None,
        scan_type='dns',
        parameters={'target': target},
        status=status,
        summary=f"DNS lookup completed for {target}",
        full_output=dns_info
    )

    return jsonify({
        'dns': dns_info,
        'remaining_checks': user.get_remaining_checks(),
        'checks_today': user.checks_today,
        'daily_limit': user.daily_limit
    })

@app.route('/api/scan/ping', methods=['POST'])
@login_required
def scan_ping():
    data = request.json or {}
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'error': 'No target provided'}), 400
    if target.startswith('-'):
        return jsonify({'error': 'Invalid target format.'}), 400

    can_proceed, err_resp, code = enforce_quota_and_log(target, 'ping')
    if not can_proceed:
        return err_resp, code

    ping_info = ping_cross_platform(target)
    status = 'SUCCESS' if ('Reply' in ping_info or 'bytes from' in ping_info.lower()) else 'ERROR'

    user = get_current_user()
    log_scan_result(
        target=target,
        resolved_ip=None,
        scan_type='ping',
        parameters={'target': target},
        status=status,
        summary=f"Live Ping test status: {status}",
        full_output=ping_info
    )

    return jsonify({
        'ping': ping_info,
        'remaining_checks': user.get_remaining_checks(),
        'checks_today': user.checks_today,
        'daily_limit': user.daily_limit
    })

@app.route('/api/scan/ports', methods=['POST'])
@login_required
def scan_ports():
    data = request.json or {}
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'error': 'No target provided'}), 400
    if target.startswith('-'):
        return jsonify({'error': 'Invalid target format.'}), 400

    can_proceed, err_resp, code = enforce_quota_and_log(target, 'ports')
    if not can_proceed:
        return err_resp, code

    try:
        resolved_ip = socket.gethostbyname(target)
    except Exception:
        resolved_ip = 'Could not resolve hostname'

    if resolved_ip != 'Could not resolve hostname':
        open_ports, status = scan_ports_cross_platform(resolved_ip)
    else:
        open_ports = ["Skipped port scan due to unresolved IP."]
        status = 'ERROR'

    user = get_current_user()
    log_scan_result(
        target=target,
        resolved_ip=resolved_ip,
        scan_type='ports',
        parameters={'target': target},
        status=status,
        summary=f"Detected {len(open_ports)} open port entries" if status == 'SUCCESS' else "Port scan error",
        full_output=json.dumps(open_ports, indent=2)
    )

    return jsonify({
        'ports': open_ports,
        'remaining_checks': user.get_remaining_checks(),
        'checks_today': user.checks_today,
        'daily_limit': user.daily_limit
    })

@app.route('/api/anonymous-check', methods=['POST'])
@login_required
def anonymous_check():
    data = request.json or {}
    target = data.get('target', '').strip()
    port = data.get('port', 21)

    if not target:
        return jsonify({'error': 'No target provided'}), 400

    try:
        port = int(port)
    except ValueError:
        return jsonify({'error': 'Invalid port number'}), 400

    can_proceed, err_resp, code = enforce_quota_and_log(target, 'ftp_anonymous', {'port': port})
    if not can_proceed:
        return err_resp, code

    user = get_current_user()
    status_label = 'UNKNOWN'
    msg = ''

    if port == 21:
        try:
            with ftplib.FTP() as ftp:
                ftp.connect(target, port, timeout=5)
                ftp.login('anonymous', 'anonymous@example.com')
                status_label = 'VULNERABLE'
                msg = 'Anonymous FTP login is allowed!'
        except ftplib.error_perm:
            status_label = 'SECURE'
            msg = 'Anonymous login rejected by FTP server.'
        except Exception as e:
            status_label = 'ERROR'
            msg = f'Could not connect or check target: {str(e)}'
    else:
        status_label = 'UNKNOWN'
        msg = 'Anonymous checking is only optimized for FTP (Port 21) right now.'

    log_scan_result(
        target=target,
        resolved_ip=None,
        scan_type='ftp_anonymous',
        parameters={'port': port},
        status=status_label,
        summary=f"FTP Anonymous Check [{status_label}]: {msg}",
        full_output=f"Target: {target}:{port}\nStatus: {status_label}\nDetails: {msg}"
    )

    return jsonify({
        'status': status_label,
        'message': msg,
        'remaining_checks': user.get_remaining_checks(),
        'checks_today': user.checks_today,
        'daily_limit': user.daily_limit
    })

# ==========================================
# DEEP NMAP BACKGROUND JOB ENGINE (LIVE ETA)
# ==========================================

SCAN_JOBS = {}
SCAN_JOBS_LOCK = threading.Lock()
JOB_TTL_SECONDS = 3600
MAX_JOB_OUTPUT_LINES = 2000
NMAP_MAX_DURATION = 1200

TIMING_RE = re.compile(
    r'About\s+([\d.]+)%\s+done;\s+ETC:\s+[\d:]+\s+\((\d+):(\d+):(\d+)\s+remaining\)',
    re.IGNORECASE
)
PHASE_STATS_RE = re.compile(r'undergoing\s+([^,\n]+)', re.IGNORECASE)
PHASE_INIT_RE = re.compile(r'Initiating\s+(.+?)\s+at\s+[\d:]+', re.IGNORECASE)
PHASE_DONE_RE = re.compile(r'Completed\s+(.+?)\s+at\s+[\d:]+', re.IGNORECASE)

def _format_duration(seconds):
    if seconds is None:
        return "Calculating..."
    seconds = max(0, int(round(seconds)))
    hrs, rem = divmod(seconds, 3600)
    mins, secs = divmod(rem, 60)
    if hrs > 0:
        return f"{hrs}h {mins:02d}m {secs:02d}s"
    if mins > 0:
        return f"{mins}m {secs:02d}s"
    return f"{secs}s"

def _cleanup_old_jobs():
    now = time.time()
    with SCAN_JOBS_LOCK:
        expired = [
            jid for jid, job in SCAN_JOBS.items()
            if job.get('status') != 'running' and (now - job.get('finished_at', now)) > JOB_TTL_SECONDS
        ]
        for jid in expired:
            SCAN_JOBS.pop(jid, None)

def _parse_nmap_progress(line, job):
    """Updates job progress percentage, current phase, and ETA from Nmap verbose/stats lines."""
    timing_match = TIMING_RE.search(line)
    if timing_match:
        pct = float(timing_match.group(1))
        hrs = int(timing_match.group(2))
        mins = int(timing_match.group(3))
        secs = int(timing_match.group(4))
        eta_sec = hrs * 3600 + mins * 60 + secs
        job['progress_pct'] = min(99.9, max(0.0, pct))
        job['eta_seconds'] = eta_sec
        job['eta_updated_at'] = time.time()
        return

    init_match = PHASE_INIT_RE.search(line)
    if init_match:
        phase = init_match.group(1).strip()
        job['phase'] = phase
        job['progress_pct'] = 0.0
        job['eta_seconds'] = None
        job['eta_updated_at'] = time.time()
        return

    stats_match = PHASE_STATS_RE.search(line)
    if stats_match:
        job['phase'] = stats_match.group(1).strip()
        return

    done_match = PHASE_DONE_RE.search(line)
    if done_match:
        phase = done_match.group(1).strip()
        job['phase'] = f"Completed {phase}"
        return

def _build_nmap_command(target, privileged=True):
    if privileged:
        return ['nmap', '-p-', '-A', '-T4', '-v', '--stats-every', '2s', target]
    return ['nmap', '--unprivileged', '-sT', '-Pn', '-sV', '-sC', '-p-', '-T4', '-v', '--stats-every', '2s', target]

def _run_nmap_job(job_id, user_id, target, command):
    """Background worker that executes Nmap with live stdout streaming, ETA tracking, and unprivileged fallback."""
    def append_line(text):
        with SCAN_JOBS_LOCK:
            job = SCAN_JOBS.get(job_id)
            if not job:
                return
            job['lines'].append(text)
            if len(job['lines']) > MAX_JOB_OUTPUT_LINES:
                job['lines'] = job['lines'][-MAX_JOB_OUTPUT_LINES:]
            _parse_nmap_progress(text, job)

    def stream_command(nmap_bin, cmd, deadline):
        collected_lines = []
        raw_socket_failed = False
        timed_out_flag = False
        cancelled_flag = False

        run_cmd = [nmap_bin] + cmd[1:]
        append_line(f"[+] Executing: {' '.join(cmd)}")

        p = subprocess.Popen(
            run_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            shell=False
        )
        with SCAN_JOBS_LOCK:
            job = SCAN_JOBS.get(job_id)
            if job:
                job['process'] = p
                job['phase'] = 'Starting Nmap scan...'

        if p.stdout is not None:
            for raw_line in p.stdout:
                line = raw_line.rstrip('\r\n')
                collected_lines.append(line)
                append_line(line)

                if '--unprivileged' not in cmd and _is_raw_socket_error(line):
                    raw_socket_failed = True
                    p.terminate()
                    break

                with SCAN_JOBS_LOCK:
                    job = SCAN_JOBS.get(job_id)
                    if job and job.get('cancel_requested'):
                        cancelled_flag = True
                        p.terminate()
                        break

                if time.time() > deadline:
                    timed_out_flag = True
                    p.kill()
                    break

        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=2)

        with SCAN_JOBS_LOCK:
            job = SCAN_JOBS.get(job_id)
            if job and job.get('cancel_requested'):
                cancelled_flag = True

        return collected_lines, raw_socket_failed, timed_out_flag, cancelled_flag

    output = ""
    status = 'ERROR'
    summary = ""
    active_command = list(command)
    nmap_bin = shutil.which('nmap')

    try:
        if not nmap_bin:
            raise FileNotFoundError("nmap binary not found")

        deadline = time.time() + NMAP_MAX_DURATION
        collected, raw_socket_failed, timed_out, cancelled = stream_command(nmap_bin, active_command, deadline)

        # If container blocks raw sockets mid-launch, automatically switch to unprivileged TCP connect mode
        if raw_socket_failed and not cancelled and not timed_out:
            append_line("\n[*] Raw sockets blocked by hosting environment — retrying with Unprivileged TCP Scan...")
            append_line("[*] Mode: --unprivileged -sT -Pn -sV -sC -p- (OS fingerprinting -O skipped).")
            with SCAN_JOBS_LOCK:
                job = SCAN_JOBS.get(job_id)
                if job:
                    job['phase'] = 'Switching to Unprivileged TCP Scan...'
                    job['progress_pct'] = 0.0
                    job['eta_seconds'] = None
                    job['eta_updated_at'] = time.time()
            active_command = _build_nmap_command(target, privileged=False)
            collected, _, timed_out, cancelled = stream_command(nmap_bin, active_command, deadline)

        if cancelled:
            output = "\n".join(collected) + "\n\n[!] Deep scan cancelled by user."
            status = 'ERROR'
            summary = f"Deep scan cancelled by user for {target}"
            final_state = 'cancelled'
        elif timed_out:
            output = "\n".join(collected) + "\n\n[!] The deep Nmap scan timed out (longer than 20 minutes)."
            status = 'ERROR'
            summary = 'Deep scan timed out'
            final_state = 'error'
        else:
            output = "\n".join(collected).strip() or "Nmap completed without returning output."
            if _is_raw_socket_error(output) and '--unprivileged' not in active_command:
                status = 'ERROR'
                summary = f"Raw socket permission error on {target}"
                final_state = 'error'
            else:
                status = 'SUCCESS'
                mode_label = 'Unprivileged TCP' if '--unprivileged' in active_command else 'Full Privileged'
                summary = f"{mode_label} Nmap scan completed on {target}"
                final_state = 'completed'

    except FileNotFoundError:
        with SCAN_JOBS_LOCK:
            job = SCAN_JOBS.get(job_id)
            if job:
                job['phase'] = 'Running fast socket audit fallback...'
                job['progress_pct'] = 25.0
                job['eta_seconds'] = 4
                job['eta_updated_at'] = time.time()

        try:
            resolved_ip = socket.gethostbyname(target)
        except Exception:
            resolved_ip = target

        open_ports, _ = scan_ports_cross_platform(resolved_ip)
        lines = [
            f"Starting Enterprise Reconnaissance Report for: {target} ({resolved_ip})",
            "Host is up. Evaluated core enterprise network services.\n",
            "PORT      STATE  SERVICE",
            "----------------------------------------"
        ]
        for p in open_ports:
            lines.append(f"{str(p['port']) + '/tcp':<9} {p['state']:<6} {p['service']}")
        if not open_ports:
            lines.append("All scanned top ports are closed or filtered.")
        lines.append("\n========================================================")
        lines.append("[*] AUDIT PROFILE NOTE: Cloud Serverless Environment Active.")
        lines.append("[*] Ports probed via high-speed asynchronous TCP socket engine.")
        lines.append("[*] For raw kernel packet OS fingerprinting (-A / 65535 ports),")
        lines.append("    deploy with Render Docker using our included Dockerfile!")
        lines.append("========================================================")
        output = "\n".join(lines)
        status = 'SUCCESS'
        summary = f"Serverless port audit completed for {target} ({len(open_ports)} open ports)"
        final_state = 'completed'
    except Exception as e:
        output = f'Nmap execution notice: {str(e)}'
        status = 'ERROR'
        summary = f"Execution notice: {str(e)}"
        final_state = 'error'

    with SCAN_JOBS_LOCK:
        job = SCAN_JOBS.get(job_id)
        if job:
            job['status'] = final_state
            job['report'] = output
            job['progress_pct'] = 100.0 if final_state == 'completed' else job.get('progress_pct', 0.0)
            job['eta_seconds'] = 0 if final_state == 'completed' else None
            job['phase'] = (
                'Scan completed' if final_state == 'completed'
                else 'Scan cancelled' if final_state == 'cancelled'
                else 'Scan failed / timed out'
            )
            job['finished_at'] = time.time()
            job['process'] = None

    with app.app_context():
        try:
            log_scan_result(
                target=target,
                resolved_ip=None,
                scan_type='nmap',
                parameters={'command': active_command},
                status=status,
                summary=summary,
                full_output=output,
                user_id=user_id
            )
        finally:
            db.session.remove()

@app.route('/api/scan/nmap', methods=['POST'])
@login_required
def scan_nmap():
    data = request.json or {}
    target = data.get('target', '').strip()

    if not target:
        return jsonify({'error': 'No target IP or domain provided'}), 400
    if target.startswith('-'):
        return jsonify({'error': 'Invalid target format.'}), 400

    can_proceed, err_resp, code = enforce_quota_and_log(target, 'nmap')
    if not can_proceed:
        return err_resp, code

    _cleanup_old_jobs()
    user = get_current_user()
    job_id = str(uuid.uuid4())
    privileged = _can_use_raw_sockets()
    command = _build_nmap_command(target, privileged=privileged)
    now = time.time()

    initial_lines = [
        f"[+] Initiating deep network assessment against: {target}",
        (
            "[+] Profile active: All-Ports (-p-), Aggressive Auditing (-A), Verbose (-v)"
            if privileged else
            "[*] Cloud container detected (no raw socket privilege) — using Unprivileged TCP mode (--unprivileged -sT -Pn -sV -sC -p-)."
        ),
        "[+] Live progress polling enabled (--stats-every 2s). Calculating ETA..."
    ]

    with SCAN_JOBS_LOCK:
        SCAN_JOBS[job_id] = {
            'job_id': job_id,
            'user_id': user.id,
            'target': target,
            'status': 'running',
            'phase': 'Initializing Nmap engine...' if privileged else 'Initializing Unprivileged TCP Nmap...',
            'progress_pct': 0.0,
            'started_at': now,
            'finished_at': None,
            'eta_seconds': None,
            'eta_updated_at': now,
            'lines': initial_lines,
            'report': None,
            'process': None,
            'cancel_requested': False
        }

    worker = threading.Thread(
        target=_run_nmap_job,
        args=(job_id, user.id, target, command),
        daemon=True
    )
    worker.start()

    return jsonify({
        'job_id': job_id,
        'status': 'running',
        'phase': 'Initializing Nmap engine...',
        'progress_pct': 0.0,
        'elapsed_seconds': 0,
        'eta_seconds': None,
        'eta_text': 'Calculating ETA...',
        'remaining_checks': user.get_remaining_checks(),
        'checks_today': user.checks_today,
        'daily_limit': user.daily_limit
    }), 202

@app.route('/api/scan/nmap/status/<job_id>', methods=['GET'])
@login_required
def scan_nmap_status(job_id):
    user = get_current_user()
    with SCAN_JOBS_LOCK:
        job = SCAN_JOBS.get(job_id)
        if not job:
            return jsonify({'error': 'Scan job not found or expired.'}), 404
        if job['user_id'] != user.id and not user.is_admin():
            return jsonify({'error': 'Unauthorized access to scan job.'}), 403

        now = time.time()
        end_ts = job['finished_at'] if job['finished_at'] else now
        elapsed = max(0, int(end_ts - job['started_at']))

        eta_seconds = job['eta_seconds']
        if job['status'] == 'running' and eta_seconds is not None:
            drift = max(0, now - (job.get('eta_updated_at') or now))
            eta_seconds = max(0, int(round(eta_seconds - drift)))

        if job['status'] == 'completed':
            eta_text = 'Completed'
        elif job['status'] == 'cancelled':
            eta_text = 'Cancelled'
        elif job['status'] == 'error':
            eta_text = 'Stopped'
        elif eta_seconds is None:
            eta_text = 'Calculating ETA...'
        else:
            eta_text = f"~{_format_duration(eta_seconds)} remaining"

        return jsonify({
            'job_id': job_id,
            'status': job['status'],
            'phase': job['phase'],
            'progress_pct': round(job['progress_pct'], 1),
            'elapsed_seconds': elapsed,
            'elapsed_text': _format_duration(elapsed),
            'eta_seconds': eta_seconds,
            'eta_text': eta_text,
            'output': "\n".join(job['lines']),
            'report': job['report']
        })

@app.route('/api/scan/nmap/cancel/<job_id>', methods=['POST'])
@login_required
def scan_nmap_cancel(job_id):
    user = get_current_user()
    with SCAN_JOBS_LOCK:
        job = SCAN_JOBS.get(job_id)
        if not job:
            return jsonify({'error': 'Scan job not found or expired.'}), 404
        if job['user_id'] != user.id and not user.is_admin():
            return jsonify({'error': 'Unauthorized access to scan job.'}), 403
        if job['status'] == 'running':
            job['cancel_requested'] = True
            proc = job.get('process')
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
    return jsonify({'status': 'cancelling', 'job_id': job_id})

# Initialize the database on startup
init_database()

if __name__ == '__main__':
    app.run(debug=True, port=5000)
