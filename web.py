from flask import Flask, render_template, request, redirect, url_for, flash
import requests
import os
import json
from datetime import datetime, timedelta
import threading
import time
import shutil
import subprocess
from werkzeug.security import check_password_hash
from werkzeug.security import generate_password_hash
from notifier import notify_info, notify_error, notify_findings
import os
import re
import psutil


SCAN_ID_RE = re.compile(r"^\d{8}_\d{6}$")  # e.g. 20260218_183519

def list_takeover_scans(target):
    base = os.path.join("targets", target, "takeover")
    if not os.path.exists(base):
        return []

    scans = []
    for d in os.listdir(base):
        dpath = os.path.join(base, d)
        if os.path.isdir(dpath) and SCAN_ID_RE.match(d):
            scans.append(d)

    

    return sorted(scans, reverse=True)


def latest_subs_batch(target):
    tpath = target_path(target)
    if not os.path.exists(tpath):
        return None

    batches = []
    for fname in os.listdir(tpath):
        if fname.startswith("subs_") and fname.endswith(".txt"):
            fpath = os.path.join(tpath, fname)
            batches.append((fname, os.path.getmtime(fpath)))

    if not batches:
        return None

    # pick newest by mtime
    batches.sort(key=lambda x: x[1], reverse=True)
    return batches[0][0]



def update_notifications_from_batches(targets):
    notes = load_notifications()
    changed = False

    for target in targets:
        batch = latest_subs_batch(target)
        if not batch:
            continue

        batch_path = os.path.join(target_path(target), batch)
        lines = read_lines(batch_path)

        if not lines:
            continue  # empty batch = no new discoveries

        # If already notified for this same batch, skip
        prev = notes.get(target)
        if prev and prev.get("batch") == batch:
            continue

        # Add / update notification
        notes[target] = {
            "batch": batch,
            "count": len(lines),
            "created_at": datetime.now().isoformat()
        }
        changed = True

    if changed:
        save_notifications(notes)



NUCLEI_TEMPLATES_ROOT = "/home/karan/nuclei-templates"  # adjust to your path
ADMIN_USER = "ka.ran_rathod"

# Generate once using:
# from werkzeug.security import generate_password_hash
# print(generate_password_hash("YOUR_STRONG_PASSWORD"))
ADMIN_PASS_HASH = "scrypt:32768:8:1$xrsa0IrnPr9GAMpp$0f97214dd1eb40cbe845ef9315a55ad73a880717e85c890b3ceab1e0c782c165ec7470aa0c9d89459ceaaeb0b8e67d06dd8fd2844a2d55a731fe108bf6baed41"

from functools import wraps
from flask import session

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


app = Flask(__name__)
app.secret_key = "devkey"

API_BASE = "http://127.0.0.1:8000"
BASE_DIR = "targets"
SYSTEM_STATUS_FILE = os.path.join(BASE_DIR, "_system_status.json")


# -------------------------
# Helpers
# -------------------------

def target_path(target):
    return os.path.join(BASE_DIR, target)

def subs_file(target):
    return os.path.join(target_path(target), "subs.txt")

def takeover_dir(target):
    return os.path.join(target_path(target), "takeover")

def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, "r") as f:
        return [l.strip() for l in f if l.strip()]

def file_age(path):
    ts = os.path.getmtime(path)
    delta = datetime.now() - datetime.fromtimestamp(ts)
    return f"{delta.days}d {delta.seconds//3600}h ago"

def is_starred_local(target):
    return os.path.exists(os.path.join(BASE_DIR, target, "STARRED"))

def load_subs(target):
    path = subs_file(target)
    return read_lines(path)

def save_subs(target, subs):
    path = subs_file(target)
    with open(path, "w") as f:
        for s in sorted(set(subs)):
            f.write(s + "\n")



# -------------------------
# Dashboard
# -------------------------

def load_system_status():
    if not os.path.exists(SYSTEM_STATUS_FILE):
        return {"last_update": None, "new_templates": 0, "latest_template_version": None}
    with open(SYSTEM_STATUS_FILE, "r") as f:
        return json.load(f)


@app.route("/target/<target>/takeover/start", methods=["POST"])
@login_required
def start_takeover_from_file(target):
    source_file = request.form.get("source_file")

    if not source_file:
        flash("No source file selected", "error")
        return redirect(url_for("view_target", target=target))

    try:
        r = requests.post(
            f"{API_BASE}/targets/{target}/takeover/scan",
            json={"source_file": source_file},
            timeout=10
        )

        if r.status_code == 200:
            data = r.json()
            flash(f"Takeover scan started: {data['scan_id']}", "success")
            return redirect(url_for("view_takeover", target=target))
        else:
            flash("Failed to start takeover scan", "error")

    except Exception as e:
        flash(f"Failed to start takeover scan: {e}", "error")

    return redirect(url_for("view_target", target=target))


def collect_dashboard_stats():
    status = load_system_status()

    try:
        targets_resp = requests.get(f"{API_BASE}/targets", timeout=10).json()
    except Exception:
        targets_resp = {"targets": []}

    targets = targets_resp.get("targets", [])

    starred = []
    active_scans = 0
    completed_scans = 0

    latest_results = []
    scanned_with_latest = []
    remaining_targets = []

    today = datetime.now().strftime("%Y%m%d")

    for t in targets:
        name = t["target"]

        # ⭐ Starred
        if is_starred_local(name):
            starred.append(name)

        # Use counts already returned by API (FAST)
        # If you want accurate running/completed, do 1 call per target:
        try:
            scans_resp = requests.get(f"{API_BASE}/targets/{name}/scans", timeout=5).json()
            scans = scans_resp.get("scans", [])
        except Exception:
            scans = []

        has_latest = False

        for s in scans:
            if s["status"] == "running":
                active_scans += 1
            if s["status"] == "completed":
                completed_scans += 1

            if s.get("has_results"):
                latest_results.append({
                    "target": name,
                    "scan_id": s["scan_id"],
                    "updated_at": s["updated_at"]
                })

            if today in s["scan_id"]:
                has_latest = True

        if has_latest:
            scanned_with_latest.append(name)
        else:
            remaining_targets.append(name)

    latest_results.sort(key=lambda x: x["updated_at"], reverse=True)
    latest_results = latest_results[:10]

    return {
        "system": status,
        "targets_total": len(targets),
        "starred_targets": starred,
        "active_scans": active_scans,
        "completed_scans": completed_scans,
        "scanned_with_latest": scanned_with_latest,
        "remaining_targets": remaining_targets,
        "latest_results": latest_results,
    }


@app.route("/target/<target>/subs/filter", methods=["POST"])
@login_required
def filter_subs(target):
    rule_type = request.form.get("rule_type")  # startswith, endswith, contains, tld, list
    rule_value = request.form.get("rule_value", "").strip()

    if not rule_type or not rule_value:
        flash("Missing filter rule", "error")
        return redirect(url_for("view_target", target=target))

    subs = load_subs(target)
    original_count = len(subs)

    removed = set()

    if rule_type == "startswith":
        removed = {s for s in subs if s.startswith(rule_value)}

    elif rule_type == "endswith":
        removed = {s for s in subs if s.endswith(rule_value)}

    elif rule_type == "contains":
        removed = {s for s in subs if rule_value in s}

    elif rule_type == "tld":
        # normalize: ".dev" or "dev"
        tld = rule_value.lstrip(".")
        removed = {s for s in subs if s.endswith("." + tld) or s == tld}

    elif rule_type == "list":
        items = {x.strip() for x in rule_value.splitlines() if x.strip()}
        removed = {s for s in subs if s in items}

    else:
        flash("Invalid filter type", "error")
        return redirect(url_for("view_target", target=target))

    new_subs = [s for s in subs if s not in removed]
    save_subs(target, new_subs)

    flash(
        f"🧹 Removed {len(removed)} subdomains. New total: {len(new_subs)}",
        "success"
    )

    return redirect(url_for("view_target", target=target))


@app.route("/target/<target>/subs/add", methods=["POST"])
@login_required
def add_subs_manual(target):
    raw = request.form.get("items", "").strip()

    if not raw:
        flash("No subdomains provided", "error")
        return redirect(url_for("view_target", target=target))

    new_items = [x.strip() for x in raw.splitlines() if x.strip()]

    subs = set(load_subs(target))
    before = len(subs)

    for s in new_items:
        subs.add(s)

    save_subs(target, list(subs))
    after = len(subs)

    flash(f"➕ Added {after - before} new subdomains. Total: {after}", "success")
    return redirect(url_for("view_target", target=target))


@app.route("/target/<target>/takeover")
@login_required
def view_takeover(target):
    try:
        scans = requests.get(f"{API_BASE}/targets/{target}/takeover/scans").json().get("scans", [])
    except Exception:
        scans = []

    selected_scan = request.args.get("scan")
    files = []
    file_content = None
    selected_file = request.args.get("file")

    if selected_scan:
        try:
            files = requests.get(
                f"{API_BASE}/targets/{target}/takeover/{selected_scan}/files"
            ).json().get("files", [])
        except Exception:
            files = []

        if selected_file:
            try:
                r = requests.get(
                    f"{API_BASE}/targets/{target}/takeover/{selected_scan}/files/{selected_file}"
                ).json()
                file_content = r.get("content")
            except Exception:
                file_content = None

    return render_template(
        "target.html",
        target=target,
        scans=scans,
        selected_scan=selected_scan,
        files=files,
        selected_file=selected_file,
        file_content=file_content
    )



@app.route("/")
@login_required
def index():
    try:
        r = requests.get(f"{API_BASE}/targets", timeout=10)
        data = r.json()
        targets = data.get("targets", [])
    except Exception:
        targets = []

    dashboard = collect_dashboard_stats()

    # 👉 Extract target names
    target_names = [t["target"] for t in targets]

    # 🔔 Update notifications from latest subs batches
    update_notifications_from_batches(target_names)

    # 🔔 Load notifications AFTER update
    notifications = load_notifications()

    # 🖥️ Get system info from local route
    try:
        system_info = requests.get("http://127.0.0.1:4000/system/info", timeout=3).json()
    except Exception:
        system_info = None

    return render_template(
        "index.html",
        targets=targets,
        dashboard=dashboard,
        notifications=notifications,
        system_info=system_info
    )





@app.route("/scan/global-subs", methods=["POST"])
@login_required
def scan_global_subs():
    mode = request.form.get("mode")  # "starred" or "selected"
    selected = request.form.getlist("targets")

    # Fetch all targets from API
    try:
        r = requests.get(f"{API_BASE}/targets", timeout=10).json()
        all_targets = [t["target"] for t in r.get("targets", [])]
    except Exception:
        all_targets = []

    if mode == "starred":
        targets = [t for t in all_targets if is_starred_local(t)]
    else:
        targets = selected

    if not targets:
        flash("No targets selected for global subdomain scan.", "error")
        return redirect(url_for("index"))

    # Trigger existing recon for each target
    started = 0
    for t in targets:
        try:
            resp = requests.post(f"{API_BASE}/targets/{t}/recon", timeout=5)
            if resp.status_code == 200:
                started += 1
        except Exception:
            pass
    
    update_notifications_from_batches(targets)
    flash(f"Started subdomain recon for {started} target(s).", "success")
    return redirect(url_for("index"))


@app.route("/notifications/<target>/done", methods=["POST"])
@login_required
def mark_notification_done(target):
    data = load_notifications()

    if target in data:
        del data[target]
        save_notifications(data)
        flash(f"Cleared notification for {target}", "success")
    else:
        flash("Notification not found", "error")

    return redirect(url_for("index"))



# -------------------------
# New Subdomain Notifications
# -------------------------

NOTIFY_FILE = "notifications/new_subdomains.json"

def load_notifications():
    os.makedirs("notifications", exist_ok=True)

    if not os.path.exists(NOTIFY_FILE):
        return {}

    try:
        with open(NOTIFY_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_notifications(data):
    os.makedirs("notifications", exist_ok=True)
    with open(NOTIFY_FILE, "w") as f:
        json.dump(data, f, indent=2)





# -------------------------
# Target View
# -------------------------

@app.route("/target/<target>/takeover/<scan_id>/results")
@login_required
def view_takeover_results(target, scan_id):
    try:
        r = requests.get(
            f"{API_BASE}/targets/{target}/takeover/scans/{scan_id}/results",
            timeout=10
        )
        if r.status_code != 200:
            flash("Failed to load takeover results", "error")
            return redirect(url_for("view_target", target=target))

        data = r.json()

    except Exception as e:
        flash(f"Failed to load takeover data: {e}", "error")
        return redirect(url_for("view_target", target=target))

    return render_template(
        "takeover_results.html",
        target=target,
        scan_id=scan_id,
        cname=data.get("cname", []),
        unavail=data.get("unavail", []),
        dangled=data.get("dangled", [])
    )


@app.route("/target/<target>")
@login_required
def view_target(target):
    # Domains & subs via API
    doms = requests.get(f"{API_BASE}/targets/{target}/domains").json()
    subs = requests.get(f"{API_BASE}/targets/{target}/subdomains").json()
    scans = requests.get(f"{API_BASE}/targets/{target}/scans").json()

    tpath = target_path(target)

    # -------------------------
    # Primary subs.txt
    # -------------------------
    primary_subs = set(read_lines(subs_file(target)))

    # -------------------------
    # Timestamp subs files
    # -------------------------
    subs_variants = []
    for fname in os.listdir(tpath):
        if fname.startswith("subs_") and fname.endswith(".txt"):
            fpath = os.path.join(tpath, fname)
            lines = read_lines(fpath)

            # keep only UNIQUE vs subs.txt
            unique = [s for s in lines if s not in primary_subs]

            # rewrite file to avoid junk
            with open(fpath, "w") as f:
                for s in unique:
                    f.write(s + "\n")

            subs_variants.append({
                "name": fname,
                "count": len(unique),
                "age": file_age(fpath),
            })

    # -------------------------
    # Takeover: main + per-domain
    # -------------------------
    takeover = {
        "main": {"cname": [], "unavail": [], "dangled": []},
        "per_domain": []
    }

    tdir = takeover_dir(target)
    if os.path.exists(tdir):
        # main
        takeover["main"]["cname"] = read_lines(os.path.join(tdir, "cname.txt"))
        takeover["main"]["unavail"] = read_lines(os.path.join(tdir, "unavail.txt"))
        takeover["main"]["dangled"] = read_lines(os.path.join(tdir, "dangled.txt"))

        # per-domain
        for d in os.listdir(tdir):
            dpath = os.path.join(tdir, d)
            if os.path.isdir(dpath):
                takeover["per_domain"].append({
                    "domain": d,
                    "cname": read_lines(os.path.join(dpath, "cname.txt")),
                    "unavail": read_lines(os.path.join(dpath, "unavail.txt")),
                    "dangled": read_lines(os.path.join(dpath, "dangled.txt")),
                })
    template_tree = build_tree(NUCLEI_TEMPLATES_ROOT)
    takeover_scans = list_takeover_scans(target)
    print("TAKEOVER SCANS:", takeover_scans)


    return render_template(
        "target.html",
        target=target,
        domains=doms.get("domains", []),
        subdomains=subs.get("subdomains", []),
        scans=scans.get("scans", []),
        subs_variants=subs_variants,
        takeover=takeover,
        is_starred=is_starred_local(target),
        template_tree=template_tree,
        templates_root=NUCLEI_TEMPLATES_ROOT,
        takeover_scans=takeover_scans
    )


# -------------------------
# Actions
# -------------------------

@app.route("/target/<target>/recon", methods=["POST"])
@login_required
def run_recon(target):
    requests.post(f"{API_BASE}/targets/{target}/recon")
    flash("Recon started", "success")
    return redirect(url_for("view_target", target=target))


@app.route("/target/<target>/scan", methods=["POST"])
@login_required
def start_scan(target):
    mode = request.form.get("mode")  # all, single, multi, custom

    hosts = []
    if mode == "single":
        h = request.form.get("single_host", "").strip()
        if h:
            hosts = [h]
    elif mode == "multi":
        hosts = request.form.getlist("multi_hosts")
    elif mode == "custom":
        raw = request.form.get("custom_hosts", "")
        hosts = [h.strip() for h in raw.splitlines() if h.strip()]

    template_dir = request.form.get("template_dir")
    template_path = request.form.get("template_path")

    severities = request.form.getlist("severity")  # list
    severity_str = ",".join(severities) if severities else None

    extra_raw = request.form.get("extra", "").strip()
    extra_args = extra_raw.split() if extra_raw else []

    payload = {
    "target": target,
    "mode": mode,
    "hosts": hosts if hosts else None,
    "templates": request.form.get("templates") or None,
    "severity": severity_str,
    "new_templates": bool(request.form.get("new_templates")),
    "extra": extra_args
}


    requests.post(f"{API_BASE}/scan", json=payload, timeout=10)
    flash("Scan started", "success")
    return redirect(url_for("view_target", target=target))



# -------------------------
# Domains
# -------------------------

@app.route("/target/<target>/domains/add", methods=["POST"])
@login_required
def add_domain(target):
    domain = request.form.get("domain", "").strip()
    if not domain:
        flash("Domain cannot be empty", "error")
        return redirect(url_for("view_target", target=target))

    requests.post(f"{API_BASE}/targets/{target}/domains", json={"items": [domain]})
    flash(f"Domain '{domain}' added", "success")
    return redirect(url_for("view_target", target=target))


@app.route("/target/<target>/domains/<int:index>/delete", methods=["POST"])
@login_required
def delete_domain(target, index):
    r = requests.delete(f"{API_BASE}/targets/{target}/domains/{index}")
    if r.status_code == 200:
        flash("Domain removed", "success")
    else:
        flash("Failed to remove domain", "error")
    return redirect(url_for("view_target", target=target))

@app.route("/target/<target>/recon/merge/<filename>", methods=["POST"])
@login_required
def merge_recon_file(target, filename):
    try:
        # Load OLD subs before merge
        old_subs = set(load_subs(target))

        r = requests.post(
            f"{API_BASE}/targets/{target}/recon/merge/{filename}",
            timeout=30
        )

        if r.status_code == 200:
            data = r.json()
            added = data.get("added", 0)

            # Load NEW subs after merge
            new_subs = set(load_subs(target))

            # Compute diff: truly new ones
            diff = sorted(new_subs - old_subs)

            if diff:
                notes = load_notifications()
                notes[target] = {
                    "new": diff,
                    "created_at": datetime.now().isoformat()
                }
                save_notifications(notes)

            flash(f"Merged! Added {added} new subdomains.", "success")
        else:
            flash("Merge failed", "error")

    except Exception as e:
        flash(f"Merge failed: {e}", "error")

    return redirect(url_for("view_target", target=target))



def retest_file(target, scan_id):
    return os.path.join(BASE_DIR, target, "scans", f"{scan_id}.retest.json")

def load_retests(target, scan_id):
    path = retest_file(target, scan_id)
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r") as f:
            return json.load(f)
    except:
        return {}

def save_retests(target, scan_id, data):
    path = retest_file(target, scan_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


@app.route("/target/<target>/scan/<scan_id>/view")
@login_required
def view_scan_results_rich(target, scan_id):
    r = requests.get(f"{API_BASE}/targets/{target}/scans/{scan_id}/results", timeout=30)
    if r.status_code != 200:
        flash("Results not found yet", "error")
        return redirect(url_for("view_target", target=target))

    data = r.json()
    results = data.get("results", [])

    retests = load_retests(target, scan_id)

    findings = []
    for idx, item in enumerate(results):
        info = item.get("info", {}) or {}
        sev = (info.get("severity") or "unknown").lower()

        key = f"{item.get('host')}|{item.get('template-path')}"

        findings.append({
            "id": idx,
            "name": info.get("name", "Unknown"),
            "severity": sev,
            "template_path": item.get("template-path"),
            "template_id": item.get("template-id"),
            "host": item.get("host"),
            "matched_at": item.get("matched-at"),
            "raw": item,
            "retest": retests.get(key)  # 👈 may contain status + time
        })
    


    important = [f for f in findings if f["severity"] in ["medium", "high", "critical"]]

    if important:
        severities = [f["severity"] for f in important]
        notify_findings(target, scan_id, len(important), severities)


    return render_template(
        "results_view.html",
        target=target,
        scan_id=scan_id,
        findings=findings,
        total=len(findings),
    )


@app.route("/templates/view")
@login_required
def view_template():
    path = request.args.get("path")
    if not path or not os.path.exists(path):
        flash("Template not found", "error")
        return redirect(request.referrer or "/")

    try:
        with open(path, "r", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        flash(f"Failed to read template: {e}", "error")
        return redirect(request.referrer or "/")

    return render_template(
        "template_view.html",
        template_path=path,
        content=content
    )


@app.route("/target/<target>/scan/<scan_id>/retest", methods=["POST"])
@login_required
def retest_single_finding(target, scan_id):
    template_path = request.form.get("template_path")
    host = request.form.get("host")

    if not template_path or not host:
        flash("Missing template or host", "error")
        return redirect(url_for("view_scan_results_rich", target=target, scan_id=scan_id))

    try:
        print("[RETEST] target =", target)
        print("[RETEST] scan_id =", scan_id)
        print("[RETEST] host =", host)
        print("[RETEST] template_path =", template_path)

        cmd = [
            "nuclei",
            "-u", host,
            "-t", template_path,
            "-jsonl"
        ]

        print("[RETEST] Running command:")
        print(" ".join(cmd))

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        print("[RETEST] returncode =", proc.returncode)
        print("[RETEST] stdout:")
        print(proc.stdout)
        print("[RETEST] stderr:")
        print(proc.stderr)

        output = proc.stdout.strip()

        # ✅ Correct semantics:
        # If output exists => vuln reproduced => still vulnerable
        # If output empty  => no finding => fixed
        if output:
            status = "still_vulnerable"
        else:
            status = "fixed"

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Save result
        retests = load_retests(target, scan_id)
        key = f"{host}|{template_path}"
        retests[key] = {
            "status": status,
            "time": now
        }
        save_retests(target, scan_id, retests)

        if status == "fixed":
            flash(f"✅ Retest: FIXED at {now} (no findings)", "success")
        else:
            flash(f"⚠️ Retest: STILL VULNERABLE at {now} (reproduced)", "error")

    except Exception as e:
        print("[RETEST] Exception:", e)
        flash(f"Retest failed to run: {e}", "error")

    return redirect(url_for("view_scan_results_rich", target=target, scan_id=scan_id))



@app.route("/system/update", methods=["POST"])
@login_required
def system_update():
    try:
        r = requests.post(f"{API_BASE}/system/update", timeout=600)

        if r.status_code != 200:
            flash("Update failed", "error")
        else:
            data = r.json()
            new_templates = data.get("new_templates", 0)
            flash(f"System updated. New templates: {new_templates}", "success")

    except Exception as e:
        flash(f"Update failed: {e}", "error")

    return redirect(url_for("index"))



def seconds_until_midnight():
    now = datetime.now()

    # 🔥 Use 4:00 PM instead of midnight
    target = now.replace(hour=16, minute=0, second=0, microsecond=0)

    # If already past 4 PM today, schedule for tomorrow
    if now >= target:
        target = target + timedelta(days=1)

    return (target - now).total_seconds()



def nightly_auto_update_and_scan():
    while True:
        sleep_secs = seconds_until_midnight()
        print(f"[AUTO] Sleeping {int(sleep_secs)} seconds until 4PM...")
        time.sleep(sleep_secs)

        print("[AUTO] 4PM reached. Updating templates...")

        try:
            # 🔔 Notify: update starting
            try:
                notify_info("AUTO", "4PM Job Started: updating nuclei templates")
            except Exception:
                pass

            r = requests.post(f"{API_BASE}/system/update", timeout=600)
            if r.status_code != 200:
                print("[AUTO] Update failed:", r.text)

                # 🔔 Notify: update failed
                try:
                    notify_error("AUTO", f"Template update failed: {r.status_code} {r.text}")
                except Exception:
                    pass

                continue

            data = r.json()
            new_templates = data.get("new_templates", 0)
            print(f"[AUTO] New templates: {new_templates}")

            # 🔔 Notify: update result
            try:
                notify_info("AUTO", f"Template update completed. New templates: {new_templates}")
            except Exception:
                pass

            # Save system status locally
            status = {
                "last_update": datetime.now().isoformat(),
                "new_templates": new_templates,
                "latest_template_version": None
            }
            os.makedirs(BASE_DIR, exist_ok=True)
            with open(SYSTEM_STATUS_FILE, "w") as f:
                json.dump(status, f, indent=2)

            if new_templates <= 0:
                print("[AUTO] No new templates. Skipping scans.")

                # 🔔 Notify: nothing to scan
                try:
                    notify_info("AUTO", "No new templates. Skipping auto scans.")
                except Exception:
                    pass

                continue

            # Get targets
            tr = requests.get(f"{API_BASE}/targets", timeout=30)
            targets = tr.json().get("targets", [])

            for t in targets:
                target_name = t["target"]

                if not is_starred_local(target_name):
                    continue

                print(f"[AUTO] Running scan for starred target: {target_name}")

                payload = {
                    "target": target_name,
                    "new_templates": True
                }

                try:
                    # 🔔 Notify: scan starting
                    try:
                        notify_info("AUTO", f"Starting scan for starred target: {target_name}")
                    except Exception:
                        pass

                    resp = requests.post(f"{API_BASE}/scan", json=payload, timeout=10)

                    if resp.status_code != 200:
                        print(f"[AUTO] Failed to start scan for {target_name}: {resp.text}")

                        # 🔔 Notify: scan start failed
                        try:
                            notify_error(
                                "AUTO",
                                f"Failed to start scan for {target_name}: {resp.status_code} {resp.text}"
                            )
                        except Exception:
                            pass
                    else:
                        print(f"[AUTO] Scan triggered for {target_name}")

                except Exception as e:
                    print(f"[AUTO] Exception while starting scan for {target_name}:", e)

                    # 🔔 Notify: exception during scan start
                    try:
                        notify_error(
                            "AUTO",
                            f"Exception while starting scan for {target_name}: {e}"
                        )
                    except Exception:
                        pass

        except Exception as e:
            print("[AUTO] Error in nightly job:", e)

            # 🔔 Notify: fatal nightly job error
            try:
                notify_error("AUTO", f"Nightly job crashed: {e}")
            except Exception:
                pass


@app.route("/daily/subscan", methods=["POST"])
@login_required
def daily_subscan():
    domains_raw = request.form.get("domains", "")
    domains = [d.strip() for d in domains_raw.splitlines() if d.strip()]

    if not domains:
        flash("No domains provided", "error")
        return redirect(url_for("index"))

    try:
        cmd = ["python3", os.path.join(os.path.dirname(__file__), "subsscanner.py")] + domains
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        flash("Daily subscan started", "success")
    except Exception as e:
        flash(f"Failed to start daily subscan: {e}", "error")

    return redirect(url_for("index"))


@app.route("/target/<target>/scan/<scan_id>/delete", methods=["POST"])
@login_required
def delete_scan(target, scan_id):
    try:
        scan_dir = os.path.join(BASE_DIR, target, "scans")

        if not os.path.exists(scan_dir):
            flash("Scan directory not found", "error")
            return redirect(url_for("view_target", target=target))

        status_path = os.path.join(scan_dir, f"{scan_id}.status")
        json_path = os.path.join(scan_dir, f"{scan_id}.json")

        deleted_any = False

        if os.path.exists(status_path):
            os.remove(status_path)
            deleted_any = True

        if os.path.exists(json_path):
            os.remove(json_path)
            deleted_any = True

        if deleted_any:
            flash(f"Scan '{scan_id}' deleted successfully", "success")
        else:
            flash("Scan files not found", "error")

    except Exception as e:
        flash(f"Failed to delete scan: {e}", "error")

    return redirect(url_for("view_target", target=target))


@app.route("/target/<target>/subs_batch/<filename>/delete", methods=["POST"])
@login_required
def delete_subs_batch(target, filename):
    try:
        tpath = target_path(target)
        fpath = os.path.join(tpath, filename)

        # Safety checks
        if not filename.startswith("subs_") or not filename.endswith(".txt"):
            flash("Invalid batch file", "error")
            return redirect(url_for("view_target", target=target))

        if not os.path.abspath(fpath).startswith(os.path.abspath(tpath)):
            flash("Invalid file path", "error")
            return redirect(url_for("view_target", target=target))

        if not os.path.exists(fpath):
            flash("Batch file not found", "error")
            return redirect(url_for("view_target", target=target))

        os.remove(fpath)
        flash(f"Deleted batch file: {filename}", "success")

    except Exception as e:
        flash(f"Failed to delete batch file: {e}", "error")

    return redirect(url_for("view_target", target=target))


@app.route("/create_target", methods=["POST"])
@login_required
def create_target():
    name = request.form.get("target", "").strip()

    if not name:
        flash("Target name cannot be empty", "error")
        return redirect(url_for("index"))

    try:
        r = requests.post(f"{API_BASE}/targets", json={"target": name}, timeout=10)
        if r.status_code == 200:
            flash(f"Target '{name}' created", "success")
        else:
            flash(f"Failed to create target: {r.text}", "error")
    except Exception as e:
        flash(f"Error creating target: {e}", "error")

    return redirect(url_for("index"))


@app.route("/target/<target>/star", methods=["POST"])
@login_required
def toggle_star(target):
    star_file = os.path.join(BASE_DIR, target, "STARRED")

    if os.path.exists(star_file):
        os.remove(star_file)
        flash("Target unstarred", "success")
    else:
        open(star_file, "w").close()
        flash("Target starred", "success")

    return redirect(url_for("view_target", target=target))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")

        if user == ADMIN_USER and check_password_hash(ADMIN_PASS_HASH, pw):
            session["user"] = user
            return redirect(url_for("index"))
        else:
            flash("Invalid username or password", "error")

    return render_template("login.html")


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))

def build_tree(base_path, rel_path=""):
    """
    Returns a tree structure of directories and files under base_path/rel_path
    """
    full_path = os.path.join(base_path, rel_path)
    items = []

    try:
        for name in sorted(os.listdir(full_path)):
            if name.startswith("."):
                continue

            path = os.path.join(full_path, name)
            rel = os.path.join(rel_path, name)

            if os.path.isdir(path):
                items.append({
                    "type": "dir",
                    "name": name,
                    "path": rel,
                    "children": build_tree(base_path, rel)
                })
            else:
                # only show yaml/yml templates
                if name.endswith(".yaml") or name.endswith(".yml"):
                    items.append({
                        "type": "file",
                        "name": name,
                        "path": rel
                    })
    except Exception:
        pass

    return items


@app.route("/system/info")
@login_required
def system_info():
    info = {}

    # CPU
    info["cpu_percent"] = psutil.cpu_percent(interval=0.5)
    info["cpu_count"] = psutil.cpu_count(logical=True)

    # RAM
    vm = psutil.virtual_memory()
    info["ram_percent"] = vm.percent
    info["ram_used_gb"] = round(vm.used / (1024**3), 2)
    info["ram_total_gb"] = round(vm.total / (1024**3), 2)

    # Disk
    du = psutil.disk_usage("/")
    info["disk_percent"] = du.percent
    info["disk_used_gb"] = round(du.used / (1024**3), 2)
    info["disk_total_gb"] = round(du.total / (1024**3), 2)

    # Load average (Linux/macOS)
    try:
        load1, load5, load15 = os.getloadavg()
        info["load_avg"] = [round(load1, 2), round(load5, 2), round(load15, 2)]
    except Exception:
        info["load_avg"] = None

    # Temperature (if available)
    temps = None
    try:
        t = psutil.sensors_temperatures()
        if t:
            # pick first available sensor
            for k in t:
                if t[k]:
                    temps = t[k][0].current
                    break
    except Exception:
        pass

    info["temperature_c"] = temps

    return info



# -------------------------
# Run
# -------------------------

if __name__ == "__main__":
    t = threading.Thread(target=nightly_auto_update_and_scan, daemon=True)
    t.start()

    app.run(host="0.0.0.0", port=4000, debug=True)

