from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, List
import subprocess
import os
import json
import traceback
from datetime import datetime
from notifier import notify_new_templates, notify_error, notify_scan_started
import re
import logging
import uuid
from pathlib import Path


app = FastAPI(title="Nuclei Target, Recon & Scan API")

def takeover_scans_dir(target: str) -> str:
    return os.path.join(target_path(target), "takeover_scans")


def ensure_takeover_dir(target: str):
    d = takeover_scans_dir(target)
    os.makedirs(d, exist_ok=True)
    return d


from uuid import uuid4

class StartTakeoverRequest(BaseModel):
    source_file: str  # e.g. "subs.txt" or "subs_20260218.txt"

@app.post("/targets/{target}/takeover/scan")
def start_takeover_scan(target: str, req: StartTakeoverRequest):
    ensure_target(target)

    # Resolve source file path
    src = os.path.join(target_path(target), req.source_file)
    if not os.path.exists(src):
        raise HTTPException(status_code=404, detail="Source file not found")

    # Create scan_id
    scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")

    out_dir = os.path.join(target_path(target), "takeover", scan_id)
    os.makedirs(out_dir, exist_ok=True)

    # Run dnsscanner.sh
    script = os.path.join(SCRIPT_DIR, "dnsscanner.sh")

    try:
        subprocess.Popen(
            ["bash", script, src, out_dir],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Failed to start takeover scan")

    return {
        "status": "started",
        "target": target,
        "scan_id": scan_id,
        "source_file": req.source_file
    }



@app.get("/targets/{target}/takeover/scans")
def list_takeover_scans(target: str):
    ensure_target(target)
    base = os.path.join(target_path(target), "takeover")

    if not os.path.exists(base):
        return {"target": target, "scans": []}

    scans = []
    for name in sorted(os.listdir(base), reverse=True):
        path = os.path.join(base, name)
        if os.path.isdir(path):
            scans.append(name)

    return {"target": target, "scans": scans}


@app.get("/targets/{target}/takeover/scans")
def list_takeover_scans(target: str):
    ensure_target(target)
    base = os.path.join(target_path(target), "takeover")

    if not os.path.exists(base):
        return {"target": target, "scans": []}

    scans = []
    for name in sorted(os.listdir(base), reverse=True):
        path = os.path.join(base, name)
        if os.path.isdir(path):
            scans.append(name)

    return {"target": target, "scans": scans}


@app.get("/targets/{target}/takeover/{scan_id}/files")
def list_takeover_files(target: str, scan_id: str):
    ensure_target(target)
    scan_dir = os.path.join("targets", target, "takeover", scan_id)

    if not os.path.exists(scan_dir):
        raise HTTPException(status_code=404, detail="Scan not found")

    files = []
    for f in sorted(os.listdir(scan_dir)):
        path = os.path.join(scan_dir, f)
        if os.path.isfile(path):
            files.append(f)

    return {"target": target, "scan_id": scan_id, "files": files}


@app.get("/targets/{target}/takeover/scans")
def list_takeover_scans(target: str):
    ensure_target(target)

    scans_root = ensure_takeover_dir(target)

    scans = []

    for name in sorted(os.listdir(scans_root), reverse=True):
        scan_dir = os.path.join(scans_root, name)
        if not os.path.isdir(scan_dir):
            continue

        status_path = os.path.join(scan_dir, "status.txt")
        status = "unknown"
        if os.path.exists(status_path):
            with open(status_path, "r") as f:
                status = f.read().strip()

        scans.append({
            "scan_id": name,
            "status": status,
        })

    return {
        "target": target,
        "scans": scans
    }


@app.get("/targets/{target}/takeover/scans/{scan_id}/status")
def get_takeover_scan_status(target: str, scan_id: str):
    ensure_target(target)

    scan_dir = os.path.join(takeover_scans_dir(target), scan_id)
    if not os.path.exists(scan_dir):
        raise HTTPException(status_code=404, detail="Scan not found")

    status_path = os.path.join(scan_dir, "status.txt")
    status = "unknown"
    if os.path.exists(status_path):
        with open(status_path, "r") as f:
            status = f.read().strip()

    return {
        "target": target,
        "scan_id": scan_id,
        "status": status
    }


@app.get("/targets/{target}/takeover/scans/{scan_id}/log")
def get_takeover_scan_log(target: str, scan_id: str):
    ensure_target(target)

    scan_dir = os.path.join(takeover_scans_dir(target), scan_id)
    log_path = os.path.join(scan_dir, "scan.log")

    if not os.path.exists(log_path):
        raise HTTPException(status_code=404, detail="Log not found")

    with open(log_path, "r", errors="ignore") as f:
        content = f.read()

    return {
        "target": target,
        "scan_id": scan_id,
        "log": content
    }


@app.get("/targets/{target}/takeover/scans/{scan_id}/results")
def get_takeover_scan_results(target: str, scan_id: str):
    ensure_target(target)

    scan_dir = os.path.join("targets", target, "takeover", scan_id)

    if not os.path.exists(scan_dir):
        raise HTTPException(status_code=404, detail="Scan not found")

    def read_file(name):
        path = os.path.join(scan_dir, name)
        if not os.path.exists(path):
            return []
        return read_lines(path)

    return {
        "target": target,
        "scan_id": scan_id,
        "cname": read_file("cname.txt"),
        "unavail": read_file("unavail_cname.txt"),
        "dangled": read_file("dangled_cname.txt"),
    }




logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("TASK-RUNNER")



BASE_DIR = "targets"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

NUCLEI_SCRIPT = os.path.join(SCRIPT_DIR, "nuclei.py")
TARGET_MANAGER = os.path.join(SCRIPT_DIR, "target_manage.py")
DOMAIN_MANAGER = os.path.join(SCRIPT_DIR, "domain_manage.py")

os.makedirs(BASE_DIR, exist_ok=True)

# -------------------------
# Models
# -------------------------

class StartScanRequest(BaseModel):
    target: str

    # input control
    mode: Optional[str] = "single"   # single | multi | list
    hosts: Optional[List[str]] = None
    input_list: Optional[str] = None

    templates: Optional[str] = None
    severity: Optional[str] = None
    extra: Optional[List[str]] = None
    new_templates: bool = True
    update_engine: bool = True


class CreateTargetRequest(BaseModel):
    target: str


class AddItemsRequest(BaseModel):
    items: List[str]


# -------------------------
# Helpers
# -------------------------


def takeover_base_dir(target: str) -> str:
    return os.path.join(target_path(target), "takeover")

def list_takeover_scans(target: str):
    tdir = takeover_base_dir(target)
    scans = []

    if not os.path.exists(tdir):
        return scans

    for name in sorted(os.listdir(tdir), reverse=True):
        scan_dir = os.path.join(tdir, name)
        if not os.path.isdir(scan_dir):
            continue

        status_file = os.path.join(scan_dir, "status.txt")
        log_file = os.path.join(scan_dir, "scan.log")

        status = "unknown"
        if os.path.exists(status_file):
            try:
                with open(status_file, "r") as f:
                    status = f.read().strip()
            except:
                pass

        scans.append({
            "scan_id": name,
            "status": status,
            "has_log": os.path.exists(log_file),
        })

    return scans


def target_path(target: str) -> str:
    return os.path.join(BASE_DIR, target)


def dom_file(target: str) -> str:
    return os.path.join(target_path(target), "dom.txt")


def subs_file(target: str) -> str:
    return os.path.join(target_path(target), "subs.txt")


def scans_dir(target: str) -> str:
    return os.path.join(target_path(target), "scans")


def takeover_dir(target: str) -> str:
    return os.path.join(target_path(target), "takeover")


def read_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r") as f:
        return [line.strip() for line in f if line.strip()]


def write_lines(path: str, lines: List[str]):
    with open(path, "w") as f:
        for l in lines:
            f.write(l + "\n")


def ensure_target(target: str):
    """
    Ensure target exists. If not, create it using target_manage.py
    """
    tpath = target_path(target)
    if not os.path.exists(tpath):
        try:
            subprocess.run(
                ["python3", TARGET_MANAGER, "create", target],
                check=True
            )
        except Exception:
            traceback.print_exc()
            raise HTTPException(status_code=500, detail="Failed to auto-create target")


def list_targets_internal():
    targets = []
    for t in sorted(os.listdir(BASE_DIR)):
        tpath = target_path(t)
        if not os.path.isdir(tpath):
            continue

        doms = read_lines(dom_file(t))
        subs = read_lines(subs_file(t))
        scans = os.listdir(scans_dir(t)) if os.path.exists(scans_dir(t)) else []

        targets.append({
            "target": t,
            "domains": len(doms),
            "subdomains": len(subs),
            "scans": len(scans),
        })
    return targets


# -------------------------
# Target Management APIs
# -------------------------

@app.post("/targets")
def create_target(req: CreateTargetRequest):
    try:
        subprocess.run(["python3", TARGET_MANAGER, "create", req.target], check=True)
        return {"status": "ok", "target": req.target}
    except Exception:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Failed to create target")


@app.get("/targets")
def list_targets():
    try:
        return {"targets": list_targets_internal()}
    except Exception:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Failed to list targets")


@app.get("/targets/{target}/domains")
def list_domains(target: str):
    ensure_target(target)

    doms = read_lines(dom_file(target))
    return {
        "target": target,
        "count": len(doms),
        "domains": [{"index": i + 1, "value": d} for i, d in enumerate(doms)]
    }


@app.post("/targets/{target}/domains")
def add_domains(target: str, req: AddItemsRequest):
    ensure_target(target)

    path = dom_file(target)
    existing = set(read_lines(path))
    added = 0

    with open(path, "a") as f:
        for d in req.items:
            d = d.strip()
            if d and d not in existing:
                f.write(d + "\n")
                added += 1

    return {"status": "ok", "added": added}


@app.delete("/targets/{target}/domains/{index}")
def delete_domain(target: str, index: int):
    ensure_target(target)

    path = dom_file(target)
    doms = read_lines(path)

    if index < 1 or index > len(doms):
        raise HTTPException(status_code=400, detail="Invalid index")

    removed = doms.pop(index - 1)
    write_lines(path, doms)

    return {"status": "ok", "removed": removed}


@app.get("/targets/{target}/subdomains")
def list_subdomains(target: str):
    ensure_target(target)

    subs = read_lines(subs_file(target))
    return {
        "target": target,
        "count": len(subs),
        "subdomains": [{"index": i + 1, "value": s} for i, s in enumerate(subs)]
    }


@app.post("/targets/{target}/subdomains")
def add_subdomains(target: str, req: AddItemsRequest):
    ensure_target(target)

    path = subs_file(target)
    existing = set(read_lines(path))
    added = 0

    with open(path, "a") as f:
        for s in req.items:
            s = s.strip()
            if s and s not in existing:
                f.write(s + "\n")
                added += 1

    return {"status": "ok", "added": added}


@app.delete("/targets/{target}/subdomains/{index}")
def delete_subdomain(target: str, index: int):
    ensure_target(target)

    path = subs_file(target)
    subs = read_lines(path)

    if index < 1 or index > len(subs):
        raise HTTPException(status_code=400, detail="Invalid index")

    removed = subs.pop(index - 1)
    write_lines(path, subs)

    return {"status": "ok", "removed": removed}


# -------------------------
# Recon APIs
# -------------------------

@app.post("/targets/{target}/recon")
def run_recon(target: str):
    ensure_target(target)

    try:
        subprocess.Popen(
            ["python3", DOMAIN_MANAGER, "run", target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        return {"status": "recon_started", "target": target}
    except Exception:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Failed to start recon")


@app.get("/targets/{target}/takeover")
def get_takeover_results(target: str):
    ensure_target(target)

    tdir = takeover_dir(target)
    if not os.path.exists(tdir):
        raise HTTPException(status_code=404, detail="No takeover results found")

    def read_file(name):
        path = os.path.join(tdir, name)
        if not os.path.exists(path):
            return []
        return read_lines(path)

    return {
        "target": target,
        "cname": read_file("cname.txt"),
        "unavail_cname": read_file("unavail_cname.txt"),
        "dangled_cname": read_file("dangled_cname.txt"),
    }


# -------------------------
# System API (Manual Update)
# -------------------------

import re

@app.post("/system/update")
def update_engine():
    try:
        # Best effort update of nuclei binary
        subprocess.run(
            ["nuclei", "-update"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        # Run templates update and CAPTURE output
        proc = subprocess.run(
            ["nuclei", "-update-templates"],
            capture_output=True,
            text=True
        )

        output = (proc.stdout or "") + "\n" + (proc.stderr or "")

        # Parse: [INF] New templates added in latest release: 457
        new_templates = 0
        match = re.search(r"New templates added in latest release:\s*(\d+)", output)
        if match:
            new_templates = int(match.group(1))

        # 🔔 Notify if new templates were added
        if new_templates > 0:
            notify_new_templates(new_templates)

        return {
            "status": "ok",
            "new_templates": new_templates,
            "raw_output": output
        }

    except Exception as e:
        traceback.print_exc()

        # 🔔 Notify on error
        notify_error("system_update", str(e))

        raise HTTPException(status_code=500, detail=str(e))



# -------------------------
# Scan APIs (Nuclei)
# -------------------------

@app.post("/scan")
def start_scan(req: StartScanRequest):
    try:
        ensure_target(req.target)

        cmd = ["python3", NUCLEI_SCRIPT, "--project", req.target]


        # Decide input source
        if req.mode == "all":
                # Use subs.txt
            subs_path = os.path.join("targets", req.target, "subs.txt")
            cmd.extend(["-l", subs_path])
            print("[SCAN] Using input list:", subs_path)

        elif req.hosts and len(req.hosts) > 0:  
            # Use provided hosts
            hosts_str = ",".join([h.strip() for h in req.hosts if h.strip()])
            cmd.extend(["-u", hosts_str])
            print("[SCAN] Using hosts:", hosts_str)

        else:
            # Fallback: single target
            cmd.extend(["-u", req.target])
            print("[SCAN] Using single target:", req.target)


        if req.new_templates:
            cmd.append("--new-templates")

        if req.templates:
            cmd.extend(["-t", req.templates])

        if req.severity:
            cmd.extend(["-severity", req.severity])

        if req.extra:
            cmd.extend(req.extra)

        # 🔍 TEMP DEBUG LOG (keep this for now)
        print("[SCAN] Launching:", " ".join(cmd))

        notify_scan_started(req.target)
        logger.info(f"[SCAN] Request received for target: {req.target}")
        logger.info(f"[SCAN] Hosts: {req.hosts}")
        logger.info(f"[SCAN] Templates: {req.templates}")
        logger.info(f"[SCAN] Severity: {req.severity}")

        subprocess.Popen(cmd)

        return {
            "status": "scan_started",
            "target": req.target,
            "cmd": " ".join(cmd)
        }

    except HTTPException:
        raise
    except Exception:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Failed to start scan")



@app.get("/targets/{target}/scans")
def list_scans(target: str):
    ensure_target(target)

    sdir = scans_dir(target)

    scans = []
    if not os.path.exists(sdir):
        return {"target": target, "scans": []}

    for fname in os.listdir(sdir):
        if not fname.endswith(".status"):
            continue

        scan_id = fname.replace(".status", "")
        status_path = os.path.join(sdir, fname)
        json_path = os.path.join(sdir, f"{scan_id}.json")

        try:
            with open(status_path, "r") as f:
                status = f.read().strip()
        except Exception:
            status = "unknown"

        try:
            mtime = os.path.getmtime(status_path)
            updated_at = datetime.fromtimestamp(mtime).isoformat()
        except Exception:
            updated_at = None

        has_results = (status == "completed" and os.path.exists(json_path))

        scans.append({
            "scan_id": scan_id,
            "status": status,
            "updated_at": updated_at,
            "has_results": has_results
        })

    scans.sort(key=lambda x: x["updated_at"] or "", reverse=True)

    return {"target": target, "scans": scans}



@app.get("/targets/{target}/scans/{scan_id}/results")
def get_scan_results(target: str, scan_id: str):
    ensure_target(target)

    path = os.path.join(scans_dir(target), f"{scan_id}.json")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Results not found")

    results = []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    return {
        "target": target,
        "scan_id": scan_id,
        "count": len(results),
        "results": results
    }

class ReconFileActionRequest(BaseModel):
    filename: str

def recon_dir(target: str) -> str:
    return os.path.join(target_path(target), "recon")

# -------------------------
# Recon File Management APIs
# -------------------------

@app.get("/targets/{target}/recon/files")
def list_recon_files(target: str):
    ensure_target(target)

    rdir = recon_dir(target)
    if not os.path.exists(rdir):
        return {"target": target, "files": []}

    files = []
    for fname in sorted(os.listdir(rdir)):
        if fname.startswith("subs_") and fname.endswith(".txt"):
            path = os.path.join(rdir, fname)
            size = os.path.getsize(path)
            mtime = os.path.getmtime(path)
            files.append({
                "name": fname,
                "size": size,
                "updated_at": datetime.fromtimestamp(mtime).isoformat()
            })

    return {"target": target, "files": files}


@app.post("/targets/{target}/recon/merge")
def merge_recon_file(target: str, req: ReconFileActionRequest):
    ensure_target(target)

    rdir = recon_dir(target)
    src = os.path.join(rdir, req.filename)

    if not os.path.exists(src):
        raise HTTPException(status_code=404, detail="Recon file not found")

    dst = subs_file(target)

    existing = set(read_lines(dst))
    new_lines = read_lines(src)

    added = 0
    with open(dst, "a") as f:
        for s in new_lines:
            if s and s not in existing:
                f.write(s + "\n")
                existing.add(s)
                added += 1

    return {
        "status": "ok",
        "merged_from": req.filename,
        "added": added
    }


@app.post("/targets/{target}/recon/takeover")
def takeover_recon_file(target: str, req: ReconFileActionRequest):
    ensure_target(target)

    rdir = recon_dir(target)
    src = os.path.join(rdir, req.filename)

    if not os.path.exists(src):
        raise HTTPException(status_code=404, detail="Recon file not found")

    tdir = takeover_dir(target)
    os.makedirs(tdir, exist_ok=True)

    try:
        subprocess.Popen(
            ["bash", os.path.join(SCRIPT_DIR, "dnsscanner.sh"), src],
            cwd=tdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    except Exception:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Failed to start takeover scan")

    return {
        "status": "takeover_started",
        "file": req.filename
    }



@app.get("/targets/{target}/recon/files")
def list_recon_files(target: str):
    ensure_target(target)

    tpath = target_path(target)
    files = []

    for fname in os.listdir(tpath):
        if fname.startswith("subs_") and fname.endswith(".txt"):
            files.append(fname)

    files.sort(reverse=True)

    return {"target": target, "files": files}


@app.get("/targets/{target}/recon/files/{filename}")
def view_recon_file(target: str, filename: str):
    ensure_target(target)

    path = os.path.join(target_path(target), filename)

    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="File not found")

    lines = read_lines(path)
    return {"target": target, "file": filename, "count": len(lines), "items": lines}


@app.post("/targets/{target}/recon/merge/{filename}")
def merge_recon_file(target: str, filename: str):
    ensure_target(target)

    src = os.path.join(target_path(target), filename)
    dst = subs_file(target)

    if not os.path.exists(src):
        raise HTTPException(status_code=404, detail="File not found")

    new_items = set(read_lines(src))
    existing = set(read_lines(dst))

    to_add = sorted(new_items - existing)

    if to_add:
        with open(dst, "a") as f:
            for x in to_add:
                f.write(x + "\n")

    return {
        "status": "ok",
        "added": len(to_add),
        "total_new": len(new_items),
    }


@app.get("/targets/{target}/takeover/{kind}")
def get_takeover_file(target: str, kind: str):
    ensure_target(target)

    tdir = takeover_dir(target)
    fname = {
        "cname": "cname.txt",
        "unavail": "unavail_cname.txt",
        "dangled": "dangled_cname.txt",
    }.get(kind)

    if not fname:
        raise HTTPException(status_code=400, detail="Invalid kind")

    path = os.path.join(tdir, fname)

    if not os.path.exists(path):
        return {"target": target, "kind": kind, "items": []}

    return {
        "target": target,
        "kind": kind,
        "items": read_lines(path)
    }

@app.post("/targets/{target}/recon/merge/{filename}")
def merge_recon_file_api(target: str, filename: str):
    # TODO: implement merge logic
    return {"status": "ok", "added": 123}


@app.post("/targets/{target}/recon/takeover/{filename}")
def takeover_recon_file_api(target: str, filename: str):
    # TODO: implement takeover logic
    return {"status": "ok"}

