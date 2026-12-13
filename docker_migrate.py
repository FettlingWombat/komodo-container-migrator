#!/usr/bin/env python3
"""
docker_migrate.py - move a Docker container, its image and its data to another host.

    python3 docker_migrate.py [options] [[user@]source-host[:port]] [container]
    python3 docker_migrate.py --move-type stack --stack-name NAME [options] [source-host]
    python3 docker_migrate.py --web            # local web UI

What it does
------------
 1. Takes the source Docker host and container name (arguments, or prompts),
    then prompts for the destination host. In stack mode every container of a
    Docker Compose project / Komodo Stack is moved.
 2. Optionally connects to Komodo (API key/secret) to validate the source and
    destination servers, locate the matching Deployment / Stack, and show
    Komodo context.
 3. Prompts for SSH usernames/passwords for both hosts (and a sudo password if
    docker needs sudo). SSH and sudo passwords live in this process's memory
    only: they are never written to disk, never put on a command line and never
    put in an environment variable. (The web UI hands them to the migration
    process through a pipe on its stdin.)
 4. Inspects the container, finds every volume / bind mount it uses, measures
    them, runs pre-flight checks on the destination (free ports, disk space,
    static IPs, existing data), shows you a plan and asks for confirmation.
 5. Stops the container on the source.
 6. Streams the image (docker save | docker load) and all persistent data
    (named + anonymous volumes, bind mounts) through this machine to the
    destination as tar archives, preserving permissions, numeric ownership and
    (with a GNU tar helper image) xattrs/ACLs/file capabilities.
 7. Re-creates the container on the destination (same name, env, ports,
    networks, restart policy, limits, ...) and starts it.
 8. Optionally (asked separately) points the matching Komodo Deployment / Stack
    at the destination server. NOTE: when a Deployment's or Stack's server
    changes, Komodo removes it from the OLD server, i.e. it deletes the stopped
    source container and with it your easy rollback. The script therefore asks
    for this step on its own, after you have seen the container running.

Until the Komodo update (if any), the source container is left stopped but
intact, so you can roll back.

Requirements
------------
  * Python 3.8+ and paramiko:   pip install paramiko
  * Docker on both hosts; the SSH user must be able to run docker
    (member of the docker group, root, or sudo).
  * Data is relayed through the machine running this script.
  * Optional Komodo integration: set KOMODO_URL, KOMODO_API_KEY, KOMODO_API_SECRET
    (or pass --komodo-url/--komodo-api-key; --komodo-api-secret also works but
    is visible to other local users in the process list, so prefer the env var).
  * Unknown SSH host keys are only trusted after you confirm the fingerprint.
    With --yes they are refused unless --accept-new-host-keys is given.

Not carried over: container logs, healthcheck/exec history, GPU requests,
containers that share another container's network, volumes backed by remote
storage (they are re-created with the same driver/options, data not copied).
Environment variables whose value contains a newline cannot go through
--env-file and are passed with -e (visible in the destination's process list
while `docker create` runs); the plan warns about them.
Review the "docker create" command shown in the plan before confirming.
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import posixpath
import queue
import secrets as _secrets
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

try:
    import paramiko
except ImportError:
    paramiko = None  # checked before migrations; web UI can still start

CHUNK = 256 * 1024
MAX_CAPTURE = 4 * 1024 * 1024
# GNU tar (debian) keeps xattrs, ACLs and file capabilities; BusyBox tar (alpine) does not.
DEFAULT_HELPER = "debian:stable-slim"
DEFAULT_IDLE_TIMEOUT = 900          # seconds without data before a transfer is aborted
COMPOSE_PROJECT_LABEL = "com.docker.compose.project"


# --------------------------------------------------------------------------- #
# Komodo API (optional) - used for validation and post-migration updates
# --------------------------------------------------------------------------- #
class KomodoError(Exception):
    pass


def _host_variants(host):
    host = (host or "").strip().lower()
    if not host:
        return set()
    variants = {host}
    if host in ("127.0.0.1", "localhost"):
        variants.update({"127.0.0.1", "localhost"})
    # Common case: Komodo may store an FQDN while the user gave a short name.
    if "." in host:
        variants.add(host.split(".", 1)[0])
    return {v for v in variants if v}


def _url_host(value):
    if not value:
        return ""
    v = value.strip()
    if "://" in v:
        try:
            p = urllib.parse.urlsplit(v)
            if p.hostname:
                return p.hostname
        except Exception:
            pass
        # fall through for odd formats
        v = v.split("://", 1)[1]
    # strip path and possible port for plain host:port
    v = v.split("/", 1)[0]
    if v.startswith("["):
        return v[1:].split("]", 1)[0]
    if v.count(":") == 1:
        return v.rsplit(":", 1)[0]
    return v


class KomodoClient:
    def __init__(self, url, api_key, api_secret, insecure=False, timeout=20):
        self.base = (url or "").rstrip("/")
        self.api_key = api_key or ""
        self.api_secret = api_secret or ""
        self.timeout = timeout
        self._opener = urllib.request.build_opener()
        if insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    @property
    def enabled(self):
        return bool(self.base and self.api_key and self.api_secret)

    def _post(self, path, payload):
        if not self.enabled:
            raise KomodoError("Komodo is not configured.")
        url = self.base + path
        data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("X-Api-Key", self.api_key)
        req.add_header("X-Api-Secret", self.api_secret)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode(errors="replace")
            msg = body.strip()
            try:
                j = json.loads(body)
                if isinstance(j, dict) and j.get("error"):
                    msg = str(j.get("error"))
            except Exception:
                pass
            raise KomodoError(f"Komodo API {path} failed ({exc.code}): {msg[:500]}") from exc
        except urllib.error.URLError as exc:
            raise KomodoError(f"Komodo API {path} could not be reached: {exc.reason}") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode())
        except Exception as exc:
            raise KomodoError(f"Komodo API {path} returned invalid JSON.") from exc

    def _extract_list(self, res, preferred_keys):
        if isinstance(res, list):
            return res
        if isinstance(res, dict):
            for k in preferred_keys:
                v = res.get(k)
                if isinstance(v, list):
                    return v
            # Fallback: first list value that looks like a list of objects.
            for v in res.values():
                if isinstance(v, list) and (not v or isinstance(v[0], dict)):
                    return v
        return []

    def list_servers(self):
        # Prefer full server objects (includes config.address). Fall back to summaries.
        for path in ("/read/ListFullServers", "/read/ListServers"):
            try:
                res = self._post(path, {"limit": 0})
            except KomodoError:
                continue
            items = self._extract_list(res, ("servers", "data", "items", "server_list"))
            if items:
                return items
        return []

    def get_server(self, server):
        return self._post("/read/GetServer", {"server": server})

    def get_system_information(self, server):
        return self._post("/read/GetSystemInformation", {"server": server})

    def list_deployments(self):
        # ListFullDeployments returns whole documents (_id, config.server_id, config.image);
        # ListDeployments only returns list items (id, info.server_id, ...). Prefer the former.
        last_exc = None
        for path in ("/read/ListFullDeployments", "/read/ListDeployments"):
            try:
                res = self._post(path, {"limit": 0})
            except KomodoError as exc:
                last_exc = exc
                continue
            return self._extract_list(res, ("deployments", "data", "items"))
        if last_exc:
            raise last_exc
        return []

    def get_deployment(self, deployment):
        return self._post("/read/GetDeployment", {"deployment": deployment})

    def update_deployment(self, deployment_id, config):
        if not deployment_id:
            raise KomodoError("Cannot update a Komodo deployment without its id.")
        return self._post("/write/UpdateDeployment", {"id": deployment_id, "config": config})

    def list_all_containers(self):
        # Endpoint name is ListAllContainers (pre v2.3.0: ListAllDockerContainers).
        try:
            res = self._post("/read/ListAllContainers", {"limit": 0})
        except KomodoError as first:
            try:
                res = self._post("/read/ListAllDockerContainers", {"limit": 0})
            except KomodoError:
                raise first
        return self._extract_list(res, ("containers", "data", "items", "container_list"))

    def list_stacks(self):
        last_exc = None
        for path in ("/read/ListFullStacks", "/read/ListStacks"):
            try:
                res = self._post(path, {"limit": 0})
            except KomodoError as exc:
                last_exc = exc
                continue
            return self._extract_list(res, ("stacks", "data", "items", "stack_list"))
        if last_exc:
            raise last_exc
        return []

    def get_stack(self, stack):
        return self._post("/read/GetStack", {"stack": stack})

    def list_stack_services(self, stack):
        res = self._post("/read/ListStackServices", {"stack": stack})
        if isinstance(res, list):
            return res
        if isinstance(res, dict):
            for k in ("services", "data", "items", "containers"):
                v = res.get(k)
                if isinstance(v, list):
                    return v
            # Some versions return object map; normalize later.
            if res:
                return [res]
        return []

    def update_stack(self, stack_id, config):
        if not stack_id:
            raise KomodoError("Cannot update a Komodo stack without its id.")
        return self._post("/write/UpdateStack", {"id": stack_id, "config": config})


def _server_name(server):
    s = server or {}
    for k in ("name", "server_name", "serverName"):
        v = s.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    # nested shapes
    for k in ("server", "info"):
        v = s.get(k)
        if isinstance(v, dict):
            n = _server_name(v)
            if n:
                return n
    return ""


def _server_id(server):
    s = server or {}
    for k in ("id", "server_id", "serverId"):
        v = s.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    v = s.get("_id")
    if isinstance(v, dict):
        oid = v.get("$oid") or v.get("oid")
        if isinstance(oid, str) and oid:
            return oid
    if isinstance(v, str) and v.strip():
        return v.strip()
    # nested
    for k in ("server", "info"):
        nested = s.get(k)
        if isinstance(nested, dict):
            sid = _server_id(nested)
            if sid:
                return sid
    return ""


def _server_address(server):
    s = server or {}
    # direct/common fields
    for k in ("address", "server_address", "serverAddress", "host"):
        v = s.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    cfg = s.get("config") or s.get("info") or {}
    if isinstance(cfg, dict):
        for k in ("address", "external_address", "server_address", "host"):
            v = cfg.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    # nested server object
    nested = s.get("server")
    if isinstance(nested, dict) and nested is not s:
        return _server_address(nested)
    return ""


def _server_ip(server):
    """An IPv4 address recorded on a Komodo server object, if any (no API calls)."""
    s = server or {}
    for src in (s, s.get("config"), s.get("info")):
        if not isinstance(src, dict):
            continue
        for k in ("ip", "local_ip", "localIp", "internal_ip", "internalIp"):
            v = src.get(k)
            if isinstance(v, str) and _is_ipv4(v.strip().split("/")[0]):
                return v.strip().split("/")[0]
    host = _url_host(_server_address(s))
    return host if _is_ipv4(host) else ""


def _is_ipv4(s):
    s = (s or "").strip().split("/")[0]
    if s.count(".") != 3:
        return False
    parts = s.split(".")
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _extract_ip_from_system_info(info):
    """Best-effort IP extraction from Komodo GetSystemInformation response."""
    if not isinstance(info, dict):
        return ""
    # Common direct keys
    for k in ("local_ip", "localIp", "ip", "address", "public_ip", "publicIp", "internal_ip", "internalIp"):
        v = info.get(k)
        if isinstance(v, str):
            cand = v.strip().split("/")[0]
            if _is_ipv4(cand) and not cand.startswith("127."):
                return cand
    # Nested common structures
    for key in ("network", "networks", "system", "info", "data", "Network", "Interfaces", "default_interface"):
        v = info.get(key)
        if isinstance(v, dict):
            ip = _extract_ip_from_system_info(v)
            if ip:
                return ip
        if isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    for k in ("ip", "local_ip", "address", "ipv4", "addr", "inet", "ip_address"):
                        cand = item.get(k)
                        if isinstance(cand, str):
                            cand = cand.strip().split("/")[0]
                            if _is_ipv4(cand) and not cand.startswith("127.") and cand != "0.0.0.0":
                                return cand
                elif isinstance(item, str):
                    cand = item.strip().split("/")[0]
                    if _is_ipv4(cand) and not cand.startswith("127.") and cand != "0.0.0.0":
                        return cand

    def walk(x):
        if isinstance(x, dict):
            for vv in x.values():
                yield from walk(vv)
        elif isinstance(x, list):
            for vv in x:
                yield from walk(vv)
        elif isinstance(x, str):
            yield x
    for sv in walk(info):
        sv = sv.strip().split("/")[0]
        if _is_ipv4(sv) and not sv.startswith("127.") and sv != "0.0.0.0":
            return sv
    return ""


def match_komodo_server(servers, host, preferred_id=None, preferred_name=None):
    preferred_id = (preferred_id or "").strip()
    preferred_name = (preferred_name or "").strip().lower()

    # Exact ID/name match from UI selection takes precedence.
    if preferred_id or preferred_name:
        exact = []
        for s in servers:
            sid = _server_id(s)
            name = _server_name(s)
            if (preferred_id and sid == preferred_id) or (preferred_name and name.lower() == preferred_name):
                exact.append(s)
        if exact:
            # de-dupe
            seen, out = set(), []
            for s in exact:
                key = _server_id(s) or _server_name(s)
                if key in seen:
                    continue
                seen.add(key); out.append(s)
            return out

    wanted = _host_variants(host)
    matches = []
    for s in servers:
        name = _server_name(s)
        addr = _server_address(s)
        addr_host = _url_host(addr)
        ip = _server_ip(s)
        candidates = _host_variants(name) | _host_variants(addr_host) | _host_variants(ip)
        # also compare full address host as-is
        if addr_host:
            candidates |= {addr_host.lower()}
        # direct IP/host string comparisons too
        raw_addr = (addr or "").strip().lower()
        if raw_addr:
            candidates.add(raw_addr)
            candidates.add(_url_host(raw_addr).lower())
        if ip:
            candidates.add(ip.lower().strip())
        if wanted & candidates:
            matches.append(s)
    # de-dupe by id/name
    seen, out = set(), []
    for s in matches:
        key = _server_id(s) or _server_name(s)
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def _deployment_name(dep):
    return (dep or {}).get("name") or ""


def _deployment_id(dep):
    d = dep or {}
    v = d.get("_id")
    if isinstance(v, dict):
        oid = v.get("$oid") or v.get("oid")
        if oid:
            return str(oid)
    elif isinstance(v, str) and v:
        return v
    # list-item shape: { "id": "...", "name": ..., "info": {...} }
    v = d.get("id")
    return str(v) if isinstance(v, str) and v else ""


def _deployment_server_id(dep):
    d = dep or {}
    for src in (d.get("config"), d.get("info")):
        if isinstance(src, dict) and src.get("server_id"):
            return str(src["server_id"])
    return ""


def _deployment_image(dep):
    d = dep or {}
    cfg = d.get("config") or {}
    image = cfg.get("image") or {}
    if not image and isinstance(d.get("info"), dict):
        image = d["info"].get("image") or ""
    if isinstance(image, str):
        return image
    if isinstance(image, dict):
        # Common shape: { "type": "Image", "params": { "image": "..." } }
        params = image.get("params") or {}
        if isinstance(params, dict) and params.get("image"):
            return str(params.get("image"))
        if image.get("image"):
            return str(image.get("image"))
    return ""


def _server_for_ui(server):
    s = server or {}
    cfg = s.get("config") or {}
    info = s.get("info") or {}
    name = _server_name(s)
    sid = _server_id(s)
    address = _server_address(s)
    ip = ""
    # some responses may carry ip directly
    for src in (s, cfg, info):
        if isinstance(src, dict):
            for k in ("ip", "local_ip", "localIp", "internal_ip", "internalIp"):
                v = src.get(k)
                if isinstance(v, str) and v.strip():
                    cand = v.strip().split("/")[0]
                    if _is_ipv4(cand):
                        ip = cand
                        break
        if ip:
            break
    # If config/address is already an IP literal, use it.
    if not ip:
        host = _url_host(address)
        if _is_ipv4(host):
            ip = host
    region = ""
    if isinstance(cfg, dict):
        region = cfg.get("region") or ""
    if not region and isinstance(info, dict):
        region = info.get("region") or ""
    enabled = True
    if isinstance(cfg, dict) and "enabled" in cfg:
        enabled = bool(cfg.get("enabled"))
    return {
        "id": sid,
        "name": name,
        "address": address,
        "ip": ip,
        "region": region,
        "enabled": enabled,
    }


def _container_name(c):
    # Komodo list items vary by version; be permissive.
    for k in ("name", "container_name"):
        v = c.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip().lstrip("/")
    # sometimes nested under "container"
    cont = c.get("container")
    if isinstance(cont, dict):
        for k in ("name", "Name"):
            v = cont.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip().lstrip("/")
    return ""


def _container_server_id(c):
    for k in ("server_id", "serverId"):
        v = c.get(k)
        if isinstance(v, str) and v:
            return v
    server = c.get("server")
    if isinstance(server, dict):
        sid = _server_id(server)
        if sid:
            return sid
    if isinstance(server, str) and server.strip():
        return server.strip()
    return ""


def _container_server_name(c):
    for k in ("server_name", "serverName"):
        v = c.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    server = c.get("server")
    if isinstance(server, dict):
        name = _server_name(server)
        if name:
            return name
    return ""


def _container_image(c):
    for k in ("image", "image_id", "imageId"):
        v = c.get(k)
        if isinstance(v, str) and v:
            return v
    cont = c.get("container")
    if isinstance(cont, dict):
        v = cont.get("image") or cont.get("Image")
        if isinstance(v, str):
            return v
    return ""


def _container_state(c):
    for k in ("state", "status"):
        v = c.get(k)
        if isinstance(v, str) and v:
            return v
    cont = c.get("container")
    if isinstance(cont, dict):
        for k in ("state", "State", "status", "Status"):
            v = k and cont.get(k)
            if isinstance(v, str) and v:
                return v
    return ""


def _container_for_ui(c):
    name = _container_name(c)
    if not name:
        return None
    labels = c.get("labels") or c.get("Labels") or {}
    if not isinstance(labels, dict):
        # sometimes list of "k=v"
        if isinstance(labels, list):
            d = {}
            for item in labels:
                if isinstance(item, str) and "=" in item:
                    k,v = item.split("=",1)
                    d[k]=v
            labels = d
        else:
            labels = {}
    project = labels.get("com.docker.compose.project") or c.get("project") or ""
    service = labels.get("com.docker.compose.service") or c.get("service") or ""
    return {
        "name": name,
        "server_id": _container_server_id(c),
        "server_name": _container_server_name(c),
        "image": _container_image(c),
        "state": _container_state(c),
        "compose_project": project,
        "compose_service": service,
    }


def _stack_name(stack):
    s = stack or {}
    for k in ("name", "stack_name"):
        v = s.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _stack_id(stack):
    s = stack or {}
    for k in ("id", "stack_id"):
        v = s.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    v = s.get("_id")
    if isinstance(v, dict):
        oid = v.get("$oid") or v.get("oid")
        if isinstance(oid, str):
            return oid
    if isinstance(v, str):
        return v
    return ""


def _stack_server_id(stack):
    s = stack or {}
    cfg = s.get("config") or {}
    for src in (cfg, s.get("info"), s):
        if isinstance(src, dict):
            for k in ("server_id", "serverId"):
                v = src.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
    return ""


def _stack_project_name(stack):
    """Compose project name Komodo uses for a stack: config.project_name, else the stack name."""
    s = stack or {}
    for src in (s.get("config"), s.get("info")):
        if isinstance(src, dict):
            v = src.get("project_name")
            if isinstance(v, str) and v.strip():
                return v.strip()
    return _stack_name(s)


def _stack_for_ui(stack):
    return {
        "id": _stack_id(stack),
        "name": _stack_name(stack),
        "project": _stack_project_name(stack),
        "server_id": _stack_server_id(stack),
    }


def find_matching_stacks(stacks, server_id, stack_id="", stack_name=""):
    """Find the Komodo Stack by id (exact) or by name / compose project name."""
    if stack_id:
        hits = [s for s in stacks if _stack_id(s) == stack_id]
        if hits:
            return hits
    out = []
    for s in stacks:
        if stack_name not in (_stack_name(s), _stack_project_name(s)):
            continue
        if server_id and _stack_server_id(s) and _stack_server_id(s) != server_id:
            continue
        out.append(s)
    return out


def find_matching_deployments(deployments, server_id, container_name, image_ref):
    matches = []
    for d in deployments:
        if server_id and _deployment_server_id(d) != server_id:
            continue
        name = _deployment_name(d)
        cfg = (d or {}).get("config") or {}
        custom = cfg.get("custom_name") or ""
        image = _deployment_image(d)
        score = 0
        if custom and custom == container_name:
            score += 100
        if name == container_name:
            score += 90
        if image and image_ref and (image == image_ref or image_ref.startswith(image + "@") or image.startswith(image_ref)):
            score += 20
        # If server already matched and names match container, strong candidate.
        if score > 0:
            matches.append((score, d))
    matches.sort(key=lambda x: (-x[0], _deployment_name(x[1])))
    # keep only best-score ties at top if there is a clear winner
    if not matches:
        return []
    best = matches[0][0]
    top = [d for score, d in matches if score == best]
    return top


# Bind-mount sources that are host plumbing, not data: never copied.
SYSTEM_PATHS = (
    "/proc", "/sys", "/dev", "/run", "/var/run", "/var/lib/docker", "/lib/modules",
    "/boot", "/etc/localtime", "/etc/timezone", "/etc/machine-id", "/etc/hostname",
    "/etc/hosts", "/etc/resolv.conf",
)
# Copying into these on the destination could overwrite the host's own files,
# so the per-mount question defaults to "no".
SENSITIVE_PREFIXES = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64")


class MigrationError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def human(n):
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


AUTO_YES = False               # --yes: never prompt, use each question's `auto` answer
ACCEPT_NEW_HOST_KEYS = False   # --accept-new-host-keys: trust unknown SSH host keys without asking


def ask_yes_no(question, default=False, auto=None):
    """Ask a yes/no question. With --yes the answer is `auto` (or `default` if
    `auto` is None) and nothing is read from stdin."""
    suffix = " [Y/n] " if default else " [y/N] "
    if AUTO_YES:
        ans = default if auto is None else bool(auto)
        print(question + suffix + ("yes" if ans else "no") + " (auto)", flush=True)
        return ans
    while True:
        try:
            answer = input(question + suffix).strip().lower()
        except EOFError:
            raise MigrationError("No answer (stdin closed); run with --yes for non-interactive use.")
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False


def ask_text(text, default=""):
    """Prompt for a line of text. With --yes, return `default` without prompting."""
    if AUTO_YES:
        return default
    try:
        return input(text).strip() or default
    except EOFError:
        return default


def prompt_nonempty(text, what="value"):
    if AUTO_YES:
        raise MigrationError(f"Missing {what}; it must be given as an argument in non-interactive (--yes) mode.")
    while True:
        try:
            value = input(text).strip()
        except EOFError:
            raise MigrationError(f"Missing {what} (stdin closed).")
        if value:
            return value


def ask_secret(text):
    """Hidden prompt. Never prompts in --yes mode (returns "")."""
    if AUTO_YES:
        return ""
    try:
        return getpass.getpass(text)
    except EOFError:
        return ""


def parse_host(text):
    """'[user@]host[:port]' or URL/host forms -> (user|None, host, port).

    If a URL is provided (e.g. Komodo periphery address), the hostname is used and
    SSH port defaults to 22 (the URL's service port is not assumed to be SSH).
    """
    text = (text or "").strip()
    user = None
    if not text:
        raise MigrationError("Empty host name.")
    # Accept full URLs like https://host:8120 or wss://host:port/path
    if "://" in text:
        try:
            p = urllib.parse.urlsplit(text)
            if p.hostname:
                if p.username:
                    user = p.username
                return user, p.hostname, 22
        except Exception:
            pass
        text = text.split("://", 1)[1].split("/", 1)[0]
    if "@" in text:
        user, text = text.rsplit("@", 1)
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else 22
    elif text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError:
            host, port = text, 22
    else:
        # If it's a bare hostname with path accidentally included, trim it.
        host, port = text.split("/", 1)[0], 22
    if not host:
        raise MigrationError("Empty host name.")
    return user or None, host, port


def is_system_path(path):
    path = posixpath.normpath(path)
    return path == "/" or any(path == s or path.startswith(s + "/") for s in SYSTEM_PATHS)


def is_sensitive_path(path):
    path = posixpath.normpath(path)
    return any(path == s or path.startswith(s + "/") for s in SENSITIVE_PREFIXES)


def step(message):
    print(f"\n==> {message}", flush=True)


# --------------------------------------------------------------------------- #
# SSH plumbing
# --------------------------------------------------------------------------- #
if paramiko is not None:
    class PromptPolicy(paramiko.MissingHostKeyPolicy):
        """Ask before trusting an unknown host key. Accepted keys are NOT saved."""

        def missing_host_key(self, client, hostname, key):
            digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            fp = f"{key.get_name()} SHA256:{digest}"
            print(f"\nThe authenticity of host '{hostname}' can't be established.")
            print(f"  key fingerprint: {fp}")
            if ACCEPT_NEW_HOST_KEYS:
                print("  trusted for this session (--accept-new-host-keys)")
                return
            if AUTO_YES:
                raise MigrationError(
                    f"Unknown SSH host key for {hostname} ({fp}). Refusing to trust it automatically. "
                    "Verify the fingerprint, then add the host to ~/.ssh/known_hosts "
                    "(e.g. connect once with `ssh`) or rerun with --accept-new-host-keys.")
            if not ask_yes_no("  Trust this host for this session?", default=False):
                raise MigrationError(f"Host key for {hostname} was not accepted.")
else:
    PromptPolicy = object


class Proc:
    """A running remote command. Background threads drain stderr (and stdout,
    unless the caller wants to read stdout itself) so nothing can stall."""

    def __init__(self, chan, stdin_prefix=b"", capture_stdout=True):
        self.chan = chan
        self.out = bytearray()
        self.err = bytearray()
        self._threads = [threading.Thread(target=self._drain, args=(chan.recv_stderr, self.err), daemon=True)]
        if capture_stdout:
            self._threads.append(threading.Thread(target=self._drain, args=(chan.recv, self.out), daemon=True))
        for t in self._threads:
            t.start()
        if stdin_prefix:
            try:
                chan.sendall(stdin_prefix)
            except OSError:
                pass  # command already exited; its exit status will tell the story

    @staticmethod
    def _drain(recv, buf):
        try:
            while True:
                data = recv(65536)
                if not data:
                    break
                if len(buf) < MAX_CAPTURE:
                    buf.extend(data)
        except Exception:
            pass

    def finish_stdin(self):
        try:
            self.chan.shutdown_write()
        except Exception:
            pass

    def close(self):
        try:
            self.chan.close()
        except Exception:
            pass

    def wait(self):
        rc = self.chan.recv_exit_status()
        for t in self._threads:
            t.join(timeout=10)
        return rc

    @property
    def err_text(self):
        return self.err.decode(errors="replace").strip()


@dataclass
class Result:
    rc: int
    out: str
    err: str


class Remote:
    """One SSH connection plus a way to run `docker ...` on it."""

    def __init__(self, label):
        self.label = label
        self.client = None
        self.host = ""
        self.user = ""
        self.docker_prefix = ["docker"]
        self._ssh_password = None   # in memory only
        self._sudo_password = None  # optional, in memory only
        self._pw_line = b""         # sudo password line, in memory only

    # -- connection ---------------------------------------------------------
    def connect(self, host, port, user, password):
        self.host, self.user, self._ssh_password = host, user, password
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.set_missing_host_key_policy(PromptPolicy())
        use_password = bool(password)
        try:
            client.connect(
                host, port=port, username=user, password=password or None,
                allow_agent=not use_password, look_for_keys=not use_password,
                timeout=20, auth_timeout=30,
            )
        except paramiko.AuthenticationException:
            how = "password" if use_password else "SSH key/agent"
            raise MigrationError(f"SSH authentication failed for {user}@{host}:{port} ({how}) on the {self.label}.")
        client.get_transport().set_keepalive(30)
        self.client = client

    def close(self):
        self._pw_line = b""
        self._ssh_password = None
        self._sudo_password = None
        if self.client:
            self.client.close()

    # -- running commands ---------------------------------------------------
    def start(self, cmd, stdin_prefix=b"", capture_stdout=True):
        chan = self.client.get_transport().open_session()
        chan.exec_command("sh -c " + shlex.quote(cmd))   # POSIX sh whatever the login shell is
        return Proc(chan, stdin_prefix, capture_stdout)

    def raw(self, cmd):
        proc = self.start(cmd)
        proc.finish_stdin()
        rc = proc.wait()
        return rc, proc.out.decode(errors="replace").strip(), proc.err_text

    def docker_start(self, args, stdin=b"", capture_stdout=True, suffix=""):
        cmd = shlex.join(self.docker_prefix + [str(a) for a in args]) + suffix
        return self.start(cmd, self._pw_line + stdin, capture_stdout)

    def docker(self, *args, stdin=b"", check=True):
        proc = self.docker_start(args, stdin)
        proc.finish_stdin()
        rc = proc.wait()
        result = Result(rc, proc.out.decode(errors="replace").strip(), proc.err_text)
        if check and rc != 0:
            raise MigrationError(f"[{self.label}] 'docker {args[0]}' failed (exit {rc}): {result.err or result.out}")
        return result

    def inspect(self, ref, kind):
        result = self.docker("inspect", "--type", kind, ref, check=False)
        if result.rc != 0 or not result.out:
            return None
        return json.loads(result.out)[0]

    def detect_docker(self):
        """Work out how to invoke docker: directly, via passwordless sudo, or via sudo + password."""
        probe = "info --format '{{.ServerVersion}}'"
        rc, _, err = self.raw(f"docker {probe}")
        if rc == 0:
            self.docker_prefix = ["docker"]
            return
        if rc == 127 or "not found" in err:
            raise MigrationError(f"'docker' was not found on {self.label} ({self.host}); "
                                 "is it in PATH for non-interactive SSH sessions?")
        rc, _, _ = self.raw(f"sudo -n -k docker {probe}")
        if rc == 0:
            self.docker_prefix = ["sudo", "-n", "-k", "docker"]
            return
        print(f"  docker needs sudo on {self.label} ({self.host}).")
        password = self._sudo_password or ask_secret(
            f"  sudo password for {self.user}@{self.host} (Enter = same as SSH password): ")
        password = password or self._ssh_password
        if not password:
            raise MigrationError(f"A sudo password is required to run docker on {self.label} ({self.host}).")
        self._pw_line = password.encode() + b"\n"       # fed to `sudo -S` on stdin
        self.docker_prefix = ["sudo", "-S", "-k", "-p", "", "docker"]
        result = self.docker("info", "--format", "{{.ServerVersion}}", check=False)
        if result.rc != 0:
            raise MigrationError(f"docker via sudo failed on {self.label}: {result.err or result.out}")


# --------------------------------------------------------------------------- #
# Streaming data between hosts
# --------------------------------------------------------------------------- #
IDLE_TIMEOUT = DEFAULT_IDLE_TIMEOUT


def _progress(label, sent, total, started):
    rate = sent / max(time.time() - started, 0.001)
    pct = f" ({sent / total * 100:.0f}% of ~{human(total)})" if total else ""
    sys.stdout.write(f"\r  {label}: {human(sent)}{pct} at {human(rate)}/s    ")
    sys.stdout.flush()


def stream(src_proc, dst_proc, label, total=None):
    """Pipe src stdout -> dst stdin, with progress, and check both exit codes.

    Aborts if the source sends nothing for IDLE_TIMEOUT seconds."""
    started, sent, last, failure = time.time(), 0, 0.0, None
    try:
        src_proc.chan.settimeout(IDLE_TIMEOUT)
    except Exception:
        pass
    try:
        while True:
            chunk = src_proc.chan.recv(CHUNK)
            if not chunk:
                break
            dst_proc.chan.sendall(chunk)
            sent += len(chunk)
            now = time.time()
            if now - last >= 0.5:
                last = now
                _progress(label, sent, total, started)
    except (TimeoutError, socket.timeout):
        failure = f"no data received for {IDLE_TIMEOUT}s (raise it with --idle-timeout)"
    except (OSError, EOFError, paramiko.SSHException) as exc:
        failure = exc
    if failure:
        src_proc.close()
        dst_proc.close()
    else:
        dst_proc.finish_stdin()
    rc_src, rc_dst = src_proc.wait(), dst_proc.wait()
    _progress(label, sent, total, started)
    print()
    if failure or rc_src != 0 or rc_dst != 0:
        raise MigrationError(
            f"Transfer of {label} failed ({failure or ''}).\n"
            f"    source      (exit {rc_src}): {src_proc.err_text}\n"
            f"    destination (exit {rc_dst}): {dst_proc.err_text}")
    return sent


def gzip_pipeline(inner):
    """`inner | gzip -1` for POSIX sh that exits with *inner's* status, not gzip's
    (plain sh has no `set -o pipefail`)."""
    return ("exec 3>&1; rc=$( { { " + inner + "; echo $? >&4; } | gzip -1 >&3; } 4>&1 ); "
            'exit "${rc:-1}"')


def transfer_image(src, dst, ref, size, compress):
    if compress:                                         # `docker load` auto-detects gzip
        save = shlex.join(src.docker_prefix + ["save", ref])
        src_proc = src.start(gzip_pipeline(save), src._pw_line, capture_stdout=False)
    else:
        src_proc = src.docker_start(["save", ref], capture_stdout=False)
    dst_proc = dst.docker_start(["load"])
    stream(src_proc, dst_proc, f"image {ref[:40]}", None if compress else size)


def ensure_helper(target, helper, fallback_from=None):
    """Make sure the small tar helper image exists on `target`."""
    if target.inspect(helper, "image"):
        return
    print(f"  Fetching helper image {helper} on {target.label} ...")
    if target.docker("pull", helper, check=False).rc == 0:
        return
    if fallback_from is None:
        raise MigrationError(f"Could not pull {helper} on {target.label}.")
    print(f"  Pull failed on {target.label}; copying {helper} from the source instead.")
    transfer_image(fallback_from, target, helper, None, False)


_TAR_FLAVOUR = {}


def helper_is_gnu(remote, helper):
    """True if the helper image's tar is GNU tar (keeps xattrs/ACLs/capabilities)."""
    key = (id(remote), helper)
    if key not in _TAR_FLAVOUR:
        r = remote.docker("run", "--rm", "--network", "none", helper, "tar", "--version", check=False)
        _TAR_FLAVOUR[key] = r.rc == 0 and "GNU tar" in r.out
    return _TAR_FLAVOUR[key]


def tar_flags(remote, helper, extract):
    if helper_is_gnu(remote, helper):
        flags = ["--numeric-owner", "--xattrs", "--xattrs-include=*", "--acls"]
        if extract:
            flags += ["--same-owner", "--warning=no-xattr-write"]
        return flags
    return ["--numeric-owner"]       # BusyBox: ownership by number at least


# --------------------------------------------------------------------------- #
# Mounts (volumes + bind mounts)
# --------------------------------------------------------------------------- #
@dataclass
class MountPlan:
    kind: str                       # "volume" | "bind"
    source: str                     # volume name or host path
    target: str                     # path inside the container
    rw: bool = True
    mode: str = ""
    propagation: str = ""
    nocopy: bool = False
    copy: bool = True
    is_file: bool = False
    size: Optional[int] = None
    note: str = ""
    volume_info: Optional[dict] = None
    dest_exists: bool = False
    dup_of: str = ""                # same host data as an earlier mount: copied only once


def mount_flag(p, target="/data"):
    typ = "volume" if p.kind == "volume" else "bind"
    return ["--mount", f"type={typ},source={p.source},target={target},readonly"]


def _nocopy_targets(hc):
    targets = set()
    for b in hc.get("Binds") or []:
        parts = b.split(":")
        if len(parts) >= 3 and "nocopy" in parts[-1].split(","):
            targets.add(parts[1])
    for m in hc.get("Mounts") or []:
        if (m.get("VolumeOptions") or {}).get("NoCopy"):
            targets.add(m.get("Target"))
    return targets


def plan_mounts(src, info, notes):
    plans = []
    nocopy = _nocopy_targets(info.get("HostConfig") or {})
    for m in info.get("Mounts") or []:
        typ = m.get("Type")
        if typ == "tmpfs":
            continue                                    # re-created from HostConfig
        if typ not in ("volume", "bind"):
            notes.append(f"Mount of type '{typ}' at {m.get('Destination')} is not supported and was left out.")
            continue
        p = MountPlan(
            kind=typ,
            source=m["Name"] if typ == "volume" else m["Source"],
            target=m["Destination"],
            rw=m.get("RW", True),
            mode=m.get("Mode") or "",
            propagation=m.get("Propagation") or "",
            nocopy=m["Destination"] in nocopy,
        )
        if any(ch in p.source + p.target for ch in ",:"):
            raise MigrationError(f"Mount path '{p.source}' -> '{p.target}' contains ':' or ',', which this script does not support.")
        if typ == "volume":
            p.volume_info = src.inspect(p.source, "volume") or {}
            if p.volume_info.get("Driver", "local") != "local" or p.volume_info.get("Options"):
                p.copy = False
                p.note = "custom driver/options - volume is re-created, data is not copied"
        elif is_system_path(p.source):
            p.copy = False
            p.note = "host system path - referenced as-is"
        plans.append(p)
    return plans


def probe_mounts(src, mounts, helper):
    """Find out (on the source) whether each bind is a file/dir and how big everything is."""
    script = ("if [ -d /x ]; then echo d; elif [ -f /x ]; then echo f; else echo o; fi; "
              "du -sk /x 2>/dev/null | cut -f1")
    for p in mounts:
        if not p.copy:
            continue
        r = src.docker("run", "--rm", "--network", "none", *mount_flag(p, "/x"), helper, "sh", "-c", script, check=False)
        parts = r.out.split()
        if r.rc != 0 or not parts:
            p.copy, p.note = False, "could not be read on the source (does it exist?)"
            continue
        if parts[0] == "o":
            p.copy, p.note = False, "not a regular file or directory (socket/device?)"
            continue
        p.is_file = parts[0] == "f"
        if len(parts) > 1 and parts[1].isdigit():
            p.size = int(parts[1]) * 1024


def dest_bind_state(dst, p, helper):
    """'missing' | 'empty' | 'nonempty' | 'file' | 'unknown' for a bind path on the destination.
    Uses --mount (which, unlike -v, does not create a missing path)."""
    script = ('if [ -d /x ]; then if [ -n "$(ls -A /x 2>/dev/null | head -n 1)" ]; then echo nonempty; '
              'else echo empty; fi; else echo file; fi')
    r = dst.docker("run", "--rm", "--network", "none",
                   "--mount", f"type=bind,source={p.source},target=/x,readonly",
                   helper, "sh", "-c", script, check=False)
    if r.rc == 0 and r.out.strip() in ("empty", "nonempty", "file"):
        return r.out.strip()
    if "does not exist" in (r.err + r.out) or "no such file" in (r.err + r.out).lower():
        return "missing"
    return "unknown"


def entry_stats(remote, p, helper):
    """(entries, total file bytes or None) under a mount, for verification."""
    gnu = helper_is_gnu(remote, helper)
    script = "find /data | wc -l"
    if gnu:
        script += "; find /data -type f -printf '%s\\n' | awk '{s+=$1} END {printf \"%d\\n\", s}'"
    r = remote.docker("run", "--rm", "--network", "none", *mount_flag(p), helper, "sh", "-c", script, check=False)
    parts = r.out.split()
    if r.rc != 0 or not parts or not parts[0].isdigit():
        return None, None
    size = int(parts[1]) if gnu and len(parts) > 1 and parts[1].isdigit() else None
    return int(parts[0]), size


def ensure_volume(dst, p):
    v = p.volume_info or {}
    args = ["volume", "create"]
    if v.get("Driver") and v["Driver"] != "local":
        args += ["--driver", v["Driver"]]
    for k, val in sorted((v.get("Options") or {}).items()):
        args += ["--opt", f"{k}={val}"]
    for k, val in sorted((v.get("Labels") or {}).items()):
        args += ["--label", f"{k}={val}"]
    dst.docker(*args, p.source)


def copy_mount(src, dst, p, helper, compress, verify=True):
    z = "z" if compress else ""
    if p.is_file:
        parent, base = posixpath.split(p.source)
        src_mount = ["--mount", f"type=bind,source={p.source},target=/data/{base},readonly"]
        dst_mount = ["-v", f"{parent}:/data"]
        what = [base]
    else:
        src_mount = mount_flag(p)
        dst_mount = ["-v", f"{p.source}:/data"]
        what = ["."]
    create = ["tar", *tar_flags(src, helper, False), "-C", "/data", f"-c{z}f", "-", *what]
    extract = ["tar", *tar_flags(dst, helper, True), "-C", "/data", f"-x{z}pf", "-"]
    src_proc = src.docker_start(["run", "--rm", "--network", "none", *src_mount, helper, *create],
                                capture_stdout=False)
    dst_proc = dst.docker_start(["run", "--rm", "-i", "--network", "none", *dst_mount, helper, *extract])
    label = f"{p.kind} {p.source[:40]}"
    stream(src_proc, dst_proc, label, None if compress else p.size)
    if verify and not p.is_file:
        (a, a_size), (b, b_size) = entry_stats(src, p, helper), entry_stats(dst, p, helper)
        if a is None or b is None:
            print("  (could not verify the copy)")
        elif a != b or (a_size is not None and b_size is not None and a_size != b_size):
            sizes = f" ({a_size} vs {b_size} bytes)" if a_size is not None and b_size is not None else ""
            msg = f"{a} entries on source but {b} on destination{sizes}"
            if p.dest_exists:
                print(f"  note: {label}: {msg} - expected, the destination already had data (merged).")
            else:
                print(f"  WARNING: {label}: {msg} - please check.")
        else:
            sizes = f", {human(a_size)} of file data" if a_size is not None else ""
            print(f"  verified: {a} entries{sizes} on both hosts")


# --------------------------------------------------------------------------- #
# Networks
# --------------------------------------------------------------------------- #
def plan_networks(info):
    mode = info["HostConfig"].get("NetworkMode") or "default"
    if mode in ("host", "none"):
        return []
    primary = "bridge" if mode == "default" else mode
    cid, cname = info["Id"], info["Name"].lstrip("/")
    plans = []
    for net, cfg in (info["NetworkSettings"].get("Networks") or {}).items():
        aliases = [a for a in (cfg.get("Aliases") or []) if a != cname and not cid.startswith(a)]
        ipam = cfg.get("IPAMConfig") or {}
        plans.append({"name": net, "aliases": aliases, "ipv4": ipam.get("IPv4Address"),
                      "ipv6": ipam.get("IPv6Address"), "primary": net == primary, "exists": True})
    plans.sort(key=lambda n: not n["primary"])
    return plans


def ensure_network(src, dst, n):
    if n["exists"] or n["name"] in ("bridge", "host", "none"):
        return
    sn = src.inspect(n["name"], "network") or {}
    args = ["network", "create", "--driver", sn.get("Driver") or "bridge"]
    if sn.get("Internal"):
        args.append("--internal")
    if sn.get("Attachable"):
        args.append("--attachable")
    if sn.get("EnableIPv6"):
        args.append("--ipv6")
    for k, v in sorted((sn.get("Options") or {}).items()):
        args += ["-o", f"{k}={v}"]
    for k, v in sorted((sn.get("Labels") or {}).items()):
        args += ["--label", f"{k}={v}"]
    if n["ipv4"] or n["ipv6"]:      # a static IP needs the original subnet
        for c in (sn.get("IPAM") or {}).get("Config") or []:
            if c.get("Subnet"):
                args += ["--subnet", c["Subnet"]]
            if c.get("Gateway"):
                args += ["--gateway", c["Gateway"]]
    dst.docker(*args, n["name"])


# --------------------------------------------------------------------------- #
# Re-creating the container from `docker inspect`
# --------------------------------------------------------------------------- #
def build_create(info, img, image_ref, mounts, nets, strip_compose_labels=False, src_cgroup_version=""):
    """Return (docker args, stdin bytes for --env-file, notes).

    strip_compose_labels: drop com.docker.compose.* labels (used when a single
    container is moved out of its Compose project)."""
    cfg, hc = info["Config"], info["HostConfig"]
    icfg = img.get("Config") or {}
    notes = []
    net_mode = hc.get("NetworkMode") or "default"
    a = ["create", "--name", info["Name"].lstrip("/")]

    def opt(flag, value):
        a.extend([flag, str(value)])

    # identity / process
    if cfg.get("Hostname") and cfg["Hostname"] != info["Id"][:12] and net_mode != "host":
        opt("--hostname", cfg["Hostname"])
    if cfg.get("Domainname") and net_mode != "host":
        opt("--domainname", cfg["Domainname"])
    if cfg.get("User") and cfg["User"] != icfg.get("User"):
        opt("--user", cfg["User"])
    if cfg.get("WorkingDir") and cfg["WorkingDir"] != icfg.get("WorkingDir"):
        opt("--workdir", cfg["WorkingDir"])
    if cfg.get("Tty"):
        a.append("--tty")
    if cfg.get("OpenStdin"):
        a.append("--interactive")
    if cfg.get("StopSignal") and cfg["StopSignal"] != icfg.get("StopSignal"):
        opt("--stop-signal", cfg["StopSignal"])
    if cfg.get("StopTimeout") is not None and cfg["StopTimeout"] != icfg.get("StopTimeout"):
        opt("--stop-timeout", cfg["StopTimeout"])

    # labels (only those not inherited from the image)
    image_labels = icfg.get("Labels") or {}
    dropped = 0
    for k, v in sorted((cfg.get("Labels") or {}).items()):
        if strip_compose_labels and k.startswith("com.docker.compose."):
            dropped += 1
            continue
        if image_labels.get(k) != v:
            opt("--label", f"{k}={v}")
    if dropped:
        notes.append(f"{dropped} com.docker.compose.* label(s) dropped: on the destination this container "
                     "is standalone, not part of a Compose project.")
    if cfg.get("MacAddress") and net_mode not in ("host", "none"):
        opt("--mac-address", cfg["MacAddress"])

    # restart policy
    rp = hc.get("RestartPolicy") or {}
    if rp.get("Name") and rp["Name"] != "no":
        value = rp["Name"]
        if value == "on-failure" and rp.get("MaximumRetryCount"):
            value += f":{rp['MaximumRetryCount']}"
        opt("--restart", value)

    # ports
    for cport, binds in sorted((hc.get("PortBindings") or {}).items()):
        for b in binds or [{}]:
            ip, hp = b.get("HostIp") or "", b.get("HostPort") or ""
            if ":" in ip:
                ip = f"[{ip}]"
            if hp:
                spec = f"{ip + ':' if ip else ''}{hp}:{cport}"
            else:
                spec = f"{ip}::{cport}" if ip else cport
            opt("-p", spec)
    if hc.get("PublishAllPorts"):
        a.append("-P")

    # networking (extra networks are attached after creation)
    prim = next((n for n in nets if n["primary"]), None)
    if net_mode in ("host", "none"):
        opt("--network", net_mode)
    elif net_mode not in ("default", "bridge"):
        opt("--network", net_mode)
        if prim:
            for alias in prim["aliases"]:
                opt("--network-alias", alias)
            if prim["ipv4"]:
                opt("--ip", prim["ipv4"])
            if prim["ipv6"]:
                opt("--ip6", prim["ipv6"])
    for flag, key in (("--dns", "Dns"), ("--dns-search", "DnsSearch"), ("--dns-option", "DnsOptions"),
                      ("--add-host", "ExtraHosts")):
        for v in hc.get(key) or []:
            opt(flag, v)

    # security / devices
    if hc.get("Privileged"):
        a.append("--privileged")
    if hc.get("ReadonlyRootfs"):
        a.append("--read-only")
    if hc.get("Init"):
        a.append("--init")
    for flag, key in (("--cap-add", "CapAdd"), ("--cap-drop", "CapDrop"),
                      ("--security-opt", "SecurityOpt"), ("--group-add", "GroupAdd")):
        for v in hc.get(key) or []:
            opt(flag, v)
    for d in hc.get("Devices") or []:
        opt("--device", f"{d['PathOnHost']}:{d['PathInContainer']}:{d.get('CgroupPermissions') or 'rwm'}")
    for k, v in sorted((hc.get("Sysctls") or {}).items()):
        opt("--sysctl", f"{k}={v}")
    for u in hc.get("Ulimits") or []:
        opt("--ulimit", f"{u['Name']}={u['Soft']}:{u['Hard']}")
    for flag, key in (("--pid", "PidMode"), ("--ipc", "IpcMode"), ("--uts", "UTSMode"), ("--userns", "UsernsMode")):
        v = hc.get(key) or ""
        if v in ("host", "none"):
            opt(flag, v)
        elif v.startswith("container:"):
            notes.append(f"{key} '{v}' refers to another container and was not carried over.")
    if hc.get("Runtime") not in (None, "", "runc"):
        opt("--runtime", hc["Runtime"])
    if hc.get("DeviceRequests"):
        notes.append("GPU/device requests (--gpus) were not carried over; add them manually.")
    if hc.get("Links"):
        notes.append("Legacy --link settings were not carried over.")

    # logging
    lc = hc.get("LogConfig") or {}
    if lc.get("Type") not in (None, "", "json-file") or lc.get("Config"):
        if lc.get("Type"):
            opt("--log-driver", lc["Type"])
        for k, v in sorted((lc.get("Config") or {}).items()):
            opt("--log-opt", f"{k}={v}")

    # resources
    if hc.get("Memory"):
        opt("--memory", hc["Memory"])
        if hc.get("MemorySwap"):
            opt("--memory-swap", hc["MemorySwap"])
    if hc.get("MemoryReservation"):
        opt("--memory-reservation", hc["MemoryReservation"])
    if hc.get("NanoCpus"):
        opt("--cpus", f"{hc['NanoCpus'] / 1e9:g}")
    if hc.get("CpuShares"):
        opt("--cpu-shares", hc["CpuShares"])
    if hc.get("CpusetCpus"):
        opt("--cpuset-cpus", hc["CpusetCpus"])
    if hc.get("CpusetMems"):
        opt("--cpuset-mems", hc["CpusetMems"])
    if hc.get("CpuQuota") and not hc.get("NanoCpus"):
        opt("--cpu-quota", hc["CpuQuota"])
    if hc.get("CpuPeriod") and not hc.get("NanoCpus"):
        opt("--cpu-period", hc["CpuPeriod"])
    if hc.get("BlkioWeight"):
        opt("--blkio-weight", hc["BlkioWeight"])
    # cgroup v1 hosts report "host" by default; only an explicit choice on a v2 host is carried over.
    if hc.get("CgroupnsMode") == "host" and str(src_cgroup_version) == "2":
        opt("--cgroupns", "host")
    if hc.get("CgroupParent"):
        opt("--cgroup-parent", hc["CgroupParent"])
    if (hc.get("PidsLimit") or 0) > 0:
        opt("--pids-limit", hc["PidsLimit"])
    if hc.get("OomScoreAdj"):
        opt("--oom-score-adj", hc["OomScoreAdj"])
    if hc.get("ShmSize") and hc["ShmSize"] != 67108864:
        opt("--shm-size", hc["ShmSize"])

    # healthcheck (only if it differs from the image's)
    health = cfg.get("Healthcheck")
    if health and health != icfg.get("Healthcheck"):
        test = health.get("Test") or []
        if test == ["NONE"]:
            a.append("--no-healthcheck")
        elif test and test[0] == "CMD-SHELL":
            opt("--health-cmd", test[1])
        elif test and test[0] == "CMD":
            opt("--health-cmd", shlex.join(test[1:]))
        for key, flag in (("Interval", "--health-interval"), ("Timeout", "--health-timeout"),
                          ("StartPeriod", "--health-start-period"), ("StartInterval", "--health-start-interval")):
            if health.get(key):
                opt(flag, f"{health[key]}ns")
        if health.get("Retries"):
            opt("--health-retries", health["Retries"])

    # tmpfs
    for path, options in sorted((hc.get("Tmpfs") or {}).items()):
        opt("--tmpfs", f"{path}:{options}" if options else path)
    for m in hc.get("Mounts") or []:
        if m.get("Type") == "tmpfs":
            parts = ["type=tmpfs", f"target={m['Target']}"]
            t = m.get("TmpfsOptions") or {}
            if t.get("SizeBytes"):
                parts.append(f"tmpfs-size={t['SizeBytes']}")
            if t.get("Mode"):
                parts.append(f"tmpfs-mode={oct(t['Mode'])[2:]}")
            opt("--mount", ",".join(parts))

    # volumes + bind mounts
    for m in mounts:
        opts = [] if m.rw else ["ro"]
        opts += [f for f in m.mode.split(",") if f in ("z", "Z")]
        if m.kind == "volume" and m.nocopy:
            opts.append("nocopy")
        if m.propagation and m.propagation != "rprivate":
            opts.append(m.propagation)
        opt("-v", f"{m.source}:{m.target}" + (":" + ",".join(opts) if opts else ""))

    # environment: only variables not inherited from the image, passed on stdin so
    # secrets never show up in the destination's process list
    image_env = set(icfg.get("Env") or [])
    env = [e for e in (cfg.get("Env") or []) if e not in image_env]
    single = [e for e in env if "\n" not in e]
    multiline = [e for e in env if "\n" in e]
    for e in multiline:
        opt("-e", e)
    if multiline:
        names = ", ".join(e.split("=", 1)[0] for e in multiline)
        notes.append(f"Multi-line environment variable(s) {names} cannot use --env-file and are passed with -e, "
                     "so they are briefly visible in the destination's process list.")
    stdin = b""
    if single:
        opt("--env-file", "/dev/stdin")
        stdin = ("\n".join(single) + "\n").encode()
    notes_env = len(env)

    # image + command
    ep, image_ep = cfg.get("Entrypoint") or [], icfg.get("Entrypoint") or []
    cmd, image_cmd = list(cfg.get("Cmd") or []), list(icfg.get("Cmd") or [])
    tail = []
    if ep != image_ep:
        opt("--entrypoint", ep[0] if ep else "")
        tail = ep[1:] + cmd
    elif cmd != image_cmd:
        tail = cmd
    a += [image_ref] + tail
    if notes_env:
        notes.append(f"{notes_env} environment variable(s) will be passed via stdin (not shown above).")
    return a, stdin, notes


# --------------------------------------------------------------------------- #
# Main workflow
# --------------------------------------------------------------------------- #
def resolve_image(src, info):
    ref = info["Config"]["Image"]
    img = src.inspect(ref, "image")
    if img is None or img["Id"] != info["Image"]:      # tag has moved on; use the exact image
        ref = info["Image"]
        img = src.inspect(ref, "image")
    if img is None:
        raise MigrationError("The container's image no longer exists on the source host.")
    return ref, img


def _env(name):
    v = os.environ.get(name)
    return v.strip() if v else ""


def read_stdin_secrets():
    """--secrets-stdin: one JSON object on the first line of stdin (used by the web UI)."""
    line = sys.stdin.readline()
    if not line.strip():
        return {}
    try:
        data = json.loads(line)
    except ValueError:
        raise MigrationError("--secrets-stdin: expected a JSON object on the first line of stdin.")
    if not isinstance(data, dict):
        raise MigrationError("--secrets-stdin: expected a JSON object.")
    return {k: v for k, v in data.items() if isinstance(v, str) and v}


def setup_komodo(args, secret_from_stdin=""):
    url = (args.komodo_url or _env("KOMODO_URL") or _env("KOMODO_ADDRESS")).strip()
    key = (args.komodo_api_key or _env("KOMODO_API_KEY")).strip()
    secret = (args.komodo_api_secret or secret_from_stdin or _env("KOMODO_API_SECRET")).strip()
    insecure = args.komodo_insecure or _env("KOMODO_INSECURE").lower() in ("1", "true", "yes")

    if not url and (key or secret):
        raise MigrationError("Komodo API key/secret were provided but --komodo-url / KOMODO_URL is missing.")
    if url and not (key and secret):
        print(f"\nKomodo URL configured ({url}) but API credentials are missing.")
        if not AUTO_YES:
            if not key:
                key = ask_text("Komodo API key (blank = skip Komodo integration): ")
            if key and not secret:
                secret = ask_secret("Komodo API secret (hidden): ").strip()
        if not (key and secret):
            if args.komodo_required:
                raise MigrationError("Komodo is required (--komodo-required) but the API key/secret are missing.")
            print("  Komodo integration disabled (missing credentials).")
            return None

    if not url or not (key and secret):
        return None

    client = KomodoClient(url, key, secret, insecure=insecure)
    try:
        servers = client.list_servers()
    except KomodoError as exc:
        if args.komodo_required:
            raise
        print(f"  Komodo unavailable, continuing without it: {exc}")
        return None
    return {"client": client, "servers": servers}


def _pick_server_match(matches, label, host):
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0]
    print(f"  Multiple Komodo servers match {label} host '{host}':")
    for i, s in enumerate(matches, 1):
        print(f"    {i}. {_server_name(s)} (id={_server_id(s)}, address={_server_address(s)})")
    if AUTO_YES:
        print(f"  Not guessing; pass --komodo-{'source' if label == 'source' else 'dest'}-server to choose.")
        return None
    while True:
        try:
            choice = input("  Select server number (or blank to skip): ").strip()
        except EOFError:
            return None
        if not choice:
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(matches):
            return matches[int(choice) - 1]


# ---- pre-flight helpers ------------------------------------------------------
_WILDCARD_IPS = ("", "0.0.0.0", "::", "*")


def _split_hostport(text):
    """'0.0.0.0:80' / '[::]:80' / '*:80' / ':::80' / '127.0.0.53%lo:53' -> (ip, port-text)."""
    text = (text or "").strip()
    if ":" not in text:
        return None
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host in ("", ":"):
        host = "::" if host == ":" else ""
    return host, port


def _port_range(text):
    text = (text or "").strip()
    if text.isdigit():
        return [int(text)]
    a, sep, b = text.partition("-")
    if sep and a.isdigit() and b.isdigit() and int(a) <= int(b):
        return list(range(int(a), int(b) + 1))
    return []


def published_ports(hc):
    """[(host_ip, host_port, proto)] the container publishes with a fixed host port."""
    out = []
    for cport, binds in (hc.get("PortBindings") or {}).items():
        proto = cport.partition("/")[2] or "tcp"
        for b in binds or []:
            b = b or {}
            for p in _port_range(b.get("HostPort") or ""):
                out.append(((b.get("HostIp") or "").strip("[]"), p, proto))
    return out


def ports_in_use(remote):
    """{(ip, port, proto): owner} on a host: docker-published ports and listening sockets (best effort)."""
    used = {}
    r = remote.docker("ps", "--format", "{{.Names}}\t{{.Ports}}", check=False)
    if r.rc == 0:
        for line in r.out.splitlines():
            name, _, ports = line.partition("\t")
            for spec in ports.split(","):
                left, arrow, right = spec.strip().partition("->")
                if not arrow:
                    continue
                hp = _split_hostport(left)
                if not hp:
                    continue
                proto = right.partition("/")[2] or "tcp"
                for p in _port_range(hp[1]):
                    used[(hp[0], p, proto)] = f"container '{name}'"
    for cmd, local_col in (("ss -Hltnu 2>/dev/null", 4), ("netstat -ltnu 2>/dev/null", 3)):
        rc, out, _ = remote.raw(cmd)
        if rc != 0 or not out:
            continue
        for line in out.splitlines():
            t = line.split()
            if len(t) <= local_col or not t[0].startswith(("tcp", "udp")):
                continue
            hp = _split_hostport(t[local_col])
            if hp and hp[1].isdigit():
                proto = "udp" if t[0].startswith("udp") else "tcp"
                used.setdefault((hp[0], int(hp[1]), proto), "a process on the host")
        break
    return used


def port_conflicts(wanted, used):
    out = []
    for ip, port, proto in wanted:
        for (uip, uport, uproto), owner in used.items():
            if uport == port and uproto == proto and (ip in _WILDCARD_IPS or uip in _WILDCARD_IPS or ip == uip):
                out.append(f"host port {ip + ':' if ip else ''}{port}/{proto} is already used on the destination by {owner}")
                break
    return out


def free_space(remote, path):
    """(available bytes, mount point) for the filesystem that holds `path` (or its nearest existing parent)."""
    q = shlex.quote(path)
    rc, out, _ = remote.raw(f'p={q}; while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done; '
                            f'df -Pk "$p" | tail -n 1')
    t = out.split()
    if rc == 0 and len(t) >= 6 and t[3].isdigit():
        return int(t[3]) * 1024, t[5]
    return None, None


# ---- per-container planning --------------------------------------------------
@dataclass
class ContainerPlan:
    name: str
    info: dict
    img: dict
    image_ref: str
    mounts: list
    nets: list
    create_args: list
    env_stdin: bytes
    was_running: bool
    image_on_dest: bool
    image_plan: str
    warnings: list = field(default_factory=list)
    blockers: list = field(default_factory=list)
    komodo_deployment: Optional[dict] = None


class Ctx:
    """State shared by every container of one run."""

    def __init__(self, args):
        self.args = args
        self.src = Remote("source")
        self.dst = Remote("destination")
        self.src_host = self.dst_host = ""
        self.stack_mode = False
        self.komodo = None
        self.komodo_src = self.komodo_dst = None
        self.komodo_stack = None
        self.deployments = None
        self.dest_ports = None
        self.dest_helper_ready = False
        self.src_cgroup_version = None
        self.first_mount = {}           # (kind, source) -> (container, MountPlan) seen first


def _find_deployment(ctx, cname, image_ref, warnings):
    if not (ctx.komodo and ctx.komodo.get("client")):
        return None
    try:
        if ctx.deployments is None:
            ctx.deployments = ctx.komodo["client"].list_deployments()
    except KomodoError as exc:
        msg = f"Komodo lookup failed: {exc}"
        if ctx.args.komodo_required:
            raise MigrationError(msg)
        warnings.append(msg + " (continuing without Komodo update)")
        return None
    src_id = _server_id(ctx.komodo_src) if ctx.komodo_src else ""
    matches = find_matching_deployments(ctx.deployments, src_id, cname, image_ref)
    if not matches and src_id:
        # fallback: no server filter in case deployment metadata is stale
        matches = find_matching_deployments(ctx.deployments, "", cname, image_ref)
    if len(matches) > 1:
        names = ", ".join(_deployment_name(d) for d in matches[:5])
        warnings.append(f"Multiple Komodo deployments matched this container; will not update Komodo ({names}).")
        return None
    if not matches:
        print(f"  Komodo: no matching deployment found for '{cname}' (continuing).")
        return None
    dep = matches[0]
    dep_server = _deployment_server_id(dep)
    if src_id and dep_server and dep_server != src_id:
        warnings.append(f"Komodo deployment '{_deployment_name(dep)}' is recorded on a different server "
                        f"({dep_server}) than the matched source server.")
    if ctx.komodo_dst and dep_server == _server_id(ctx.komodo_dst):
        warnings.append(f"Komodo deployment '{_deployment_name(dep)}' already points to the destination server.")
    if not _deployment_id(dep):
        warnings.append(f"Komodo deployment '{_deployment_name(dep)}' has no id in the API response; "
                        "it cannot be updated automatically.")
        return None
    return dep


def plan_container(ctx, name, other_names=()):
    src, dst, args = ctx.src, ctx.dst, ctx.args
    helper = args.helper_image
    step(f"Inspecting '{name}' on {ctx.src_host}")
    info = src.inspect(name, "container")
    if info is None:
        raise MigrationError(f"No container named '{name}' on {ctx.src_host}.")
    cname = info["Name"].lstrip("/")
    hc = info["HostConfig"]
    if hc.get("AutoRemove"):
        raise MigrationError(f"'{cname}' was started with --rm; stopping it would delete it and its data.")
    if (hc.get("NetworkMode") or "").startswith("container:"):
        raise MigrationError(f"'{cname}' shares another container's network namespace; migrate them together manually.")
    if dst.inspect(cname, "container") is not None:
        raise MigrationError(f"A container named '{cname}' already exists on {ctx.dst_host}.")

    warnings, blockers = [], []
    image_ref, img = resolve_image(src, info)
    dst_arch = dst.docker("version", "--format", "{{.Server.Arch}}", check=False).out
    if dst_arch and img.get("Architecture") and dst_arch != img["Architecture"]:
        warnings.append(f"Image architecture is {img['Architecture']} but the destination is {dst_arch}; it will probably not run.")
    labels = info["Config"].get("Labels") or {}
    if not ctx.stack_mode and COMPOSE_PROJECT_LABEL in labels:
        warnings.append(f"This container belongs to Docker Compose project '{labels[COMPOSE_PROJECT_LABEL]}'; "
                        "consider moving the whole project (stack mode) instead.")

    dep = None if ctx.stack_mode else _find_deployment(ctx, cname, image_ref, warnings)

    mounts = plan_mounts(src, info, warnings)
    # The same volume / host folder can be mounted at several paths, or shared by several
    # containers of a stack: inspect and copy it only once.
    for m in mounts:
        key = (m.kind, m.source)
        if key in ctx.first_mount:
            owner, first = ctx.first_mount[key]
            m.dup_of = f"{owner}:{first.target}" if owner != cname else first.target
        else:
            ctx.first_mount[key] = (cname, m)
    if any(m.copy and not m.dup_of for m in mounts):
        ensure_helper(src, helper)
        probe_mounts(src, [m for m in mounts if not m.dup_of], helper)

    allow_merge = getattr(args, "allow_merge_existing", False)
    for m in mounts:
        if m.dup_of:
            continue
        if m.kind == "bind" and m.copy:
            size = f", {human(m.size)}" if m.size is not None else ""
            default = not is_sensitive_path(m.source)
            warn = "" if default else "  (system-looking path - copying could overwrite files on the destination!)"
            if args.copy_all_binds:
                m.copy = True
            elif args.skip_sensitive_binds and not default:
                m.copy = False
            elif AUTO_YES:
                m.copy = default
                print(f"  bind mount {m.source}{size}: {'copy' if m.copy else 'skip'} (auto)")
            else:
                m.copy = ask_yes_no(f"Copy bind mount {m.source}{size}?{warn}", default)
            if not m.copy:
                m.note = "not copied (you declined) - make sure it exists on the destination"
        existing = ""
        if m.kind == "volume":
            m.dest_exists = dst.inspect(m.source, "volume") is not None
            if m.dest_exists and m.copy:
                existing = f"Volume '{m.source}' already exists on the destination"
        elif m.copy:
            if not ctx.dest_helper_ready:
                ensure_helper(dst, helper, fallback_from=src)
                ctx.dest_helper_ready = True
            state = dest_bind_state(dst, m, helper)
            if state in ("nonempty", "file"):
                m.dest_exists = True
                existing = f"Bind path {m.source} already exists on the destination" + (
                    " and is not empty" if state == "nonempty" else "")
            elif state == "unknown":
                warnings.append(f"Could not check whether {m.source} already exists on the destination.")
        if existing:
            if allow_merge:
                warnings.append(existing + "; data will be merged into it (--allow-merge-existing).")
            elif AUTO_YES:
                raise MigrationError(existing + ". Refusing to merge into it automatically; nothing was changed. "
                                     "Rerun with --allow-merge-existing if that is intended.")
            elif ask_yes_no(existing + ". Extract into it anyway (same-named files are overwritten)?"):
                warnings.append(existing + "; data will be merged into it.")
            else:
                raise MigrationError("Aborted: destination data already exists. Nothing was changed.")

    for m in mounts:
        if m.dup_of:
            first = ctx.first_mount[(m.kind, m.source)][1]
            m.size, m.is_file, m.dest_exists = first.size, first.is_file, first.dest_exists
            m.copy = False          # the first occurrence does the copy
            m.note = f"same data as {m.dup_of} - " + ("copied once" if first.copy else "not copied")

    # Other running containers using the same data would make the copy inconsistent.
    for m in mounts:
        if not m.copy:
            continue
        r = src.docker("ps", "--filter", f"volume={m.source}", "--format", "{{.Names}}", check=False)
        users = [n for n in r.out.split() if n != cname and n not in other_names]
        if users:
            warnings.append(f"{m.kind} {m.source} is also used by running container(s) {', '.join(users)} on the "
                            "source; they keep writing to it during the copy.")

    nets = plan_networks(info)
    for n in nets:
        n["exists"] = n["name"] in ("bridge", "host", "none") or dst.inspect(n["name"], "network") is not None
        if n["exists"] and (n["ipv4"] or n["ipv6"]) and n["name"] not in ("bridge", "host", "none"):
            dn = dst.inspect(n["name"], "network") or {}
            subnets = []
            for c in (dn.get("IPAM") or {}).get("Config") or []:
                try:
                    subnets.append(ipaddress.ip_network(c.get("Subnet") or "", strict=False))
                except ValueError:
                    pass
            for ip in (n["ipv4"], n["ipv6"]):
                try:
                    addr = ipaddress.ip_address(ip) if ip else None
                except ValueError:
                    addr = None
                fam = [sn for sn in subnets if addr is not None and sn.version == addr.version]
                if addr is not None and fam and not any(addr in sn for sn in fam):
                    blockers.append(f"static IP {ip} is outside the subnet(s) of the existing destination network "
                                    f"'{n['name']}' ({', '.join(map(str, fam))})")
            for c in (dn.get("Containers") or {}).values():
                taken = {(c.get("IPv4Address") or "").split("/")[0], (c.get("IPv6Address") or "").split("/")[0]}
                for ip in (n["ipv4"], n["ipv6"]):
                    if ip and ip in taken:
                        blockers.append(f"static IP {ip} on network '{n['name']}' is already used on the "
                                        f"destination by '{c.get('Name')}'")

    if ctx.src_cgroup_version is None:
        ctx.src_cgroup_version = src.docker("info", "--format", "{{.CgroupVersion}}", check=False).out
    create_args, env_stdin, notes = build_create(info, img, image_ref, mounts, nets,
                                                 strip_compose_labels=not ctx.stack_mode,
                                                 src_cgroup_version=ctx.src_cgroup_version)
    warnings += notes

    dst_img = dst.inspect(image_ref, "image")
    image_on_dest = bool(dst_img and dst_img["Id"] == img["Id"])
    if image_on_dest:
        image_plan = "already present on the destination"
    elif args.pull:
        image_plan = "pulled on the destination (streamed from the source if the pull fails)"
    else:
        image_plan = "streamed from the source" + (" (gzip)" if args.compress else "")
        if dst_img:
            warnings.append(f"The destination has a different image tagged {image_ref}; that tag will move to the copied image.")

    if ctx.dest_ports is None:
        ctx.dest_ports = ports_in_use(dst)
    blockers += port_conflicts(published_ports(hc), ctx.dest_ports)

    return ContainerPlan(
        name=cname, info=info, img=img, image_ref=image_ref, mounts=mounts, nets=nets,
        create_args=create_args, env_stdin=env_stdin, was_running=bool(info["State"]["Running"]),
        image_on_dest=image_on_dest, image_plan=image_plan, warnings=warnings, blockers=blockers,
        komodo_deployment=dep)


def order_by_dependencies(plans):
    """Compose stacks: order so that dependencies come first (start order); stop in reverse."""
    by_service = {}
    for p in plans:
        svc = (p.info["Config"].get("Labels") or {}).get("com.docker.compose.service")
        if svc:
            by_service.setdefault(svc, []).append(p)
    deps = {}
    for p in plans:
        raw = (p.info["Config"].get("Labels") or {}).get("com.docker.compose.depends_on") or ""
        names = {d.split(":", 1)[0].strip() for d in raw.split(",") if d.strip()}
        deps[p.name] = [q for svc in names for q in by_service.get(svc, []) if q is not p]
    ordered, state = [], {}

    def visit(p):
        if state.get(p.name) == 2:
            return
        if state.get(p.name) == 1:          # cycle: keep going, order is best effort
            return
        state[p.name] = 1
        for q in deps.get(p.name, []):
            visit(q)
        state[p.name] = 2
        ordered.append(p)

    for p in plans:
        visit(p)
    return ordered


def check_disk_space(ctx, plans):
    """Compare what will be written on the destination with free space there."""
    dst = ctx.dst
    needs = {}                     # path -> bytes
    root = dst.docker("info", "--format", "{{.DockerRootDir}}", check=False).out or "/var/lib/docker"
    seen_img, seen_mounts = set(), set()
    for p in plans:
        if not p.image_on_dest and p.img["Id"] not in seen_img:
            seen_img.add(p.img["Id"])
            needs[root] = needs.get(root, 0) + int(p.img.get("Size") or 0)
        for m in p.mounts:
            if not m.copy or not m.size or (m.kind, m.source) in seen_mounts:
                continue
            seen_mounts.add((m.kind, m.source))
            path = root if m.kind == "volume" else m.source
            needs[path] = needs.get(path, 0) + m.size
    per_fs = {}
    for path, size in needs.items():
        avail, mnt = free_space(dst, path)
        if avail is None:
            continue
        need, _ = per_fs.get(mnt, (0, avail))
        per_fs[mnt] = (need + size, avail)
    problems = []
    for mnt, (need, avail) in sorted(per_fs.items()):
        if need * 1.05 > avail:
            problems.append(f"destination filesystem {mnt} has {human(avail)} free but about {human(need)} "
                            "will be written there")
    return problems


def print_plan(ctx, plans, global_blockers):
    args = ctx.args
    step("Plan")
    if ctx.stack_mode:
        print(f"  Stack     : {ctx.stack_project}  ({len(plans)} container(s))  {ctx.src_host} -> {ctx.dst_host}")
    if ctx.komodo:
        src_label = f"{_server_name(ctx.komodo_src)} ({_server_id(ctx.komodo_src)})" if ctx.komodo_src else f"unmatched ({ctx.src_host})"
        dst_label = f"{_server_name(ctx.komodo_dst)} ({_server_id(ctx.komodo_dst)})" if ctx.komodo_dst else f"unmatched ({ctx.dst_host})"
        print(f"  Komodo    : source={src_label}  dest={dst_label}")
        target = ctx.komodo_stack if ctx.stack_mode else (plans[0].komodo_deployment if plans else None)
        if target:
            kind = "stack" if ctx.stack_mode else "deployment"
            tid = _stack_id(target) if ctx.stack_mode else _deployment_id(target)
            sid = _stack_server_id(target) if ctx.stack_mode else _deployment_server_id(target)
            name = _stack_name(target) if ctx.stack_mode else _deployment_name(target)
            print(f"  Komodo {kind}: {name} ({tid}) server_id={sid or '-'}")
            if args.no_komodo_update:
                print("              Komodo update disabled (--no-komodo-update)")
            elif not ctx.komodo_dst:
                print("              destination server not matched in Komodo; no automatic update")
            else:
                print(f"              can be pointed at {_server_id(ctx.komodo_dst)} after the move (asked separately;")
                print(f"              Komodo then REMOVES the {kind} from the source server)")
    for p in plans:
        print(f"\n  Container : {p.name} ({'running' if p.was_running else 'stopped'})  {ctx.src_host} -> {ctx.dst_host}")
        print(f"  Image     : {p.image_ref[:60]} ({human(p.img.get('Size', 0))}) - {p.image_plan}")
        if p.mounts:
            print("  Data      :")
            for m in p.mounts:
                size = human(m.size) if m.size is not None else "?"
                what = f"({m.note})" if m.dup_of else ("COPY" if m.copy else f"skip ({m.note})")
                extra = " [exists on destination: will be merged into]" if m.dest_exists and m.copy else ""
                print(f"    {m.kind:6} {m.source[:45]:45} -> {m.target:25} {size:>10}  {what}{extra}")
        else:
            print("  Data      : none")
        for n in p.nets:
            if not n["exists"]:
                print(f"  Network   : '{n['name']}' will be created on the destination")
        print(f"  Create cmd: docker {' '.join(shlex.quote(x) for x in p.create_args)}")
        for w in p.warnings:
            print(f"  ! {w}")
        for b in p.blockers:
            print(f"  !! PRE-FLIGHT: {b}")
    for b in global_blockers:
        print(f"  !! PRE-FLIGHT: {b}")
    n = len(plans)
    print(f"\n  The container{'s' if n > 1 else ''} will be STOPPED on the source for the duration of the transfer.")
    print("  The source container(s) are left in place (stopped) afterwards.")


# ---- execution ---------------------------------------------------------------
def execute_plans(ctx, plans):
    """Stop, copy, create, start. Returns 0 on success, 1 on failure, 2 if a
    container was created but is not running on the destination."""
    src, dst, args = ctx.src, ctx.dst, ctx.args
    helper = args.helper_image
    created, stopped = [], []

    step("Preparing destination")
    if any(m.copy for p in plans for m in p.mounts) and not ctx.dest_helper_ready:
        ensure_helper(dst, helper, fallback_from=src)
        ctx.dest_helper_ready = True
    made = set()
    for p in plans:
        for n in p.nets:
            if not n["exists"] and n["name"] not in made:
                ensure_network(src, dst, n)
                made.add(n["name"])
                created.append(f"network {n['name']}")
                print(f"  created network {n['name']}")

    not_running = []
    try:
        step("Stopping on " + ctx.src_host)
        for p in reversed(plans):
            if p.was_running:
                src.docker("stop", p.name)
                stopped.append(p.name)
                print(f"  stopped {p.name}")
            else:
                print(f"  {p.name} was already stopped")

        copied = set()
        for p in plans:
            if p.image_on_dest or p.img["Id"] in copied:
                continue
            copied.add(p.img["Id"])
            step(f"Copying image {p.image_ref[:60]}")
            pulled = args.pull and dst.docker("pull", p.image_ref, check=False).rc == 0
            if pulled:
                pulled_img = dst.inspect(p.image_ref, "image") or {}
                if pulled_img.get("Id") != p.img["Id"]:
                    print("  pulled image differs from the source's; streaming the exact image instead")
                    pulled = False
            if not pulled:
                transfer_image(src, dst, p.image_ref, p.img.get("Size"), args.compress)

        done = set()
        for p in plans:
            for m in p.mounts:
                if m.dup_of or (m.kind, m.source) in done:    # duplicates are handled by the first mount
                    continue
                done.add((m.kind, m.source))
                if m.kind == "volume" and not m.dest_exists:
                    ensure_volume(dst, m)
                    created.append(f"volume {m.source}")
                if m.copy:
                    step(f"Copying {m.kind} {m.source}")
                    copy_mount(src, dst, m, helper, args.compress)

        for p in plans:
            step(f"Creating '{p.name}' on {ctx.dst_host}")
            dst.docker(*p.create_args, stdin=p.env_stdin)
            created.append(f"container {p.name}")
            for n in p.nets:
                if not n["primary"]:
                    cmd = ["network", "connect"]
                    if n["name"] != "bridge":
                        for alias in n["aliases"]:
                            cmd += ["--alias", alias]
                        if n["ipv4"]:
                            cmd += ["--ip", n["ipv4"]]
                        if n["ipv6"]:
                            cmd += ["--ip6", n["ipv6"]]
                    dst.docker(*cmd, n["name"], p.name)
            print("  created")

        to_start = [p for p in plans if p.was_running]
        if to_start:
            step(f"Starting on {ctx.dst_host}")
            for p in to_start:
                dst.docker("start", p.name)
                print(f"  started {p.name}")
            time.sleep(3)
            for p in to_start:
                state = (dst.inspect(p.name, "container") or {}).get("State", {})
                print(f"  {p.name}: {state.get('Status', 'unknown')}")
                logs = dst.docker("logs", "--tail", "10", p.name, check=False)
                tail = (logs.out + "\n" + logs.err).strip()
                if tail:
                    print("  last log lines:\n    " + tail.replace("\n", "\n    "))
                if not state.get("Running"):
                    not_running.append(p.name)
        for p in plans:
            if not p.was_running:
                print(f"\n  '{p.name}' was stopped on the source, so it was created but not started on the destination.")
    except (Exception, KeyboardInterrupt) as exc:
        print(f"\n!! Migration failed: {exc}", file=sys.stderr, flush=True)
        if created:
            print("   Left on the destination (remove if you retry): " + ", ".join(created), flush=True)
        _offer_source_restart(ctx, stopped)
        return 1

    if not_running:
        print(f"\n!! Not running on the destination: {', '.join(not_running)} - check the logs above.", flush=True)
        if stopped and ask_yes_no(f"Stop the destination copies and restart {', '.join(stopped)} on the source "
                                  f"({ctx.src_host})?", default=True):
            for p in plans:
                dst.docker("update", "--restart=no", p.name, check=False)
                dst.docker("stop", p.name, check=False)
            print("   destination container(s) stopped and left in place (restart policy set to 'no').")
            _offer_source_restart(ctx, stopped, ask=False)
        else:
            print(f"   The source container(s) are still stopped on {ctx.src_host}.")
        return 2
    return 0


def _offer_source_restart(ctx, stopped, ask=True):
    if not stopped:
        return
    names = ", ".join(stopped)
    if ask and not ask_yes_no(f"Restart {names} on the source ({ctx.src_host}) now?", default=True):
        return
    for name in reversed(stopped):            # start in the original order
        try:
            ctx.src.docker("start", name)
            print(f"   restarted {name} on the source.")
        except MigrationError as exc:
            print(f"   could not restart {name}: {exc}", file=sys.stderr)


def komodo_finalize(ctx, plans):
    """Optionally point the Komodo Deployment / Stack at the destination server."""
    args = ctx.args
    if not (ctx.komodo and ctx.komodo.get("client")):
        return 0
    kind = "stack" if ctx.stack_mode else "deployment"
    target = ctx.komodo_stack if ctx.stack_mode else (plans[0].komodo_deployment if plans else None)
    if not target:
        print(f"\nKomodo: no matching {kind} was identified, so no Komodo record was updated.")
        return 0
    name = _stack_name(target) if ctx.stack_mode else _deployment_name(target)
    tid = _stack_id(target) if ctx.stack_mode else _deployment_id(target)
    current = _stack_server_id(target) if ctx.stack_mode else _deployment_server_id(target)
    if not ctx.komodo_dst:
        print(f"\nKomodo: destination server was not matched, so {kind} '{name}' was not updated.")
        return 0
    dst_id = _server_id(ctx.komodo_dst)
    if current == dst_id:
        print(f"\nKomodo: {kind} '{name}' already points to the destination server ({dst_id}); no update needed.")
        return 0
    if args.no_komodo_update:
        print(f"\nKomodo: update disabled (--no-komodo-update). {kind.capitalize()} '{name}' still points to "
              f"{current or '-'}; change its server in Komodo once you are happy with the move.")
        return 0

    step("Updating Komodo")
    containers = ", ".join(p.name for p in plans)
    print(f"  Komodo removes a {kind} from its old server when its server changes: it will delete the")
    print(f"  stopped source container(s) {containers} on {ctx.src_host}, i.e. your easy rollback.")
    print("  Only do this once you are happy with the destination.")
    if not ask_yes_no(f"  Point Komodo {kind} '{name}' at {_server_name(ctx.komodo_dst)} ({dst_id}) now?",
                      default=False, auto=bool(args.komodo_update)):
        print(f"  Komodo not updated. Once you are happy with the move, change the {kind}'s server to "
              f"{_server_name(ctx.komodo_dst)} in Komodo.")
        return 0
    try:
        if ctx.stack_mode:
            ctx.komodo["client"].update_stack(tid, {"server_id": dst_id})
        else:
            ctx.komodo["client"].update_deployment(tid, {"server_id": dst_id})
        print(f"  updated {kind} '{name}' ({tid}) server_id: {current or '-'} -> {dst_id}")
    except KomodoError as exc:
        print(f"  WARNING: migrated, but the Komodo update failed: {exc}", file=sys.stderr)
        print(f"  Update the {kind}'s server in Komodo manually.", file=sys.stderr)
        return 2
    return 0


def _match_servers(ctx, src_host, dst_host):
    args, komodo = ctx.args, ctx.komodo
    step("Komodo validation")
    src_pref_id = args.komodo_source_server
    dst_pref_id = args.komodo_dest_server
    src_pref_name = os.environ.get("MIGRATE_SOURCE_SERVER_NAME")
    dst_pref_name = os.environ.get("MIGRATE_DEST_SERVER_NAME")
    src_matches = match_komodo_server(komodo["servers"], src_host, preferred_id=src_pref_id, preferred_name=src_pref_name)
    dst_matches = match_komodo_server(komodo["servers"], dst_host, preferred_id=dst_pref_id, preferred_name=dst_pref_name)
    # Fallback: fetch the selected server directly by ID/name.
    for pref_id, pref_name, matches in ((src_pref_id, src_pref_name, src_matches),
                                        (dst_pref_id, dst_pref_name, dst_matches)):
        if not matches and (pref_id or pref_name):
            try:
                direct = komodo["client"].get_server(pref_id or pref_name)
                if isinstance(direct, dict):
                    matches.append(direct)
            except KomodoError:
                pass
    ctx.komodo_src = _pick_server_match(src_matches, "source", src_host)
    ctx.komodo_dst = _pick_server_match(dst_matches, "destination", dst_host)
    for label, s, host in (("source", ctx.komodo_src, src_host), ("destination", ctx.komodo_dst, dst_host)):
        if s:
            print(f"  {label} server: {_server_name(s)} ({_server_id(s)})")
        else:
            print(f"  {label} server: no Komodo match for '{host}'")
    if args.komodo_required and (not ctx.komodo_src or not ctx.komodo_dst):
        raise MigrationError("Komodo could not match both source and destination servers.")
    if ctx.komodo_src and ctx.komodo_dst and _server_id(ctx.komodo_src) == _server_id(ctx.komodo_dst):
        raise MigrationError("Source and destination match the same Komodo server.")


def migrate(args):
    global AUTO_YES, ACCEPT_NEW_HOST_KEYS, IDLE_TIMEOUT
    AUTO_YES = bool(args.yes)
    ACCEPT_NEW_HOST_KEYS = bool(args.accept_new_host_keys)
    IDLE_TIMEOUT = max(30, int(args.idle_timeout or DEFAULT_IDLE_TIMEOUT))
    if paramiko is None:
        raise MigrationError("This script needs the 'paramiko' package: pip install paramiko")
    secrets = read_stdin_secrets() if args.secrets_stdin else {}

    ctx = Ctx(args)
    ctx.stack_mode = args.move_type == "stack"
    print("Docker " + ("stack" if ctx.stack_mode else "container") + " migration\n")
    s_hint, src_host, src_port = parse_host(args.source_host or prompt_nonempty("Source Docker host: ", "source host"))
    if ctx.stack_mode:
        stack_name = (args.stack_name or args.container or
                      prompt_nonempty("Stack / Compose project name: ", "stack name (--stack-name)")).strip()
        name = None
    else:
        name = (args.container or prompt_nonempty("Container name: ", "container name")).strip()
    dst_raw = args.dest_host or prompt_nonempty("Destination Docker host: ", "destination host (--dest-host)")
    d_hint, dst_host, dst_port = parse_host(dst_raw)
    ctx.src_host, ctx.dst_host = src_host, dst_host
    src_server_name = os.environ.get("MIGRATE_SOURCE_SERVER_NAME", "").strip()
    dst_server_name = os.environ.get("MIGRATE_DEST_SERVER_NAME", "").strip()
    if src_server_name or dst_server_name:
        print(f"Selected servers: {src_server_name or src_host} -> {dst_server_name or dst_host}")
    if (src_host, src_port) == (dst_host, dst_port):
        raise MigrationError("Source and destination are the same host.")

    if not args.no_komodo:
        try:
            ctx.komodo = setup_komodo(args, secrets.get("komodo_api_secret", ""))
        except KomodoError as exc:
            if args.komodo_required:
                raise
            print(f"\nKomodo integration disabled: {exc}")
            ctx.komodo = None
        if ctx.komodo:
            _match_servers(ctx, src_host, dst_host)

    ctx.stack_project = None
    if ctx.stack_mode:
        ctx.stack_project = stack_name
        if ctx.komodo:
            try:
                stacks = ctx.komodo["client"].list_stacks()
                src_id = _server_id(ctx.komodo_src) if ctx.komodo_src else ""
                hits = find_matching_stacks(stacks, src_id, args.komodo_stack_id or "", stack_name)
                if len(hits) == 1:
                    ctx.komodo_stack = hits[0]
                    ctx.stack_project = _stack_project_name(hits[0]) or stack_name
                    print(f"  Komodo stack: {_stack_name(hits[0])} ({_stack_id(hits[0])}), "
                          f"compose project '{ctx.stack_project}'")
                elif len(hits) > 1:
                    print(f"  Komodo: several stacks match '{stack_name}'; Komodo will not be updated.")
                else:
                    print(f"  Komodo: no stack named '{stack_name}' found; using it as the compose project name.")
            except KomodoError as exc:
                if args.komodo_required:
                    raise MigrationError(f"Komodo stack lookup failed: {exc}")
                print(f"  Komodo stack lookup failed ({exc}); continuing without Komodo update.")

    # ---- credentials ------------------------------------------------------
    print("\nCredentials are used for this run only: held in memory, never written to disk.")
    local_user = getpass.getuser()
    s_user = args.source_user or s_hint or ask_text(f"SSH username for source {src_host} [{local_user}]: ", local_user)
    s_pw = secrets.get("source_password") or ask_secret(f"SSH password for {s_user}@{src_host} (blank = use key/agent): ")
    s_sudo = secrets.get("source_sudo_password", "")
    dest_given = bool(d_hint or args.dest_user or secrets.get("dest_password") or secrets.get("dest_sudo_password"))
    if args.same_credentials or (not dest_given and not AUTO_YES and
                                 ask_yes_no("Use the same username and password for the destination?")):
        d_user, d_pw = (d_hint or args.dest_user or s_user), s_pw
        d_sudo = secrets.get("dest_sudo_password") or s_sudo
    else:
        d_user = args.dest_user or d_hint or ask_text(f"SSH username for destination {dst_host} [{local_user}]: ", local_user)
        d_pw = secrets.get("dest_password") or ask_secret(f"SSH password for {d_user}@{dst_host} (blank = use key/agent): ")
        d_sudo = secrets.get("dest_sudo_password", "")
    secrets.clear()

    src, dst = ctx.src, ctx.dst
    src._sudo_password, dst._sudo_password = s_sudo or None, d_sudo or None
    try:
        step("Connecting")
        print(f"  source SSH: {s_user}@{src_host}:{src_port}")
        print(f"  destination SSH: {d_user}@{dst_host}:{dst_port}")
        src.connect(src_host, src_port, s_user, s_pw)
        dst.connect(dst_host, dst_port, d_user, d_pw)
        s_pw = d_pw = None
        src.detect_docker()
        dst.detect_docker()
        print(f"  connected to {src_host} and {dst_host}")

        if ctx.stack_mode:
            r = src.docker("ps", "-a", "--filter", f"label={COMPOSE_PROJECT_LABEL}={ctx.stack_project}",
                           "--format", "{{.Names}}")
            names = sorted(r.out.split())
            if not names:
                raise MigrationError(f"No containers of compose project '{ctx.stack_project}' found on {src_host}.")
            print(f"  stack '{ctx.stack_project}': {', '.join(names)}")
        else:
            names = [name]

        plans = [plan_container(ctx, n, other_names=names) for n in names]
        if ctx.stack_mode:
            plans = order_by_dependencies(plans)
        global_blockers = check_disk_space(ctx, plans)
        print_plan(ctx, plans, global_blockers)
        blockers = global_blockers + [b for p in plans for b in p.blockers]
        if args.dry_run:
            if blockers:
                print(f"\nDry run - {len(blockers)} pre-flight problem(s) found (see '!!' lines above).")
            print("\nDry run - nothing was changed (apart from fetching the helper image, if it was missing).")
            return 0
        if blockers:
            if args.ignore_preflight:
                print("\n  Pre-flight problems found; continuing anyway (--ignore-preflight).")
            elif AUTO_YES:
                raise MigrationError("Pre-flight checks failed (see the '!! PRE-FLIGHT' lines above); nothing was "
                                     "changed. Fix them, or rerun with --ignore-preflight.")
            elif not ask_yes_no("\nPre-flight problems were found (see '!!' above). Continue anyway?", default=False):
                print("Aborted - nothing was changed.")
                return 1
        if not ask_yes_no("\nProceed?", default=False, auto=True):
            print("Aborted - nothing was changed.")
            return 1

        rc = execute_plans(ctx, plans)
        if rc != 0:
            return rc

        step("Done")
        for p in plans:
            print(f"  '{p.name}' is now on {dst_host}.")
        print(f"  The original(s) on {src_host} are stopped but not deleted. Once you are happy:")
        print(f"      docker rm {' '.join(p.name for p in plans)}   # (and remove volumes you no longer need)")
        for p in plans:
            if ((p.info["HostConfig"].get("RestartPolicy") or {}).get("Name") == "always" and ask_yes_no(
                    f"\nSource container '{p.name}' has restart policy 'always' and would start again when Docker "
                    "restarts there. Set it to 'no'?", default=True)):
                src.docker("update", "--restart=no", p.name, check=False)
        return komodo_finalize(ctx, plans)
    finally:
        src.close()
        dst.close()


WEB_HTML = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="mover-token" content="__MOVER_TOKEN__" />
  <title>Docker Container Mover</title>
  <style>
    :root {
      --bg: #0b1020; --bg2:#121a2b; --panel:#151d30; --panel2:#1a2440; --border:#2a3557;
      --text:#e7ecf5; --muted:#9aa7c2; --accent:#6ea8ff; --accent2:#4f8df0;
      --ok:#4cc38a; --warn:#f0c36a; --err:#ff7b8a; --shadow:rgba(0,0,0,.35);
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
      --sans: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body { margin:0; color:var(--text); font-family:var(--sans); min-height:100vh;
      background: radial-gradient(1200px 600px at 10% -10%, #1a2a52 0%, transparent 60%),
                  radial-gradient(900px 500px at 100% 0%, #1f3a2f 0%, transparent 55%),
                  linear-gradient(180deg, var(--bg), #090d18 100%); }
    .wrap { max-width: 1360px; margin: 0 auto; padding: 28px 20px 40px; }
    header { display:flex; align-items:flex-end; justify-content:space-between; gap:16px; margin-bottom: 20px; }
    h1 { margin:0; font-size: 28px; letter-spacing: .2px; }
    .sub { color: var(--muted); margin-top: 6px; font-size: 14px; line-height: 1.45; }
    .badge { display:inline-flex; align-items:center; gap:8px; padding:8px 12px; border:1px solid var(--border); background: rgba(21,29,48,.7); border-radius: 999px; color: var(--muted); font-size: 13px; }
    .dot { width:8px; height:8px; border-radius:50%; background: #7f8aa3; box-shadow: 0 0 0 3px rgba(127,138,163,.12); }
    .dot.running { background: var(--warn); box-shadow: 0 0 0 3px rgba(240,195,106,.15); }
    .dot.ok { background: var(--ok); box-shadow: 0 0 0 3px rgba(76,195,138,.15); }
    .dot.err { background: var(--err); box-shadow: 0 0 0 3px rgba(255,123,138,.15); }
    .grid { display:grid; grid-template-columns: minmax(0, 1.05fr) minmax(0, .95fr); gap: 18px; align-items:start; }
    .grid > .card:last-child { position: sticky; top: 16px; }
    @media (max-width: 1000px) { .grid > .card:last-child { position: static; } }
    @media (max-width: 1000px) { .grid { grid-template-columns: 1fr; } header { align-items:flex-start; flex-direction:column; } }
    .card { background: linear-gradient(180deg, rgba(26,36,64,.92), rgba(18,26,43,.92)); border:1px solid var(--border); border-radius: 14px; box-shadow: 0 10px 30px var(--shadow); overflow:hidden; }
    .card h2 { margin:0; font-size: 15px; font-weight: 650; letter-spacing: .2px; }
    .card-h { padding: 14px 16px; border-bottom: 1px solid var(--border); display:flex; align-items:center; justify-content:space-between; gap:12px; background: rgba(255,255,255,.02); }
    .card-b { padding: 16px; }
    .section-title { margin: 14px 0 10px; color: #c9d6ef; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: .9px; }
    .section-title:first-child { margin-top: 0; }
    .fields { display:grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .fields.three { grid-template-columns: 1fr 1fr 1fr; }
    @media (max-width: 700px) { .fields, .fields.three { grid-template-columns: 1fr; } }
    label { display:block; font-size: 13px; color: #cfdaee; margin-bottom: 6px; }
    .hint { color: var(--muted); font-size: 12px; margin-top: 5px; line-height: 1.4; }
    input[type="text"], input[type="password"], input[type="number"], select {
      width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid #34456f;
      background: #0f1627; color: var(--text); outline: none; font-size: 14px;
      transition: border-color .15s, box-shadow .15s;
    }
    input:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(110,168,255,.12); }
    input::placeholder { color: #70809f; }
    select:disabled, input:disabled { opacity: .65; cursor: not-allowed; }
    .row { display:flex; flex-wrap:wrap; gap: 10px 16px; align-items:center; }
    .check { display:flex; gap:10px; align-items:flex-start; color: #d7e2f7; font-size: 13px; margin:0; cursor:pointer; line-height:1.35; }
    .check input { flex:0 0 auto; width:16px; height:16px; margin:1px 0 0; }
    .check span { flex:1 1 auto; min-width:0; }
    .checks { display:grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px 20px; margin-top: 14px; }
    .checks .wide { grid-column: 1 / -1; }
    @media (max-width: 700px) { .checks { grid-template-columns: 1fr; } }
    .inline-actions { display:flex; align-items:center; gap:12px; flex-wrap:wrap; margin-top: 14px; }
    .colhead { margin-bottom: 8px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
    @media (max-width: 700px) { .fields.pair { grid-template-columns: 1fr 1fr; } }
    .colhead > div { color: var(--accent); font-size: 12px; font-weight: 700; letter-spacing: .4px; }
    .fields + .hint { margin-top: 8px; }
    input:disabled { opacity: .45; }
    .check input { accent-color: var(--accent); }
    .check span small { display:block; color: var(--muted); font-weight: normal; margin-top:2px; line-height:1.35; }
    .actions { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--border); }
    button {
      appearance:none; border:1px solid #3a5f9e; background: linear-gradient(180deg, #3f79d8, #2f67c4);
      color: white; padding: 10px 16px; border-radius: 10px; font-size: 14px; font-weight: 650; cursor:pointer;
      box-shadow: 0 6px 16px rgba(47,103,196,.25);
    }
    button:hover { filter: brightness(1.06); }
    button:disabled { opacity: .55; cursor: not-allowed; filter: saturate(.4); }
    button.secondary { background: #1a243d; border-color: #3a4768; color: #dbe6fb; box-shadow:none; }
    .status { color: var(--muted); font-size: 13px; min-height: 1.2em; }
    .status.ok { color: var(--ok); }
    .status.err { color: var(--err); }
    .log { margin:0; padding: 14px 16px; height: calc(100vh - 150px); min-height: 420px; overflow:auto; background: #0a101d;
      color: #d7e1f4; font-family: var(--mono); font-size: 12.5px; line-height: 1.55; white-space: pre-wrap; word-break: break-word; }
    .log .dim { color: #8d9ab5; }
    .log .errline { color: #ff9aa6; }
    .log .okline { color: #7ddcae; }
    .log .warnline { color: #ffd88a; }
    .pill { font-size: 11px; padding: 4px 8px; border-radius: 999px; border:1px solid var(--border); color: var(--muted); background:#11192b; }
    .note { margin-top: 12px; padding: 10px 12px; border-radius: 10px; background: rgba(110,168,255,.08); border: 1px solid rgba(110,168,255,.2); color: #cfe0ff; font-size: 12px; line-height: 1.5; }
    .footer-note { margin-top: 14px; color: var(--muted); font-size: 12px; line-height: 1.5; }
    code { font-family: var(--mono); font-size: 0.95em; }
    .split { display:grid; grid-template-columns: 1fr auto; gap:10px; align-items:end; }
    @media (max-width:700px){ .split{ grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Docker Container Mover</h1>
        <div class="sub">Connect to Komodo, pick source/destination from live inventory, then migrate the container over SSH and update Komodo.</div>
      </div>
      <div class="badge"><span id="statusDot" class="dot"></span><span id="statusText">Idle</span></div>
    </header>

    <div class="grid">
      <div class="card">
        <div class="card-h">
          <h2>Migration settings</h2>
          <span class="pill">Komodo-driven</span>
        </div>
        <div class="card-b">
          <form id="migForm">
            <div class="section-title">1. Komodo connection</div>
            <div class="fields three">
              <div>
                <label for="komodoUrl">Komodo URL</label>
                <input id="komodoUrl" type="text" placeholder="https://komodo.example.com" />
              </div>
              <div>
                <label for="komodoApiKey">API key</label>
                <input id="komodoApiKey" type="password" placeholder="X-Api-Key" />
              </div>
              <div>
                <label for="komodoApiSecret">API secret</label>
                <input id="komodoApiSecret" type="password" placeholder="X-Api-Secret" />
              </div>
            </div>
            <div class="checks">
              <label class="check"><input id="komodoInsecure" type="checkbox" /><span>Skip Komodo TLS verification<small>Only for self-signed certificates.</small></span></label>
              <label class="check"><input id="komodoRequired" type="checkbox" checked /><span>Require Komodo match<small>Stop if either server isn't found in Komodo.</small></span></label>
            </div>
            <div class="inline-actions">
              <button id="loadBtn" type="button" class="secondary">Load servers &amp; containers</button>
              <span id="loadStatus" class="status"></span>
            </div>

            <div class="section-title">2. What to move</div>
            <div class="fields">
              <div>
                <label for="moveType">Move</label>
                <select id="moveType">
                  <option value="container">Single container</option>
                  <option value="stack">Stack (all containers in the stack)</option>
                </select>
              </div>
              <div id="containerField">
                <label for="containerSelect">Container on source server</label>
                <select id="containerSelect" disabled><option value="">Select a source server first</option></select>
                <div class="hint" id="containerHint">Containers are loaded from Komodo.</div>
              </div>
              <div id="stackField" style="display:none;">
                <label for="stackSelect">Stack on source server</label>
                <select id="stackSelect" disabled><option value="">Select a source server first</option></select>
                <div class="hint" id="stackHint">Stacks are loaded from Komodo.</div>
              </div>
            </div>

            <div class="section-title">3. Source and destination</div>
            <div class="fields pair colhead"><div>Source</div><div>Destination</div></div>
            <div class="fields pair">
              <div>
                <label for="sourceServer">Server (from Komodo)</label>
                <select id="sourceServer" disabled><option value="">Connect to Komodo first</option></select>
              </div>
              <div>
                <label for="destServer">Server (from Komodo)</label>
                <select id="destServer" disabled><option value="">Connect to Komodo first</option></select>
              </div>
              <div>
                <label for="sourceHost">SSH host</label>
                <input id="sourceHost" type="text" placeholder="host or user@host[:port]" />
              </div>
              <div>
                <label for="destHost">SSH host</label>
                <input id="destHost" type="text" placeholder="host or user@host[:port]" />
              </div>
            </div>
            <div class="hint">SSH hosts are filled in from Komodo; edit them if SSH uses a different address.</div>

            <div class="section-title">4. SSH credentials</div>
            <div class="fields pair colhead"><div>Source</div><div>Destination</div></div>
            <div class="fields pair">
              <div>
                <label for="sourceUser">Username</label>
                <input id="sourceUser" type="text" placeholder="blank = your local username" />
              </div>
              <div>
                <label for="destUser">Username</label>
                <input id="destUser" type="text" placeholder="blank = your local username" />
              </div>
              <div>
                <label for="sourcePassword">SSH password</label>
                <input id="sourcePassword" type="password" placeholder="blank = use SSH key/agent" />
              </div>
              <div>
                <label for="destPassword">SSH password</label>
                <input id="destPassword" type="password" placeholder="blank = use SSH key/agent" />
              </div>
              <div>
                <label for="sourceSudoPassword">sudo password (optional)</label>
                <input id="sourceSudoPassword" type="password" placeholder="blank = same as SSH password" />
              </div>
              <div>
                <label for="destSudoPassword">sudo password (optional)</label>
                <input id="destSudoPassword" type="password" placeholder="blank = same as SSH password" />
              </div>
            </div>
            <div class="checks">
              <label class="check"><input id="sameCredentials" type="checkbox" /><span>Use the source credentials for the destination<small>The destination fields are then ignored.</small></span></label>
              <label class="check"><input id="acceptNewHostKeys" type="checkbox" /><span>Trust unknown SSH host keys<small>Off: hosts must already be in known_hosts. Fingerprints are shown in the log.</small></span></label>
            </div>

            <div class="section-title">5. Options</div>
            <div class="checks">
              <label class="check"><input id="dryRun" type="checkbox" /><span>Dry run<small>Show the plan only; change nothing.</small></span></label>
              <label class="check"><input id="compress" type="checkbox" /><span>Compress transfer<small>gzip image and data streams (slow links).</small></span></label>
              <label class="check"><input id="pull" type="checkbox" /><span>Pull image on destination<small>Instead of streaming it from the source.</small></span></label>
              <label class="check"><input id="skipSensitiveBinds" type="checkbox" checked /><span>Skip sensitive bind mounts<small>Never copy into /etc, /usr and similar.</small></span></label>
              <label class="check"><input id="copyAllBinds" type="checkbox" /><span>Copy all bind mounts<small>Overrides sensitive-path skipping.</small></span></label>
              <label class="check"><input id="allowMergeExistingVolumes" type="checkbox" /><span>Allow merging into existing data<small>Existing volumes/folders on the destination; same-named files are overwritten.</small></span></label>
              <label class="check wide"><input id="komodoUpdate" type="checkbox" /><span>Point Komodo at the destination after a successful move<small>Komodo then removes the old container(s) from the source server, so you lose the easy rollback. Leave off and do it later in Komodo.</small></span></label>
            </div>
            <div class="fields" style="margin-top:14px;">
              <div>
                <label for="helperImage">Helper image</label>
                <input id="helperImage" type="text" value="debian:stable-slim" />
                <div class="hint">Runs tar to copy volumes and bind mounts. Debian (GNU tar) also keeps xattrs, ACLs and file capabilities.</div>
              </div>
            </div>

            <div class="note">
              Passwords and the API secret are handed to the migration process through a pipe, never on its command line or in its environment. Pre-flight checks (ports, disk space, existing data, static IPs) run before anything is stopped.
            </div>

            <div class="actions">
              <button id="startBtn" type="submit" disabled>Start migration</button>
              <button id="clearBtn" type="button" class="secondary">Clear log</button>
              <span id="runStatus" class="status"></span>
            </div>
          </form>
          <div class="footer-note">Tip: load Komodo first, then pick a source server to populate its container list. If servers don't appear, the log shows raw counts/keys from the Komodo response for debugging. The source container is left stopped (not deleted) for rollback.</div>
        </div>
      </div>

      <div class="card">
        <div class="card-h">
          <h2>Live output</h2>
          <span id="jobPill" class="pill">no job</span>
        </div>
        <pre id="log" class="log"><span class="dim">Ready. Enter Komodo details and click "Load servers &amp; containers".</span></pre>
      </div>
    </div>
  </div>

<script>
(() => {
  const form = document.getElementById('migForm');
  const logEl = document.getElementById('log');
  const startBtn = document.getElementById('startBtn');
  const clearBtn = document.getElementById('clearBtn');
  const loadBtn = document.getElementById('loadBtn');
  const runStatus = document.getElementById('runStatus');
  const loadStatus = document.getElementById('loadStatus');
  const statusDot = document.getElementById('statusDot');
  const statusText = document.getElementById('statusText');
  const jobPill = document.getElementById('jobPill');
  const sourceServer = document.getElementById('sourceServer');
  const destServer = document.getElementById('destServer');
  const containerSelect = document.getElementById('containerSelect');
  const containerHint = document.getElementById('containerHint');
  const stackHint = document.getElementById('stackHint');
  const moveTypeEl = document.getElementById('moveType');
  const stackSelect = document.getElementById('stackSelect');
  const TOKEN = document.querySelector('meta[name="mover-token"]').content;
  const apiHeaders = { 'Content-Type': 'application/json', 'X-Mover-Token': TOKEN };
  let currentJob = null;
  let es = null;
  let servers = [];
  let containers = [];
  let stacks = [];

  function setStatus(kind, text) {
    statusDot.className = 'dot ' + (kind || '');
    statusText.textContent = text;
    runStatus.className = 'status ' + (kind === 'ok' ? 'ok' : kind === 'err' ? 'err' : '');
    runStatus.textContent = text;
  }
  function setLoadStatus(kind, text) {
    loadStatus.className = 'status ' + (kind === 'ok' ? 'ok' : kind === 'err' ? 'err' : '');
    loadStatus.textContent = text;
  }
  function appendLog(text, cls) {
    if (logEl.dataset.empty === "1") { logEl.textContent = ''; logEl.dataset.empty = "0"; }
    const span = document.createElement('span');
    if (cls) span.className = cls;
    span.textContent = text;
    logEl.appendChild(span);
    logEl.scrollTop = logEl.scrollHeight;
  }
  function classify(line) {
    const s = line.toLowerCase();
    if (s.includes('error') || s.includes('failed') || s.includes('traceback')) return 'errline';
    if (s.includes('warning') || s.includes('!!')) return 'warnline';
    if (s.includes('done') || s.includes('updated deployment') || s.includes('created') || s.includes('verified')) return 'okline';
    return '';
  }
  function resetLog() {
    logEl.innerHTML = '<span class="dim">Ready.</span>';
    logEl.dataset.empty = "1";
  }
  function val(id) { const el = document.getElementById(id); return el ? el.value.trim() : ''; }
  function chk(id) { return document.getElementById(id).checked; }
  function esc(s) { return (s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

  function serverLabel(s) {
    const bits = [];
    if (s.ip) bits.push(s.ip);
    if (s.address && s.address !== s.ip) bits.push(s.address);
    const addr = bits.length ? ` — ${bits.join(' | ')}` : '';
    const region = s.region ? ` [${s.region}]` : '';
    return `${s.name}${region}${addr}`;
  }
  function serverHostValue(s) {
    // Prefer IP for no-DNS networks, then configured address hostname, then name.
    if (s.ip) return s.ip;
    const raw = s.address || s.name || '';
    try {
      if (raw.includes('://')) {
        const u = new URL(raw);
        return u.hostname || raw;
      }
    } catch (_) {}
    // if address is host:port, keep host part for SSH defaulting
    if (raw && raw.includes(':') && !raw.startsWith('[')) {
      const parts = raw.split(':');
      if (parts.length === 2 && /^\d+$/.test(parts[1])) return parts[0];
    }
    return raw;
  }

  function setSelectOptions(selectEl, items, placeholder, selectedValue) {
    selectEl.innerHTML = '';
    const ph = document.createElement('option');
    ph.value = '';
    ph.textContent = placeholder;
    selectEl.appendChild(ph);
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = item.value;
      opt.textContent = item.label;
      if (item.host) opt.dataset.host = item.host;
      if (item.name) opt.dataset.name = item.name;
      if (item.ip) opt.dataset.ip = item.ip;
      if (item.stackId) opt.dataset.stackId = item.stackId;
      selectEl.appendChild(opt);
    }
    if (selectedValue && items.some(i => i.value === selectedValue)) {
      selectEl.value = selectedValue;
    } else {
      selectEl.value = '';
    }
  }

  function populateServers() {
    const prevSrc = sourceServer.value;
    const prevDst = destServer.value;
    const items = servers.map(s => ({
      value: s.id,
      label: serverLabel(s),
      host: serverHostValue(s),
      name: s.name,
      ip: s.ip || '',
    }));
    setSelectOptions(sourceServer, items, servers.length ? 'Select a server...' : 'No servers found', prevSrc);
    setSelectOptions(destServer, items, servers.length ? 'Select a server...' : 'No servers found', prevDst);
    sourceServer.disabled = servers.length === 0;
    destServer.disabled = servers.length === 0;
    populateContainers();
    populateStacks();
    updateStartEnabled();
  }

  function composeProjectForContainer(name) {
    const c = containers.find(x => x.name === name);
    return c ? (c.compose_project || '') : '';
  }

  function containersForSelectedSource() {
    const serverId = sourceServer.value;
    const src = selectedServer(sourceServer);
    return containers.filter(c => {
      if (!serverId) return false;
      if (c.server_id && c.server_id === serverId) return true;
      if (src && c.server_name && c.server_name === src.name) return true;
      if (src && c.server_id && c.server_id === src.name) return true;
      if (src && c.server_name && c.server_name === serverId) return true;
      return false;
    }).sort((a,b)=>a.name.localeCompare(b.name));
  }

  function populateContainers() {
    const serverId = sourceServer.value;
    const src = selectedServer(sourceServer);
    const prev = containerSelect.value;
    const list = containersForSelectedSource();

    if (!serverId) {
      setSelectOptions(containerSelect, [], 'Select a source server first', '');
      containerSelect.disabled = true;
      containerHint.textContent = 'Containers are loaded from Komodo.';
      updateStartEnabled();
      return;
    }
    if (list.length === 0) {
      setSelectOptions(containerSelect, [], 'No containers found for this server', '');
      containerSelect.disabled = true;
      const sample = containers.slice(0,3).map(c => `${c.name}@${c.server_id || c.server_name || '?'}`).join(', ');
      containerHint.textContent = `No containers reported by Komodo for this server. Loaded ${containers.length} total.${sample ? ' Sample: ' + sample : ''}`;
      updateStartEnabled();
      return;
    }
    const items = list.map(c => {
      const meta = [c.state, c.image, c.compose_project ? `stack:${c.compose_project}` : ''].filter(Boolean).join(' · ');
      return { value: c.name, label: c.name + (meta ? ` — ${meta}` : ''), name: c.compose_project || '' };
    });
    setSelectOptions(containerSelect, items, 'Select a container...', prev);
    containerSelect.disabled = false;
    containerHint.textContent = `${list.length} container(s) found on selected source server.`;
    updateStartEnabled();
  }

  function populateStacks() {
    const serverId = sourceServer.value;
    const src = selectedServer(sourceServer);
    const prev = stackSelect.value;
    const sourceContainers = containersForSelectedSource();
    const projectCounts = {};
    for (const c of sourceContainers) {
      if (c.compose_project) projectCounts[c.compose_project] = (projectCounts[c.compose_project] || 0) + 1;
    }
    // Prefer actual Komodo stacks; fall back to compose projects discovered from containers.
    let items = [];
    const seen = new Set();
    for (const st of stacks) {
      if (!serverId) continue;
      if (st.server_id && st.server_id !== serverId) continue;
      const name = st.name;
      if (!name || seen.has(name)) continue;
      seen.add(name);
      const count = projectCounts[name] || 0;
      items.push({ value: name, label: `${name}${count ? ` — ${count} container(s)` : ''}`, stackId: st.id || '' });
    }
    for (const [proj, count] of Object.entries(projectCounts).sort((a,b)=>a[0].localeCompare(b[0]))) {
      if (seen.has(proj)) continue;
      items.push({ value: proj, label: `${proj} — ${count} container(s) (compose project)` , stackId: ''});
      seen.add(proj);
    }

    if (!serverId) {
      setSelectOptions(stackSelect, [], 'Select a source server first', '');
      stackSelect.disabled = true;
      stackHint.textContent = 'Stacks are loaded from Komodo. Stack move uses matching compose project containers.';
      updateStartEnabled();
      return;
    }
    if (items.length === 0) {
      setSelectOptions(stackSelect, [], 'No stacks/projects found for this server', '');
      stackSelect.disabled = true;
      stackHint.textContent = 'No Komodo stacks and no compose-project containers found for this server.';
      updateStartEnabled();
      return;
    }
    setSelectOptions(stackSelect, items, 'Select a stack/project...', prev);
    stackSelect.disabled = false;
    stackHint.textContent = `${items.length} stack/project option(s) found. Stack move will migrate all containers with the selected compose project name.`;
    updateStartEnabled();
  }

  function selectedServer(selectEl) {
    const opt = selectEl.options[selectEl.selectedIndex];
    if (!opt || !opt.value) return null;
    return { id: opt.value, host: opt.dataset.host || opt.dataset.ip || opt.dataset.name || '', name: opt.dataset.name || '', ip: opt.dataset.ip || '' };
  }

  function selectedStack() {
    const opt = stackSelect.options[stackSelect.selectedIndex];
    if (!opt || !opt.value) return null;
    return { name: opt.value, id: opt.dataset.stackId || '' };
  }

  function syncMoveTypeUI() {
    const mode = moveTypeEl.value;
    document.getElementById('containerField').style.display = mode === 'container' ? '' : 'none';
    document.getElementById('stackField').style.display = mode === 'stack' ? '' : 'none';
    updateStartEnabled();
  }

  function updateStartEnabled() {
    const src = selectedServer(sourceServer);
    const dst = selectedServer(destServer);
    const mode = moveTypeEl.value;
    const cont = containerSelect.value.trim();
    const stack = stackSelect.value.trim();
    const srcHost = document.getElementById('sourceHost').value.trim();
    const dstHost = document.getElementById('destHost').value.trim();
    const pickOk = mode === 'stack' ? !!stack : !!cont;
    startBtn.disabled = !(src && dst && pickOk && srcHost && dstHost);
  }

  function onSourceServerChange() {
    const s = selectedServer(sourceServer);
    const hostEl = document.getElementById('sourceHost');
    if (s && hostEl.dataset.autofill !== 'manual') {
      hostEl.value = s.host || s.name || '';
      hostEl.dataset.autofill = 'auto';
    }
    populateContainers();
    populateStacks();
    updateStartEnabled();
  }
  function onDestServerChange() {
    const s = selectedServer(destServer);
    const hostEl = document.getElementById('destHost');
    if (s && hostEl.dataset.autofill !== 'manual') {
      hostEl.value = s.host || s.name || '';
      hostEl.dataset.autofill = 'auto';
    }
    updateStartEnabled();
  }

  sourceServer.addEventListener('change', onSourceServerChange);
  destServer.addEventListener('change', onDestServerChange);
  containerSelect.addEventListener('change', updateStartEnabled);
  stackSelect.addEventListener('change', updateStartEnabled);
  moveTypeEl.addEventListener('change', syncMoveTypeUI);
  function syncSameCreds() {
    const same = chk('sameCredentials');
    for (const id of ['destUser', 'destPassword', 'destSudoPassword']) document.getElementById(id).disabled = same;
  }
  document.getElementById('sameCredentials').addEventListener('change', syncSameCreds);
  document.getElementById('sourceHost').addEventListener('input', () => { document.getElementById('sourceHost').dataset.autofill = 'manual'; updateStartEnabled(); });
  document.getElementById('destHost').addEventListener('input', () => { document.getElementById('destHost').dataset.autofill = 'manual'; updateStartEnabled(); });

  async function loadKomodo() {
    setLoadStatus('', 'Connecting to Komodo...');
    loadBtn.disabled = true;
    try {
      const payload = {
        komodo_url: val('komodoUrl'),
        komodo_api_key: document.getElementById('komodoApiKey').value.trim(),
        komodo_api_secret: document.getElementById('komodoApiSecret').value,
        komodo_insecure: chk('komodoInsecure'),
      };
      if (!payload.komodo_url || !payload.komodo_api_key || !payload.komodo_api_secret) {
        throw new Error('Komodo URL, API key, and API secret are required.');
      }
      const res = await fetch('/api/komodo/resources', {
        method: 'POST', headers: apiHeaders, body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      servers = data.servers || [];
      containers = data.containers || [];
      stacks = data.stacks || [];
      populateServers();
      populateContainers();
      populateStacks();
      const meta = data.meta || {};
      const extra = (meta.servers_raw != null || meta.containers_raw != null)
        ? ` (raw: ${meta.servers_raw ?? '?'} servers, ${meta.containers_raw ?? '?'} containers, ${meta.stacks_raw ?? '?'} stacks, ips=${meta.servers_with_ip ?? '?'})`
        : '';
      const keys = meta.server_keys_sample ? ` keys=${meta.server_keys_sample.join(',')}` : '';
      setLoadStatus('ok', `Loaded ${servers.length} server(s), ${containers.length} container(s), ${stacks.length} stack(s).`);
      appendLog(`[komodo] Loaded ${servers.length} server(s), ${containers.length} container(s), ${stacks.length} stack(s).${extra}${keys}\n`, 'dim');
      if ((meta.servers_with_ip ?? 0) === 0) {
        appendLog('[komodo] No server IPs detected from Komodo. You can still type IPs manually in the SSH host fields.\n', 'warnline');
      }
      if (servers.length === 0) {
        appendLog('[komodo] No servers parsed from response. Check API key permissions / server list response shape.\n', 'warnline');
      }
      // Auto-fill host fields when selections already exist.
      if (sourceServer.value) onSourceServerChange();
      if (destServer.value) onDestServerChange();
    } catch (err) {
      servers = []; containers = []; stacks = []; populateServers(); populateContainers(); populateStacks();
      setLoadStatus('err', err.message);
      appendLog(`[komodo] ${err.message}\n`, 'errline');
    } finally {
      loadBtn.disabled = false;
    }
  }

  loadBtn.addEventListener('click', loadKomodo);
  clearBtn.addEventListener('click', () => { resetLog(); setStatus('', 'Idle'); });

  async function startMigration(e) {
    e.preventDefault();
    if (es) { es.close(); es = null; }
    const src = selectedServer(sourceServer);
    const dst = selectedServer(destServer);
    const moveType = moveTypeEl.value;
    const container = containerSelect.value.trim();
    const stack = selectedStack();
    const sourceHost = document.getElementById('sourceHost').value.trim();
    const destHost = document.getElementById('destHost').value.trim();
    if (!src || !dst || !sourceHost || !destHost || (moveType === 'container' && !container) || (moveType === 'stack' && !stack)) {
      setStatus('err', 'Select source/destination, SSH hosts, and a container or stack to move.');
      return;
    }
    if (src.id === dst.id) {
      setStatus('err', 'Source and destination servers must be different.');
      return;
    }
    const payload = {
      move_type: moveType,
      source_host: sourceHost,
      container: container,
      stack_name: stack ? stack.name : '',
      stack_id: stack ? (stack.id || '') : '',
      dest_host: destHost,
      source_server_name: src.name,
      dest_server_name: dst.name,
      source_server_id: src.id,
      dest_server_id: dst.id,
      source_user: val('sourceUser'),
      source_password: document.getElementById('sourcePassword').value,
      dest_user: val('destUser'),
      dest_password: document.getElementById('destPassword').value,
      same_credentials: chk('sameCredentials'),
      helper_image: val('helperImage') || 'debian:stable-slim',
      source_sudo_password: document.getElementById('sourceSudoPassword').value,
      dest_sudo_password: document.getElementById('destSudoPassword').value,
      accept_new_host_keys: chk('acceptNewHostKeys'),
      komodo_url: val('komodoUrl'),
      komodo_api_key: document.getElementById('komodoApiKey').value.trim(),
      komodo_api_secret: document.getElementById('komodoApiSecret').value,
      komodo_insecure: chk('komodoInsecure'),
      no_komodo: false,
      komodo_update: chk('komodoUpdate'),
      komodo_required: chk('komodoRequired'),
      dry_run: chk('dryRun'),
      compress: chk('compress'),
      pull: chk('pull'),
      skip_sensitive_binds: chk('skipSensitiveBinds'),
      copy_all_binds: chk('copyAllBinds'),
      allow_merge_existing: chk('allowMergeExistingVolumes'),
    };
    startBtn.disabled = true;
    setStatus('running', 'Starting...');
    resetLog();
    const label = moveType === 'stack' ? `stack ${stack.name}` : `container ${container}`;
    appendLog(`Starting migration: ${label}  ${src.name} (${sourceHost}) -> ${dst.name} (${destHost})\n`, 'dim');
    try {
      const res = await fetch('/api/start', {
        method: 'POST', headers: apiHeaders, body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      currentJob = data.job_id;
      jobPill.textContent = 'job ' + currentJob.slice(0, 8);
      setStatus('running', 'Running...');
      es = new EventSource('/api/stream?job=' + encodeURIComponent(currentJob) + '&token=' + encodeURIComponent(TOKEN));
      es.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'log') {
          appendLog(msg.line, classify(msg.line));
        } else if (msg.type === 'end') {
          es.close(); es = null; startBtn.disabled = false;
          if (msg.returncode === 0) setStatus('ok', 'Completed successfully');
          else setStatus('err', 'Finished with exit code ' + msg.returncode);
          appendLog('\n[process exited with code ' + msg.returncode + ']\n', msg.returncode === 0 ? 'okline' : 'errline');
        }
      };
      es.onerror = () => {
        fetch('/api/status?job=' + encodeURIComponent(currentJob), { headers: apiHeaders }).then(r => r.json()).then(d => {
          if (d.done) {
            if (es) { es.close(); es = null; }
            startBtn.disabled = false;
            if (d.returncode === 0) setStatus('ok', 'Completed successfully');
            else setStatus('err', 'Finished with exit code ' + d.returncode);
          }
        }).catch(() => {});
      };
    } catch (err) {
      startBtn.disabled = false;
      setStatus('err', 'Failed to start');
      appendLog('\nFailed to start: ' + err.message + '\n', 'errline');
    }
  }

  form.addEventListener('submit', startMigration);
  resetLog();
  setStatus('', 'Idle');
})();
</script>
</body>
</html>"""


class _Job:
    def __init__(self, job_id, cmd, env, secrets_line):
        self.job_id = job_id
        self.cmd = cmd
        self.env = env
        self.secrets_line = secrets_line    # cleared as soon as it is handed to the process
        self.lines = []
        self.done = False
        self.returncode = None
        self.finished_at = None
        self.lock = threading.Lock()
        self.listeners = []  # list of Queue


MAX_JOBS = 20
JOB_TTL = 3600


def _safe_arg(value, what):
    """Values that become positional/option arguments of the child must not look like options."""
    value = str(value or "").strip()
    if value.startswith("-"):
        raise ValueError(f"{what} must not start with '-'")
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"{what} contains invalid characters")
    return value


def build_job_command(payload, script=None):
    """argv for the migration child process (secrets are NOT in here)."""
    script = script or os.path.abspath(__file__)
    move_type = str(payload.get("move_type") or "container").strip().lower()
    opts = ["--yes", "--secrets-stdin",
            "--dest-host", _safe_arg(payload.get("dest_host"), "dest_host"),
            "--helper-image", _safe_arg(payload.get("helper_image") or DEFAULT_HELPER, "helper_image")]
    if move_type == "stack":
        opts += ["--move-type", "stack", "--stack-name", _safe_arg(payload.get("stack_name"), "stack_name")]
        if payload.get("stack_id"):
            opts += ["--komodo-stack-id", _safe_arg(payload["stack_id"], "stack_id")]
    for key, flag in (("source_user", "--source-user"), ("dest_user", "--dest-user")):
        if payload.get(key):
            opts += [flag, _safe_arg(payload[key], key)]
    for key, flag in (("same_credentials", "--same-credentials"), ("compress", "--compress"),
                      ("pull", "--pull"), ("dry_run", "--dry-run"), ("copy_all_binds", "--copy-all-binds"),
                      ("skip_sensitive_binds", "--skip-sensitive-binds"),
                      ("allow_merge_existing", "--allow-merge-existing"),
                      ("allow_merge_existing_volumes", "--allow-merge-existing"),
                      ("accept_new_host_keys", "--accept-new-host-keys"),
                      ("ignore_preflight", "--ignore-preflight")):
        if payload.get(key) is True and flag not in opts:
            opts.append(flag)
    if payload.get("no_komodo") is True:
        opts.append("--no-komodo")
    else:
        if payload.get("komodo_url"):
            opts += ["--komodo-url", _safe_arg(payload["komodo_url"], "komodo_url")]
        if payload.get("komodo_api_key"):
            opts += ["--komodo-api-key", _safe_arg(payload["komodo_api_key"], "komodo_api_key")]
        if payload.get("komodo_insecure") is True:
            opts.append("--komodo-insecure")
        if payload.get("no_komodo_update") is True:
            opts.append("--no-komodo-update")
        elif payload.get("komodo_update") is True:
            opts.append("--komodo-update")
        if payload.get("komodo_required") is True:
            opts.append("--komodo-required")
        if payload.get("source_server_id"):
            opts += ["--komodo-source-server", _safe_arg(payload["source_server_id"], "source_server_id")]
        if payload.get("dest_server_id"):
            opts += ["--komodo-dest-server", _safe_arg(payload["dest_server_id"], "dest_server_id")]
    positionals = [_safe_arg(payload.get("source_host"), "source_host")]
    if move_type != "stack":
        positionals.append(_safe_arg(payload.get("container"), "container"))
    # "--" ends option parsing: nothing after it can be taken as an option.
    return [sys.executable, "-u", script, *opts, "--", *positionals]


class WebUI:
    def __init__(self):
        self.jobs = {}
        self.lock = threading.Lock()

    def _prune(self):
        now = time.time()
        with self.lock:
            done = sorted((j for j in self.jobs.values() if j.done), key=lambda j: j.finished_at or 0)
            for j in done:
                if (now - (j.finished_at or now) > JOB_TTL) or len(self.jobs) > MAX_JOBS:
                    self.jobs.pop(j.job_id, None)

    def running(self):
        with self.lock:
            return any(not j.done for j in self.jobs.values())

    def create_job(self, payload):
        self._prune()
        job_id = _secrets.token_hex(8)
        cmd = build_job_command(payload)
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        for k in ("KOMODO_API_SECRET", "MIGRATE_SOURCE_PASSWORD", "MIGRATE_DEST_PASSWORD"):
            env.pop(k, None)
        # Display names only (no secrets).
        for key, var in (("source_server_name", "MIGRATE_SOURCE_SERVER_NAME"),
                         ("dest_server_name", "MIGRATE_DEST_SERVER_NAME")):
            if payload.get(key):
                env[var] = str(payload[key])
            else:
                env.pop(var, None)
        secrets = {k: str(payload[k]) for k in ("source_password", "dest_password", "source_sudo_password",
                                                 "dest_sudo_password", "komodo_api_secret")
                   if isinstance(payload.get(k), str) and payload.get(k)}
        job = _Job(job_id, cmd, env, json.dumps(secrets) + "\n")
        with self.lock:
            self.jobs[job_id] = job
        t = threading.Thread(target=self._run_job, args=(job,), daemon=True)
        t.start()
        return job_id

    def _publish(self, job, event):
        with job.lock:
            if event.get("type") == "log":
                job.lines.append(event["line"])
            for q in list(job.listeners):
                q.put(event)

    def _finish(self, job, rc):
        with job.lock:
            job.done = True
            job.returncode = rc
            job.finished_at = time.time()
        self._publish(job, {"type": "end", "returncode": rc})

    def _run_job(self, job):
        try:
            proc = subprocess.Popen(
                job.cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=job.env,
            )
        except Exception as exc:
            job.secrets_line = None
            self._publish(job, {"type": "log", "line": f"Failed to start process: {exc}\n"})
            self._finish(job, 1)
            return
        try:
            # Secrets go through the pipe, then stdin is closed so no prompt can ever block.
            proc.stdin.write(job.secrets_line)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        finally:
            job.secrets_line = None
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                self._publish(job, {"type": "log", "line": line})
        except Exception as exc:
            self._publish(job, {"type": "log", "line": f"\n[log stream error: {exc}]\n"})
        self._finish(job, proc.wait())

    def get_job(self, job_id):
        with self.lock:
            return self.jobs.get(job_id)

    def subscribe(self, job):
        q = queue.Queue()
        with job.lock:
            # replay existing lines then current status
            for line in job.lines:
                q.put({"type": "log", "line": line})
            if job.done:
                q.put({"type": "end", "returncode": job.returncode})
            else:
                job.listeners.append(q)
        return q

    def unsubscribe(self, job, q):
        with job.lock:
            if q in job.listeners:
                job.listeners.remove(q)


def load_komodo_resources(payload):
    """Servers, containers and stacks from Komodo, shaped for the web UI."""
    url = str(payload.get("komodo_url") or "").strip()
    key = str(payload.get("komodo_api_key") or "").strip()
    secret = str(payload.get("komodo_api_secret") or "").strip()
    insecure = payload.get("komodo_insecure") is True
    if not url or not key or not secret:
        raise ValueError("komodo_url, komodo_api_key, and komodo_api_secret are required")
    client = KomodoClient(url, key, secret, insecure=insecure)
    servers_raw = client.list_servers()
    containers_raw = client.list_all_containers()

    servers, seen = [], set()
    for s in servers_raw:
        if not isinstance(s, dict):
            continue
        item = _server_for_ui(s)
        item["name"] = item.get("name") or item.get("id") or ""
        item["id"] = item.get("id") or item["name"]
        if not item["id"] or item["id"] in seen:
            continue
        seen.add(item["id"])
        servers.append(item)

    # Fill in missing addresses: GetServer gives config.address; GetSystemInformation
    # has no IP field but its host_name is a usable SSH target as a last resort.
    for srv in servers[:200]:
        if srv.get("address") or srv.get("ip"):
            continue
        try:
            detail = client.get_server(srv["id"])
        except KomodoError:
            detail = None
        if isinstance(detail, dict):
            full = _server_for_ui(detail)
            for k, v in full.items():
                if v not in (None, "", []) and not srv.get(k):
                    srv[k] = v
        if not srv.get("address") and not srv.get("ip"):
            try:
                info = client.get_system_information(srv["id"])
            except KomodoError:
                info = None
            if isinstance(info, dict):
                ip = _extract_ip_from_system_info(info)
                if ip:
                    srv["ip"] = ip
                elif isinstance(info.get("host_name"), str) and info["host_name"].strip():
                    srv["address"] = info["host_name"].strip()
    server_name_by_id = {s["id"]: s.get("name", "") for s in servers}

    containers, seen_c = [], set()
    for c in containers_raw:
        item = _container_for_ui(c if isinstance(c, dict) else {})
        if not item:
            continue
        if not item.get("server_id") and item.get("server_name"):
            for sid, nm in server_name_by_id.items():
                if nm == item["server_name"]:
                    item["server_id"] = sid
                    break
        if not item.get("server_id") and len(servers) == 1:
            item["server_id"] = servers[0]["id"]
        k = (item.get("server_id") or "", item["name"])
        if k in seen_c:
            continue
        seen_c.add(k)
        containers.append(item)

    # Servers referenced by containers but missing from the server list.
    known = {s["id"] for s in servers}
    for c in containers:
        sid = (c.get("server_id") or "").strip()
        if sid and sid not in known:
            servers.append({"id": sid, "name": c.get("server_name") or sid, "address": "", "ip": "",
                            "region": "", "enabled": True})
            known.add(sid)
    servers.sort(key=lambda x: (x.get("name") or "").lower())

    stacks, stacks_raw = [], []
    try:
        stacks_raw = client.list_stacks()
    except KomodoError:
        pass
    for st in stacks_raw:
        if isinstance(st, dict):
            item = _stack_for_ui(st)
            if item.get("id") and item.get("name"):
                stacks.append(item)
    stacks.sort(key=lambda x: (x.get("name") or "").lower())

    return {
        "servers": servers,
        "containers": containers,
        "stacks": stacks,
        "meta": {
            "servers_raw": len(servers_raw) if isinstance(servers_raw, list) else None,
            "containers_raw": len(containers_raw) if isinstance(containers_raw, list) else None,
            "stacks_raw": len(stacks_raw) if isinstance(stacks_raw, list) else None,
            "server_keys_sample": list(servers_raw[0].keys())[:12]
            if isinstance(servers_raw, list) and servers_raw and isinstance(servers_raw[0], dict) else None,
            "servers_with_ip": sum(1 for s in servers if s.get("ip")),
        },
    }


def _is_loopback(host):
    return host in ("127.0.0.1", "::1", "localhost") or host.startswith("127.")


def run_web_ui(args):
    ui = WebUI()
    token = _secrets.token_urlsafe(32)
    port = args.web_port
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", f"{args.web_host}:{port}"}
    if ":" in args.web_host:
        allowed_hosts.add(f"[{args.web_host}]:{port}")
    extra = [h.strip().lower() for h in (args.web_allowed_hosts or "").split(",") if h.strip()]
    allowed_hosts |= {h if h.rsplit(":", 1)[-1].isdigit() and not h.endswith("]") else f"{h}:{port}" for h in extra}
    allowed_hosts = {h.lower() for h in allowed_hosts}
    page = WEB_HTML.replace("__MOVER_TOKEN__", token)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body, content_type="application/json; charset=utf-8"):
            data = body if isinstance(body, (bytes, bytearray)) else body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj), "application/json; charset=utf-8")

        def _host_ok(self):
            # Blocks DNS-rebinding: the browser sends the attacker's hostname in Host.
            return (self.headers.get("Host") or "").strip().lower() in allowed_hosts

        def _origin_ok(self):
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            try:
                o = urllib.parse.urlsplit(origin)
            except ValueError:
                return False
            return o.scheme == "http" and (o.netloc or "").lower() in allowed_hosts

        def _token_ok(self, query=None):
            given = self.headers.get("X-Mover-Token") or ""
            if not given and query is not None:
                given = (query.get("token") or [""])[0]
            return bool(given) and hmac.compare_digest(given, token)

        def _guard(self, query=None):
            if not self._host_ok():
                self._json(403, {"error": "bad Host header"})
                return False
            if not self._origin_ok():
                self._json(403, {"error": "cross-origin request refused"})
                return False
            if not self._token_ok(query):
                self._json(403, {"error": "missing or invalid token (reload the page)"})
                return False
            return True

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path in ("/", "/index.html"):
                if not self._host_ok():
                    return self._json(403, {"error": "bad Host header"})
                return self._send(200, page, "text/html; charset=utf-8")
            query = urllib.parse.parse_qs(parsed.query)
            if parsed.path not in ("/api/status", "/api/stream"):
                return self._json(404, {"error": "not found"})
            if not self._guard(query):
                return
            job_id = query.get("job", [None])[0]
            job = ui.get_job(job_id) if job_id else None
            if not job:
                return self._json(404, {"error": "job not found"})
            if parsed.path == "/api/status":
                with job.lock:
                    return self._json(200, {"job_id": job.job_id, "done": job.done, "returncode": job.returncode})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            q = ui.subscribe(job)
            try:
                while True:
                    try:
                        event = q.get(timeout=15)
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        continue
                    self.wfile.write(f"data: {json.dumps(event)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    if event.get("type") == "end":
                        break
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                ui.unsubscribe(job, q)

        def do_POST(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path not in ("/api/komodo/resources", "/api/start"):
                return self._json(404, {"error": "not found"})
            if not self._guard():
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._json(415, {"error": "Content-Type must be application/json"})
            try:
                length = int(self.headers.get("Content-Length") or "0")
                if length > 1024 * 1024:
                    return self._json(413, {"error": "request too large"})
                raw = self.rfile.read(length) if length else b"{}"
                payload = json.loads(raw.decode("utf-8") or "{}")
                if not isinstance(payload, dict):
                    raise ValueError("payload must be an object")
            except Exception as exc:
                return self._json(400, {"error": f"invalid JSON: {exc}"})

            if parsed.path == "/api/komodo/resources":
                try:
                    return self._json(200, load_komodo_resources(payload))
                except ValueError as exc:
                    return self._json(400, {"error": str(exc)})
                except KomodoError as exc:
                    return self._json(400, {"error": str(exc)})
                except Exception as exc:
                    return self._json(500, {"error": f"Failed to load Komodo resources: {exc}"})

            move_type = str(payload.get("move_type") or "container").strip().lower()
            if move_type not in ("container", "stack"):
                return self._json(400, {"error": "move_type must be 'container' or 'stack'"})
            required = ["source_host", "dest_host", "container" if move_type == "container" else "stack_name"]
            for k in required:
                if not str(payload.get(k) or "").strip():
                    return self._json(400, {"error": f"Missing required field: {k}"})
            try:
                parse_host(str(payload.get("source_host") or ""))
                parse_host(str(payload.get("dest_host") or ""))
                payload["move_type"] = move_type
                build_job_command(payload)          # validates every argument value
            except Exception as exc:
                return self._json(400, {"error": f"Invalid input: {exc}"})
            if ui.running():
                return self._json(409, {"error": "A migration is already running; wait for it to finish."})
            job_id = ui.create_job(payload)
            return self._json(200, {"job_id": job_id})

        def log_message(self, fmt, *args):
            return  # keep quiet; migration logs are shown in the UI

    server = ThreadingHTTPServer((args.web_host, port), Handler)
    shown = f"[{args.web_host}]" if ":" in args.web_host else args.web_host
    url = f"http://{'127.0.0.1' if args.web_host in ('0.0.0.0', '::') else shown}:{port}"
    print(f"Docker Container Mover web UI running at {url}")
    if not _is_loopback(args.web_host):
        print("WARNING: the web UI is listening on a non-loopback address. Anyone who can reach it and load")
        print("         the page can start migrations with the credentials typed into it. Use 127.0.0.1")
        print("         plus an SSH tunnel instead if you can. Add the name you browse to with --web-allowed-hosts.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def build_parser():
    parser = argparse.ArgumentParser(
        description="Move a Docker container or Compose stack (image, config, volumes, bind mounts) to another "
                    "host over SSH. Optionally validates/updates Komodo.")
    parser.add_argument("source_host", nargs="?", help="source Docker host: [user@]host[:port]")
    parser.add_argument("container", nargs="?", help="container name or ID on the source host "
                                                     "(stack mode: optional stack name)")
    parser.add_argument("--dest-host", help="destination Docker host: [user@]host[:port]")
    parser.add_argument("--move-type", choices=("container", "stack"), default="container",
                        help="move one container (default) or every container of a Compose project / Komodo Stack")
    parser.add_argument("--stack-name", help="stack mode: Komodo Stack name or Compose project name")
    parser.add_argument("--komodo-stack-id", help="stack mode: Komodo Stack id (preferred over the name)")
    parser.add_argument("--source-user", help="SSH username for source host")
    parser.add_argument("--dest-user", help="SSH username for destination host")
    parser.add_argument("--same-credentials", action="store_true", help="use source SSH credentials for destination too")
    parser.add_argument("--secrets-stdin", action="store_true",
                        help="read passwords/secret as one JSON line from stdin (used by the web UI)")
    parser.add_argument("--accept-new-host-keys", action="store_true",
                        help="trust SSH host keys that are not in known_hosts without asking (not recommended)")
    parser.add_argument("--compress", action="store_true", help="gzip data in transit (helps on slow links)")
    parser.add_argument("--pull", action="store_true", help="let the destination pull the image instead of streaming it")
    parser.add_argument("--dry-run", action="store_true", help="show the plan and the docker create command, change nothing")
    parser.add_argument("--yes", action="store_true", help="never prompt; use safe defaults (for non-interactive/web use)")
    parser.add_argument("--copy-all-binds", action="store_true", help="copy all bind mounts without prompting")
    parser.add_argument("--skip-sensitive-binds", action="store_true", help="skip sensitive system bind mounts without prompting")
    parser.add_argument("--allow-merge-existing", "--allow-merge-existing-volumes", dest="allow_merge_existing",
                        action="store_true",
                        help="allow copying into a volume / bind path that already has data on the destination "
                             "(overwrites same-named files)")
    parser.add_argument("--ignore-preflight", action="store_true",
                        help="continue even if pre-flight checks (ports, disk space, static IPs) find problems")
    parser.add_argument("--idle-timeout", type=int, default=DEFAULT_IDLE_TIMEOUT,
                        help=f"abort a transfer after this many seconds without data (default {DEFAULT_IDLE_TIMEOUT})")
    parser.add_argument("--helper-image", default=DEFAULT_HELPER,
                        help=f"image providing 'tar' for copying data (default: {DEFAULT_HELPER}; "
                             "GNU tar keeps xattrs/ACLs/capabilities)")
    parser.add_argument("--komodo-url", help="Komodo Core base URL (or env KOMODO_URL)")
    parser.add_argument("--komodo-api-key", help="Komodo API key (or env KOMODO_API_KEY)")
    parser.add_argument("--komodo-api-secret",
                        help="Komodo API secret (prefer env KOMODO_API_SECRET: arguments are visible in the process list)")
    parser.add_argument("--komodo-insecure", action="store_true",
                        help="do not verify Komodo TLS certificate (or env KOMODO_INSECURE=1)")
    parser.add_argument("--no-komodo", action="store_true", help="disable Komodo validation/update")
    parser.add_argument("--komodo-update", action="store_true",
                        help="with --yes: point the Komodo Deployment/Stack at the destination after a successful "
                             "move (Komodo then removes it from the source server)")
    parser.add_argument("--no-komodo-update", action="store_true",
                        help="use Komodo for validation only; never update the Deployment/Stack")
    parser.add_argument("--komodo-required", action="store_true",
                        help="fail if Komodo is unavailable or cannot match the servers")
    parser.add_argument("--komodo-source-server", help="Komodo source server ID/name (preferred over host matching)")
    parser.add_argument("--komodo-dest-server", help="Komodo destination server ID/name (preferred over host matching)")
    parser.add_argument("--web", action="store_true", help="start the local web UI instead of running a migration")
    parser.add_argument("--web-host", default="127.0.0.1", help="web UI bind host (default: 127.0.0.1)")
    parser.add_argument("--web-port", type=int, default=8787, help="web UI port (default: 8787)")
    parser.add_argument("--web-allowed-hosts", default="",
                        help="extra host[:port] names the web UI may be browsed under (comma separated)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.web:
            run_web_ui(args)
            return 0
        return migrate(args)
    except KeyboardInterrupt:
        print("\nAborted.")
        return 130
    except (MigrationError, KomodoError) as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if paramiko is not None and isinstance(exc, paramiko.AuthenticationException):
            print("\nERROR: SSH authentication failed (wrong username/password?).", file=sys.stderr)
            return 1
        if (paramiko is not None and isinstance(exc, paramiko.SSHException)) or isinstance(exc, OSError):
            print(f"\nERROR: SSH/network problem: {exc}", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    sys.exit(main())
