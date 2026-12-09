"""
OCI Always Free A1 "sniper" with Telegram notifications and /stas support.

Keeps trying to launch a VM.Standard.A1.Flex instance until Oracle has capacity,
then notifies you via Telegram with the instance details and SSH command.
Designed to run gently from GitHub Actions on a cron schedule, or standalone.

SAFE FOR PUBLIC REPOS: GitHub Actions logs of a public repo are public, so this
script never prints OCIDs, IPs, tokens, chat IDs, emails, or keys. Everything
it logs goes through redact(), and sensitive details are sent only to Telegram.
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"
STATE_FILE = Path(".sniper_state.json")


def _load_dotenv_text(text):
    """Populate os.environ from .env text (without overwriting existing vars)."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        if key and not os.environ.get(key):
            os.environ[key] = val


if os.environ.get("ENV_FILE"):
    _load_dotenv_text(os.environ["ENV_FILE"])
if Path(".env").exists():
    _load_dotenv_text(Path(".env").read_text(encoding="utf-8"))

# --------------------------------------------------------------------------- #
# Redaction - nothing identifying may reach the (public) log
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "ocid1.***"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "x.x.x.x"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "**:**"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[private key]"),
    (re.compile(r"\b\d{8,}:[A-Za-z0-9_-]{20,}\b"), "[tg-token]"),
    (re.compile(r"https?://\S+"), "[url]"),
]


def redact(text):
    text = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask(value):
    """Ask GitHub to mask a value we discovered at runtime (belt and braces)."""
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {redact(msg)}", flush=True)


def fail(msg):
    log(f"ERROR: {msg}")
    sys.exit(1)


def describe_error(err):
    """Short, safe description of an OCI ServiceError (its str() leaks OCIDs)."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default
    return value


def parse_shapes(raw):
    """'2:12,1:6' -> [(2.0, 12.0), (1.0, 6.0)]"""
    shapes = []
    try:
        for part in raw.split(","):
            if part.strip():
                ocpus, mem = part.strip().split(":")
                shapes.append((float(ocpus), float(mem)))
    except ValueError:
        fail("SHAPE_CONFIGS must look like '2:12,1:6'")
    if not shapes:
        fail("SHAPE_CONFIGS is empty")
    return shapes


TENANCY = env("OCI_TENANCY_OCID", required=True)
OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True).replace("\\n", "\n"),
    "region": env("OCI_REGION", "ap-hyderabad-1"),
}
if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)
if "PRIVATE KEY" in SSH_PUBLIC_KEY or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-")):
    fail(
        "SSH_PUBLIC_KEY must be the contents of your .pub file (starts with 'ssh-ed25519' or 'ssh-rsa'). "
        "Never paste a private key here."
    )

SUBNET_OCID = env("OCI_SUBNET_OCID")                  # auto-detected if empty
IMAGE_OCID = env("OCI_IMAGE_OCID")                    # auto-detected if empty
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")  # auto-detected if empty

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")
SHAPE_CONFIGS = parse_shapes(env("SHAPE_CONFIGS", "2:12,1:6"))
IS_FLEX = SHAPE.endswith(".Flex")
if not IS_FLEX:
    SHAPE_CONFIGS = [(0, 0)]
BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "50"))
DISPLAY_NAME = env("DISPLAY_NAME", "arm-vm-a1")
OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

RETRY_INTERVAL = int(env("RETRY_INTERVAL_SECONDS", "60"))
SHAPE_GAP_SECONDS = int(env("SHAPE_GAP_SECONDS", "3"))
RATE_LIMIT_WAIT = int(env("RATE_LIMIT_WAIT_SECONDS", "65"))
RUN_MINUTES = float(env("RUN_MINUTES", "25"))
NOTIFY_EACH_RUN = env("NOTIFY_EACH_RUN", "true").lower() in ("1", "true", "yes")

TG_BOT_TOKEN = env("TG_BOT_TOKEN")
TG_CHAT_ID = env("TG_CHAT_ID")
mask(TG_BOT_TOKEN)
mask(TG_CHAT_ID)

NO_RETRY = oci.retry.NoneRetryStrategy()


# --------------------------------------------------------------------------- #
# State & Telegram helpers
# --------------------------------------------------------------------------- #


def load_state():
    default_state = {
        "started_epoch": int(time.time()),
        "total_attempts": 0,
        "capacity_errors": 0,
        "rate_limits": 0,
        "last_shape": "-",
        "last_result": "starting",
        "last_attempt_utc": "-",
        "tg_offset": 0,
    }
    if not STATE_FILE.exists():
        return default_state
    try:
        loaded = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        default_state.update(loaded)
    except Exception:
        pass
    return default_state


def save_state(state):
    try:
        STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception:
        pass


def format_duration(seconds):
    seconds = max(0, int(seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    if minutes or hours or days:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def tg_call(method, params=None, timeout=30):
    url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/{method}"
    data = urllib.parse.urlencode(params).encode("utf-8") if params else None
    req = urllib.request.Request(url, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_telegram(text):
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        log("Telegram not configured (TG_BOT_TOKEN / TG_CHAT_ID) - skipping notification.")
        return
    try:
        tg_call("sendMessage", {"chat_id": TG_CHAT_ID, "text": text[:4000]}, timeout=15)
        log("Telegram notification sent.")
    except Exception as exc:
        log(f"Telegram send failed: {type(exc).__name__}: {exc}")


def build_status_reply(state, run_attempts, run_start_epoch, sizes):
    now = int(time.time())
    total_elapsed = now - int(state.get("started_epoch", now))
    run_elapsed = now - int(run_start_epoch)
    total_attempts = int(state.get("total_attempts", 0))
    cap_errs = int(state.get("capacity_errors", 0))
    rate_limits = int(state.get("rate_limits", 0))

    lines = [
        f"OCI A1 Sniper: RUNNING ({'GitHub Actions' if IN_GITHUB else 'Local'})",
        f"Target: {DISPLAY_NAME} ({sizes}) in {OCI_CONFIG['region']}",
        f"Total uptime: {format_duration(total_elapsed)} | This run: {format_duration(run_elapsed)}",
        f"Total tries: {total_attempts} (this run: {run_attempts})",
        f"Breakdown: {cap_errs} no-capacity | {rate_limits} rate-limits",
        f"Last try: {state.get('last_attempt_utc', '-')} ({state.get('last_shape', '-')})",
        f"Last result: {state.get('last_result', '-')}",
    ]
    if IN_GITHUB:
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        run_id = os.environ.get("GITHUB_RUN_ID", "")
        if repo and run_id:
            lines.append(f"Run: https://github.com/{repo}/actions/runs/{run_id}")
    return "\n".join(lines)


def poll_telegram_once(state, run_attempts, run_start_epoch, sizes, timeout=0):
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        if timeout > 0:
            time.sleep(timeout)
        return
    try:
        params = {"timeout": timeout}
        if state.get("tg_offset"):
            params["offset"] = int(state["tg_offset"])
        res = tg_call("getUpdates", params, timeout=timeout + 10)
        for upd in res.get("result", []):
            state["tg_offset"] = upd["update_id"] + 1
            msg = upd.get("message") or upd.get("edited_message")
            if not msg:
                continue
            chat_id = str(msg.get("chat", {}).get("id", ""))
            if chat_id != str(TG_CHAT_ID):
                continue
            text = (msg.get("text") or "").strip()
            if not text:
                continue
            cmd = text.split()[0].split("@")[0].lower()
            if cmd in ("/stas", "/status", "/stats"):
                send_telegram(build_status_reply(state, run_attempts, run_start_epoch, sizes))
            elif cmd in ("/start", "/help"):
                send_telegram("OCI Sniper (GitHub Actions)\nSend /stas to get current run & attempt stats.")
        save_state(state)
    except Exception as exc:
        log(f"Telegram poll error: {type(exc).__name__}")
        if timeout > 0:
            time.sleep(min(timeout, 5))


def sleep_with_telegram(seconds, state, run_attempts, run_start_epoch, sizes):
    """Wait up to `seconds`, answering /stas commands via Telegram long polling."""
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        time.sleep(seconds)
        return
    end = time.time() + seconds
    while time.time() < end:
        remaining = int(end - time.time())
        if remaining <= 0:
            break
        poll_timeout = min(25, remaining)
        t0 = time.time()
        poll_telegram_once(state, run_attempts, run_start_epoch, sizes, timeout=poll_timeout)
        if time.time() - t0 < 1 and remaining > 1:
            time.sleep(min(5, remaining))


# --------------------------------------------------------------------------- #
# OCI Helpers
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def is_capacity_error(err):
    return "capacity" in f"{err.code} {err.message}".lower()


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def pick_availability_domain(identity):
    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN
    ads = identity.list_availability_domains(compartment_id=TENANCY).data
    if not ads:
        fail("No availability domains found - check region / credentials.")
    mask(ads[0].name)
    return ads[0].name


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(route_table_id).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(
        r.network_entity_id
        and r.network_entity_id.startswith("ocid1.internetgateway")
        and r.destination == "0.0.0.0/0"
        for r in rules
    )


def pick_subnet(network):
    if SUBNET_OCID:
        return SUBNET_OCID
    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets, compartment_id=COMPARTMENT, lifecycle_state="AVAILABLE"
    ).data
    public = [s for s in subnets if not s.prohibit_public_ip_on_vnic]
    usable = [s for s in public if has_internet_route(network, s.route_table_id)]
    if not usable:
        fail(
            "No public subnet with an internet gateway found. In the OCI console: "
            "Networking > Virtual Cloud Networks > Start VCN Wizard > "
            "'Create VCN with Internet Connectivity'."
        )
    log(f"Internet-connected public subnet found ({len(usable)} available, using the first).")
    return usable[0].id


def pick_image(compute):
    if IMAGE_OCID:
        return IMAGE_OCID
    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    preferred = [
        i for i in images
        if "minimal" not in i.display_name.lower() and "gpu" not in i.display_name.lower()
    ]
    chosen = (preferred or images or [None])[0]
    if chosen is None:
        fail(f"No image found for {OS_NAME} {OS_VERSION} on {SHAPE}. Set OCI_IMAGE_OCID.")
    log(f"Using image: {chosen.display_name}")
    return chosen.id


def public_ip_of(compute, network, instance_id):
    atts = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT, instance_id=instance_id
    ).data
    for att in atts:
        if att.lifecycle_state == "ATTACHED":
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip
    return None


def wait_until_running(compute, instance_id, timeout=600):
    end = time.time() + timeout
    state = None
    while time.time() < end:
        state = compute.get_instance(instance_id).data.lifecycle_state
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def run():
    state = load_state()
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    if find_existing_instance(compute):
        log("Instance already exists. Nothing to do.")
        send_telegram(f"Instance {DISPLAY_NAME} already exists in OCI. Disabling sniper workflow.")
        set_github_output("done", "true")
        return

    ad = pick_availability_domain(identity)
    subnet_id = pick_subnet(network)
    image_id = pick_image(compute)
    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in SHAPE_CONFIGS) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes}")

    run_start_epoch = int(time.time())
    deadline = run_start_epoch + RUN_MINUTES * 60
    run_attempts = 0
    run_cap = 0
    run_429 = 0
    run_transient = 0
    run_shape_counts = {}

    poll_telegram_once(state, run_attempts, run_start_epoch, sizes, timeout=0)

    while True:
        run_attempts += 1
        wait = RETRY_INTERVAL
        limit_hits = 0

        rate_limited_break = False
        for idx, (ocpus, mem) in enumerate(SHAPE_CONFIGS):
            size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=COMPARTMENT,
                availability_domain=ad,
                display_name=DISPLAY_NAME,
                shape=SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=ocpus, memory_in_gbs=mem
                ) if IS_FLEX else None,
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id, assign_public_ip=True
                ),
                metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
            )

            inst = None
            max_tries = 2 if idx == len(SHAPE_CONFIGS) - 1 else 1
            for try_num in range(max_tries):
                state["total_attempts"] = int(state.get("total_attempts", 0)) + 1
                state["last_shape"] = size
                state["last_attempt_utc"] = time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime())
                run_shape_counts[size] = run_shape_counts.get(size, 0) + 1
                try:
                    inst = compute.launch_instance(details, retry_strategy=NO_RETRY).data
                    break
                except oci.exceptions.ServiceError as err:
                    if is_capacity_error(err):
                        state["capacity_errors"] = int(state.get("capacity_errors", 0)) + 1
                        state["last_result"] = "out of capacity"
                        save_state(state)
                        run_cap += 1
                        log(f"#{run_attempts} {size}: out of capacity")
                        if idx < len(SHAPE_CONFIGS) - 1:
                            sleep_with_telegram(SHAPE_GAP_SECONDS, state, run_attempts, run_start_epoch, sizes)
                        break
                    if err.status == 429:
                        state["rate_limits"] = int(state.get("rate_limits", 0)) + 1
                        state["last_result"] = "429 TooManyRequests"
                        save_state(state)
                        run_429 += 1
                        if idx < len(SHAPE_CONFIGS) - 1:
                            log(f"#{run_attempts} {size}: rate limited (429) - waiting {RATE_LIMIT_WAIT}s before trying next size")
                            sleep_with_telegram(RATE_LIMIT_WAIT, state, run_attempts, run_start_epoch, sizes)
                            break
                        if try_num == 0:
                            log(f"#{run_attempts} {size}: rate limited (429) - waiting {RATE_LIMIT_WAIT}s and retrying")
                            sleep_with_telegram(RATE_LIMIT_WAIT, state, run_attempts, run_start_epoch, sizes)
                            continue
                        log(f"#{run_attempts} {size}: rate limited (429) again - backing off")
                        wait = RETRY_INTERVAL * 3
                        rate_limited_break = True
                        break
                    if err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                        state["last_result"] = "limit exceeded"
                        save_state(state)
                        log(f"#{run_attempts} {size}: service limit exceeded")
                        limit_hits += 1
                        if limit_hits == len(SHAPE_CONFIGS):
                            send_telegram(
                                f"OCI sniper stopped: service limit exceeded for all shapes ({sizes}).\n"
                                f"{err.message}"
                            )
                            set_github_output("done", "true")
                            return
                        break
                    if err.status and err.status >= 500:
                        run_transient += 1
                        state["last_result"] = f"HTTP {err.status} (retrying)"
                        save_state(state)
                        log(f"#{run_attempts} {size}: transient server error ({describe_error(err)}) - continuing")
                        if idx < len(SHAPE_CONFIGS) - 1:
                            sleep_with_telegram(SHAPE_GAP_SECONDS, state, run_attempts, run_start_epoch, sizes)
                        break
                    raise
                except oci.exceptions.RequestException as err:
                    run_transient += 1
                    state["last_result"] = f"{type(err).__name__} (retrying)"
                    save_state(state)
                    log(f"#{run_attempts} {size}: transient network error ({type(err).__name__}) - continuing")
                    if idx < len(SHAPE_CONFIGS) - 1:
                        sleep_with_telegram(SHAPE_GAP_SECONDS, state, run_attempts, run_start_epoch, sizes)
                    break

            if rate_limited_break:
                break
            if inst is None:
                continue

            mask(inst.id)
            log(f"Launch accepted with {size}! Waiting for RUNNING...")
            vm_state = wait_until_running(compute, inst.id)
            if vm_state in ("TERMINATED", "TERMINATING"):
                state["last_result"] = f"reclaimed ({vm_state})"
                save_state(state)
                log(f"Instance went to {vm_state} (capacity reclaimed). Retrying.")
                continue

            ip = public_ip_of(compute, network, inst.id)
            mask(ip)
            ip_text = ip or "(not assigned yet - check the console)"
            state["last_result"] = f"SUCCESS ({vm_state})"
            save_state(state)
            log(f"SUCCESS: instance is {vm_state}. Details sent to Telegram (not logged).")
            send_telegram(
                f"SUCCESS! Your OCI ARM instance is ready.\n\n"
                f"Name:      {DISPLAY_NAME}\n"
                f"Shape:     {SHAPE} ({size})\n"
                f"Region:    {OCI_CONFIG['region']}\n"
                f"State:     {vm_state}\n"
                f"Public IP: {ip_text}\n"
                f"OCID:      {inst.id}\n\n"
                f"Connect:   ssh -i ~/.ssh/id_ed25519 ubuntu@{ip_text}\n"
                f"Attempts:  {state['total_attempts']} total ({run_attempts} this run)\n\n"
                f"The GitHub workflow will now disable itself."
            )
            set_github_output("done", "true")
            return

        if time.time() + wait > deadline:
            log(f"No capacity this run ({run_attempts} cycle(s)). Next scheduled run will retry.")
            save_state(state)
            poll_telegram_once(state, run_attempts, run_start_epoch, sizes, timeout=0)
            if NOTIFY_EACH_RUN:
                elapsed_total = int(time.time()) - int(state.get("started_epoch", run_start_epoch))
                tried_str = ", ".join(f"{cnt}x {shp}" for shp, cnt in run_shape_counts.items()) or "none"
                send_telegram(
                    f"OCI A1 Sniper — Run finished (no VM yet)\n"
                    f"Region: {OCI_CONFIG['region']}\n"
                    f"This run ({run_attempts} cycles): {tried_str}\n"
                    f"Outcomes: {run_cap} no-capacity | {run_429} rate-limits | {run_transient} transient-err\n\n"
                    f"Total tries: {state['total_attempts']} "
                    f"({state['capacity_errors']} no-capacity | {state['rate_limits']} rate-limits)\n"
                    f"Uptime: {format_duration(elapsed_total)}"
                )
            return
        sleep_with_telegram(wait, state, run_attempts, run_start_epoch, sizes)


def main():
    try:
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        msg = describe_error(err) + hint
        send_telegram(f"OCI sniper error: {msg}")
        fail(msg)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        msg = f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}"
        send_telegram(f"OCI sniper config error: {msg}")
        fail(msg)
    except Exception as err:
        msg = f"{type(err).__name__}: {err}"
        send_telegram(f"OCI sniper crashed: {redact(msg)}")
        fail(msg)


if __name__ == "__main__":
    main()
