# 🚚 Container Mover

**Move a Docker container, or a whole Compose / Komodo stack, from one host to another over SSH. The image, config, volumes and bind mounts all come along.**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Docker](https://img.shields.io/badge/docker-required-2496ED)
![Komodo](https://img.shields.io/badge/Komodo-optional-6ea8ff)
![Single file](https://img.shields.io/badge/single%20file-docker__migrate.py-lightgrey)

`docker_migrate.py` inspects a running container and stops it on the source. It streams the image and all its persistent data through your machine to the destination, then recreates the container there with the same settings. The original stays on the source, stopped, so you can roll back.

It can also look up your servers, containers and stacks in [Komodo](https://komo.do). After the move it can point the Komodo Deployment or Stack at the new server, but only when you ask it to.

![Web UI](docs/web-ui.png)

---

## ✨ Features

- **Single containers or whole stacks.** Stack mode moves every container in a Compose project or Komodo Stack. It stops them in reverse dependency order and starts them in `depends_on` order. `docker compose` on the destination still recognises the project.
- **Everything that matters is carried over.** That includes:
  - the exact image, environment, ports, networks (aliases and static IPs), restart policy, healthcheck, tmpfs, labels, devices and capabilities
  - CPU/memory limits, ulimits, sysctls, the log driver and more
- **Data is copied faithfully.** Named and anonymous volumes and bind mounts (folders or single files) are streamed as tar. Numeric ownership and permissions are kept. With the default Debian helper image, xattrs, ACLs and file capabilities are kept too. Each copy is checked by entry count and total bytes.
- **Shared data is copied once.** If the same folder or volume is mounted twice, or shared by several stack services, it's copied once.
- **Pre-flight checks run before any downtime.** The script checks:
  - busy host ports on the destination
  - free disk space
  - static IP clashes or subnet mismatches
  - data that already exists at the destination path

  Nothing is stopped until these pass.
- **Rollback.** If the move fails, the script offers to restart the source container. If the new container doesn't come up, it offers to stop it and restart the original.
- **Optional Komodo integration.** It matches source and destination servers and finds the Deployment or Stack. It then offers to repoint it, with a clear warning first.
- **A local web UI.** You can pick servers, containers and stacks from Komodo and watch the live log in your browser.
- **Careful with credentials.** Passwords stay in memory. They are never written to disk, put on a command line or put in an environment variable.

## 📋 Requirements

| Where | What |
|---|---|
| The machine running the script | Python 3.8+ and `pip install paramiko` |
| Source and destination hosts | Docker, plus an SSH user that can run `docker` (docker group, root, or sudo with or without a password) |
| Network | The script's machine must reach both hosts over SSH. Data is relayed through it. |
| Optional | A Komodo Core URL with an API key and secret |

The helper image (`debian:stable-slim` by default) is pulled on each host. If the destination can't pull it, it's copied over from the source.

## 🚀 Quick start

```bash
pip install paramiko

# 1. See the plan without changing anything
python3 docker_migrate.py --dry-run --dest-host root@docker3 root@docker2 planefence

# 2. Do it
python3 docker_migrate.py --dest-host root@docker3 root@docker2 planefence
```

The script asks for the SSH passwords. Leave them blank to use your SSH key or agent. It then shows the plan and asks before stopping anything.

### Move a whole stack

```bash
python3 docker_migrate.py --move-type stack --stack-name planefence \
    --dest-host root@docker3 root@docker2
```

### Use the web UI

```bash
python3 docker_migrate.py --web            # http://127.0.0.1:8787
```

1. Enter your Komodo URL, API key and secret, then click **Load servers & containers**.
2. Pick what to move and the source and destination servers. The SSH hosts are filled in from Komodo.
3. Enter the SSH credentials, tick **Dry run** first, and click **Start migration**.

## 🔄 How it works

1. **Connect.** Opens SSH to both hosts and works out how to run `docker` there (directly, or with sudo).
2. **Inspect and plan.** Reads `docker inspect` for each container, finds its volumes and bind mounts, measures them and runs the pre-flight checks. It then prints the plan, including the exact `docker create` command.
3. **Prepare.** Fetches the helper image on the destination and creates any missing networks.
4. **Stop.** Stops the container(s) on the source. Downtime starts here.
5. **Copy.** Streams `docker save | docker load` for the image, and tar for each volume or bind mount.
6. **Recreate and start.** Runs `docker create` with the same settings, reconnects extra networks, starts the container and shows the last log lines.
7. **Komodo, optional.** Offers to repoint the Deployment or Stack at the destination server.

The source container is **left stopped, not deleted**. Remove it yourself once you're happy:

```bash
docker rm planefence      # on the source host
```

## ⚠️ Komodo and rollback

When a Deployment's or Stack's server changes, **Komodo deletes it from the old server**. That removes the stopped source container, which is your rollback. So:

- In the terminal, the script asks separately, and the default is **No**.
- With `--yes` (and in the web UI), it only updates Komodo if you pass `--komodo-update` or tick **Point Komodo at the destination**.

You can always leave that off, check the destination, and then change the server in Komodo yourself.

Until Komodo is updated, the stack's compose files still live on the old server. A redeploy from Komodo would bring it back up there.

## 🔐 Security notes

- **SSH host keys.** Unknown host keys need your confirmation, and the fingerprint is shown. With `--yes` they're refused unless you pass `--accept-new-host-keys`. It's better to add the hosts to `~/.ssh/known_hosts` once with `ssh`.
- **Web UI.** It listens on `127.0.0.1` only by default. Every API call needs a random token embedded in the page, and the `Host` and `Origin` headers are checked, so other websites can't drive it. If you bind it to another address with `--web-host`, anyone who can reach it can use it. An SSH tunnel is the safer option.
- **Secrets.**
  - The web UI hands passwords to the migration process through a pipe.
  - For the CLI, prefer the `KOMODO_API_SECRET` env var to `--komodo-api-secret`, because arguments show up in the process list.
  - Environment variables whose value contains a newline can't go through `--env-file`. They're passed with `-e`, and the plan warns about them.

## ⚙️ Options

<details>
<summary><b>All command-line options</b></summary>

| Option | Description |
|---|---|
| `source_host` | Source host: `[user@]host[:port]` |
| `container` | Container name or ID (single-container mode) |
| `--dest-host` | Destination host: `[user@]host[:port]` |
| `--move-type {container,stack}` | Move one container (default) or a whole stack |
| `--stack-name` | Komodo Stack name or Compose project name |
| `--komodo-stack-id` | Komodo Stack id (preferred over the name) |
| `--source-user` / `--dest-user` | SSH usernames |
| `--same-credentials` | Use the source credentials for the destination too |
| `--accept-new-host-keys` | Trust unknown SSH host keys without asking |
| `--dry-run` | Show the plan; change nothing |
| `--yes` | Never prompt; use safe defaults |
| `--compress` | gzip data in transit (slow links) |
| `--pull` | Let the destination pull the image instead of streaming it |
| `--copy-all-binds` | Copy every bind mount without asking |
| `--skip-sensitive-binds` | Never copy system-looking paths (`/etc`, `/usr`, …) |
| `--allow-merge-existing` | Allow copying into a volume or folder that already has data on the destination |
| `--ignore-preflight` | Continue even if pre-flight checks find problems |
| `--idle-timeout N` | Abort a transfer after N seconds without data (default 900) |
| `--helper-image` | Image that provides `tar` (default `debian:stable-slim`) |
| `--komodo-url` / `--komodo-api-key` / `--komodo-api-secret` | Komodo connection (or `KOMODO_URL`, `KOMODO_API_KEY`, `KOMODO_API_SECRET`) |
| `--komodo-insecure` | Skip Komodo TLS verification (or `KOMODO_INSECURE=1`) |
| `--komodo-source-server` / `--komodo-dest-server` | Komodo server id or name, instead of matching by host |
| `--komodo-required` | Fail if Komodo is unavailable or can't match the servers |
| `--komodo-update` | With `--yes`: repoint the Komodo Deployment or Stack after the move |
| `--no-komodo-update` | Never update Komodo |
| `--no-komodo` | Don't use Komodo at all |
| `--web` | Start the web UI |
| `--web-host` / `--web-port` | Web UI address (default `127.0.0.1:8787`) |
| `--web-allowed-hosts` | Extra `host[:port]` names the web UI may be browsed under |

</details>

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (or dry run finished) |
| `1` | Failed or aborted. If the source was stopped, you were offered a restart. |
| `2` | Moved, but a container isn't running on the destination, or the Komodo update failed |
| `130` | Interrupted with Ctrl+C |

## 🚫 Not carried over

- Container logs and exec history
- GPU requests (`--gpus`). Add them manually.
- Containers that share another container's network (`--network container:…`)
- Legacy `--link` settings
- Data in volumes that use a non-local driver or driver options. The volume is recreated with the same driver and options, but its data isn't copied.

Always look over the `docker create` command in the plan before confirming.

## 🧰 Troubleshooting

| Message | What to do |
|---|---|
| `Unknown SSH host key … Refusing to trust it automatically` | Run `ssh user@host` once to add it to `known_hosts`, or pass `--accept-new-host-keys` (web UI: **Trust unknown SSH host keys**). |
| `!! PRE-FLIGHT: host port … is already used` | Free the port on the destination, or change the mapping first. |
| `… already exists on the destination … Refusing to merge` | Remove or rename the destination data, or pass `--allow-merge-existing` if merging is intended. |
| `A sudo password is required` | Enter the sudo password (web UI: the sudo fields). It defaults to the SSH password. |
| Transfer stalls | Check the network, or raise `--idle-timeout`. |

## 📁 Project layout

```
container_mover/
├── docker_migrate.py      # the tool (CLI + web UI, single file)
├── komodo-client.json     # Komodo API (OpenAPI) reference used during development
├── review/                # code review and change log
├── backup/                # original version of the script
└── docs/web-ui.png        # screenshot
```
