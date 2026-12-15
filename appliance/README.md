# AI Box Appliance & Deployment Guide

This directory contains the systemd unit, NixOS appliance configuration, and VM build script for running AI Box as a sealed, minimal local appliance.

## Option 1: Run the MVP Locally (Development / Workstation)

1. Build and run the Rust daemon from the repository root:
   ```bash
   cargo build --release
   cargo run
   ```
   By default, the daemon listens on `http://127.0.0.1:8080` (configurable via `AIBOX_ADDR`), serves the Web UI at `/`, and stores state under `data/`.

2. Use the Python CLI (`cli/aibox`, stdlib-only):
   ```bash
   ./cli/aibox status
   ./cli/aibox run "write a note in sandbox"
   ./cli/aibox approvals
   ./cli/aibox approve <id>
   ./cli/aibox audit
   ./cli/aibox undo <snapshot_id>
   ./cli/aibox memory add user_name "Alice"
   ./cli/aibox memory list
   ```
   Point the CLI at a non-default address via `--url http://host:port` or `AIBOX_URL=...`.

## Option 2: Install as a Sandboxed systemd Service (Linux Host)

1. Copy the compiled daemon binary to `/usr/local/bin/aibox-daemon`.
2. Create the service user and state directory:
   ```bash
   sudo useradd --system --home /var/lib/aibox --shell /usr/sbin/nologin aibox
   sudo mkdir -p /var/lib/aibox /etc/aibox
   sudo chown -R aibox:aibox /var/lib/aibox
   ```
3. Install and enable `appliance/aibox.service`:
   ```bash
   sudo cp appliance/aibox.service /etc/systemd/system/aibox.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now aibox
   ```
   `aibox.service` enforces `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, and restricts writes strictly to `/var/lib/aibox`.

## Option 3: Build & Run the Sealed NixOS VM Appliance

1. Review `appliance/configuration.nix`:
   - Headless (no X11/Wayland/audio/printing)
   - Immutable/read-only Nix store
   - LUKS2 encrypted data volume mounted at `/var/lib/aibox` (`AIBOX_DATA_CRYPT`)
   - Firewall allowing TCP `8080` only from loopback and RFC1918 local subnets

2. Build and boot the VM image (requires `nixos-generators` and `qemu`):
   ```bash
   ./appliance/build-vm.sh build-qcow2
   ./appliance/build-vm.sh run
   ```
   QEMU forwards `127.0.0.1:8080` on the host to port `8080` inside the VM.

3. From the host, create an SSH tunnel and open the Web UI with the API token:
   ```bash
   ssh -L 8080:127.0.0.1:8080 user@vm
   ```
   Then open `http://127.0.0.1:8080/#token=<contents of /var/lib/aibox/api.token>`.
