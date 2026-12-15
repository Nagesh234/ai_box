# Minimal NixOS Appliance Configuration for AI Box
# Features:
# - Headless / no desktop environment
# - Immutable / read-only root style (impermanence/tmpfs root or read-only /etc & /usr)
# - Encrypted LUKS data volume mounted at /var/lib/aibox
# - Hardened systemd service for the Rust AI Box daemon
# - Strict firewall allowing only the control port (8080) from local subnet

{ config, pkgs, lib, ... }:

{
  system.stateVersion = "24.05";
  networking.hostName = "aibox-appliance";

  # Headless appliance: disable X11/Wayland, sound, and printing
  services.xserver.enable = false;
  sound.enable = false;
  hardware.pulseaudio.enable = false;
  services.printing.enable = false;

  # Immutable / Read-Only Root Style
  # NixOS /nix/store is read-only by default; keep / read-only where possible
  # and persist state strictly on the encrypted data volume (/var/lib/aibox).
  boot.readOnlyNixStore = true;

  # Encrypted Data Volume (LUKS2) for audit logs, snapshots, sandbox, and memory.enc
  boot.initrd.luks.devices."aibox-data" = {
    device = "/dev/disk/by-label/AIBOX_DATA_CRYPT";
    allowDiscards = true;
  };

  fileSystems."/var/lib/aibox" = {
    device = "/dev/mapper/aibox-data";
    fsType = "ext4";
    options = [ "noatime" "nodev" "nosuid" "noexec" ];
  };

  # Dedicated unprivileged service user
  users.users.aibox = {
    isSystemUser = true;
    group = "aibox";
    home = "/var/lib/aibox";
    createHome = true;
  };
  users.groups.aibox = {};

  # Firewall: deny everything by default, allow control port 8080 only from RFC1918 local subnets
  networking.firewall = {
    enable = true;
    allowedTCPPorts = [ ];
    extraCommands = ''
      # Allow AI Box control plane (8080) from local subnets & loopback only
      iptables -A nixos-fw -i lo -p tcp --dport 8080 -j ACCEPT
      iptables -A nixos-fw -s 192.168.0.0/16 -p tcp --dport 8080 -j ACCEPT
      iptables -A nixos-fw -s 10.0.0.0/8 -p tcp --dport 8080 -j ACCEPT
      iptables -A nixos-fw -s 172.16.0.0/12 -p tcp --dport 8080 -j ACCEPT
    '';
    extraStopCommands = ''
      iptables -D nixos-fw -i lo -p tcp --dport 8080 -j ACCEPT || true
      iptables -D nixos-fw -s 192.168.0.0/16 -p tcp --dport 8080 -j ACCEPT || true
      iptables -D nixos-fw -s 10.0.0.0/8 -p tcp --dport 8080 -j ACCEPT || true
      iptables -D nixos-fw -s 172.16.0.0/12 -p tcp --dport 8080 -j ACCEPT || true
    '';
  };

  # AI Box Rust Daemon Systemd Service
  systemd.services.aibox = {
    description = "AI Box Local Agent Appliance Daemon";
    wantedBy = [ "multi-user.target" ];
    after = [ "network-online.target" "var-lib-aibox.mount" ];
    requires = [ "var-lib-aibox.mount" ];

    environment = {
      AIBOX_ADDR = "127.0.0.1:8080";
      AIBOX_DATA_DIR = "/var/lib/aibox";
      AIBOX_WEBUI_DIR = "/usr/local/share/aibox/webui";
    };

    serviceConfig = {
      Type = "simple";
      User = "aibox";
      Group = "aibox";
      WorkingDirectory = "/var/lib/aibox";
      ExecStart = "/usr/local/bin/aibox-daemon";

      # Systemd Sandboxing
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ReadWritePaths = [ "/var/lib/aibox" ];
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectControlGroups = true;
      RestrictNamespaces = true;
      RestrictSUIDSGID = true;
      LockPersonality = true;
      PrivateDevices = true;
      RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
      # IPAddressDeny=any also blocks AIBOX_CLOUD_URL; add a model host to IPAddressAllow when needed.
      IPAddressDeny = "any";
      IPAddressAllow = "127.0.0.1";

      Restart = "on-failure";
      RestartSec = "3s";
    };
  };

  # Minimal operational tools
  environment.systemPackages = with pkgs; [
    python3
    curl
    jq
    cryptsetup
  ];
}
