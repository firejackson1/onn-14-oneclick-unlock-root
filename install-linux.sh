#!/usr/bin/env bash
# [UNTESTED] One-step Linux setup for the Walmart onn. Android 14 Multi-Device Unlock & Root app.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== [UNTESTED] onn. Android 14 Multi-Device Unlock & Root — Linux Setup ==="

chmod +x "$SCRIPT_DIR/run.sh" "$SCRIPT_DIR/onn_oneclick.py" "$SCRIPT_DIR/install-linux.sh"

# 1. Install system packages if adb, fastboot, or tkinter are missing
need_pkgs=0
command -v adb >/dev/null 2>&1 || need_pkgs=1
command -v fastboot >/dev/null 2>&1 || need_pkgs=1
python3 -c "import tkinter" >/dev/null 2>&1 || need_pkgs=1

if [ "$need_pkgs" -eq 1 ]; then
    echo "Installing required Linux packages (adb, fastboot, python3-tk)..."
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update
        sudo apt-get install -y python3 python3-tk adb fastboot
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y python3 python3-tkinter android-tools
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm python tk android-tools
    else
        echo "Warning: Unsupported package manager. Install python3, python3-tk, adb, and fastboot manually."
    fi
else
    echo "[OK] python3, tkinter, adb, and fastboot are already installed."
fi

# 2. Install USB udev rules for recovery Fastbootd (4ee0) and bootloader Fastboot (4ee7)
RULE_FILE="/etc/udev/rules.d/51-onn-fastboot.rules"
if [ ! -f "$RULE_FILE" ]; then
    echo "Installing USB udev rules to $RULE_FILE..."
    sudo tee "$RULE_FILE" >/dev/null <<'EOF'
SUBSYSTEM=="usb", ATTRS{idVendor}=="18d1", ATTRS{idProduct}=="4ee0", MODE="0666"
SUBSYSTEM=="usb", ATTRS{idVendor}=="18d1", ATTRS{idProduct}=="4ee7", MODE="0666"
EOF
    sudo udevadm control --reload-rules
    sudo udevadm trigger
    echo "[OK] Installed and reloaded udev rules."
else
    echo "[OK] udev rules already installed at $RULE_FILE."
fi

# 3. Verify packaged binary integrity offline
echo "Verifying all bundled native binaries against assets/NATIVE_SHA256.json..."
python3 "$SCRIPT_DIR/onn_oneclick.py" --verify-files >/dev/null
echo "[OK] All packaged binaries verified."

# 4. Create clickable .desktop launcher
APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$APPS_DIR"
DESKTOP_CONTENT="[Desktop Entry]
Type=Application
Version=1.0
Name=onn. Android 14 Unlock & Root [UNTESTED]
Comment=[UNTESTED] Multi-device AVB unlock and Magisk v30.7 root wizard for Walmart onn. devices (YOC, jarvis2)
Exec=$SCRIPT_DIR/run.sh
Path=$SCRIPT_DIR
Icon=utilities-terminal
Terminal=false
Categories=Utility;System;
"
printf "%s" "$DESKTOP_CONTENT" > "$APPS_DIR/onn-14-oneclick.desktop"
chmod +x "$APPS_DIR/onn-14-oneclick.desktop"

if [ -d "$HOME/Desktop" ]; then
    printf "%s" "$DESKTOP_CONTENT" > "$HOME/Desktop/Onn-14-Unlock-Root-UNTESTED.desktop"
    chmod +x "$HOME/Desktop/Onn-14-Unlock-Root-UNTESTED.desktop"
    echo "[OK] Created clickable launcher on ~/Desktop/Onn-14-Unlock-Root-UNTESTED.desktop"
fi

echo ""
echo "Setup complete! Launch anytime via:"
echo "  • Desktop icon: 'onn. Android 14 Unlock & Root [UNTESTED]'"
echo "  • Or terminal:  $SCRIPT_DIR/run.sh"
echo "  • Headless CLI: $SCRIPT_DIR/run.sh --cli"
echo "  • Device Scan:  $SCRIPT_DIR/run.sh --scan-compat"
