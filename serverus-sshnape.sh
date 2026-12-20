#!/bin/bash

# =============================================================================
# Serverus SSHnape - secure a VPS with one command
# =============================================================================
# Usage: ./serverus-sshnape.sh <ip-or-domain>           log in as root
#        ./serverus-sshnape.sh <user>@<ip-or-domain>    log in as a user with sudo
#
# For Debian servers (12 or newer). Ubuntu works but is not recommended. This script will:
#   1. Get in with the account's password, or with an SSH key you paste
#   2. Keep one SSH key for this server: a new one, or the one you pasted
#   3. Remember the server's key in ~/.ssh/config, so `ssh <user>@<ip>` works
#   4. Harden SSH (disable password auth, root is key-only). Logging in as root,
#      it offers to create a user with sudo; root then can't log in at all
#   5. Setup UFW firewall, including the Docker bypass fix
#   6. Install and configure Fail2ban, with week-long bans for repeat offenders
#   7. Setup time sync
#   8. Add a swap file if there is no swap
#   9. Cap journal and Docker log sizes
#  10. Harden kernel network settings
#  11. Install pending security updates, then keep doing it automatically,
#      rebooting at 04:00 UTC when needed
#  12. Configure security auditing
#  13. Lock root password
#  14. Send critical alerts to Telegram, if you say yes when asked. One bot
#      serves all your servers: /status, /servers, /reboot, /shutdown, /remove
#  15. Put the server behind a Cloudflare Tunnel, if you say yes when asked:
#      80 and 443 closed, sites reachable through Cloudflare only
# =============================================================================

set -e

# -----------------------------------------------------------------------------
# Colors and formatting
# -----------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

# -----------------------------------------------------------------------------
# Helper functions
# -----------------------------------------------------------------------------
print_step() {
    echo -e "\n${BOLD}$1${NC}"
}

print_success() {
    echo -e "${GREEN}✔${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}⚠${NC} $1"
}

print_error() {
    echo -e "${RED}✖${NC} $1"
}

# -----------------------------------------------------------------------------
# Validate arguments
# -----------------------------------------------------------------------------
usage() {
    echo "Usage: ./serverus-sshnape.sh [user@]<ip-or-domain>"
    echo "Without user@ it logs in as root, or as the user it logged in as last time."
    echo "Everything else is asked along the way."
}

SERVER=""

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            usage
            print_error "Unknown option: $1"
            exit 1
            ;;
        *)
            [ -n "$SERVER" ] && { usage; print_error "Unexpected argument: $1"; exit 1; }
            SERVER="$1"
            shift
            ;;
    esac
done

if [ -z "$SERVER" ]; then
    usage
    print_error "Missing server address"
    exit 1
fi

# user@address logs in as that user, who needs sudo there. Just the address:
# root, or whoever this script logged in as last time (looked up below).
LOGIN_USER=""
if [[ "$SERVER" == *@* ]]; then
    LOGIN_USER="${SERVER%@*}"
    SERVER="${SERVER##*@}"
    if ! [[ "$LOGIN_USER" =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]]; then
        usage
        print_error "Not a user name: $LOGIN_USER"
        exit 1
    fi
fi

if ! [[ "$SERVER" =~ ^[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?$ ]]; then
    usage
    print_error "Not an address: $SERVER (an IP or domain, with or without user@ in front)"
    exit 1
fi

# Create a safe name for the SSH key (replace dots and special chars). One key
# per server, whoever you log in as.
KEY_NAME="vps_$(echo "$SERVER" | sed 's/[^a-zA-Z0-9]/_/g')"
KEY_PATH="$HOME/.ssh/${KEY_NAME}"

# The block this script keeps in ~/.ssh/config says who it logged in as last
# time. Once root login is off, a plain re-run still knows how to get in.
SSH_CONFIG="$HOME/.ssh/config"
BEGIN_MARKER="# BEGIN serverus-sshnape: $SERVER"
END_MARKER="# END serverus-sshnape: $SERVER"
SAVED_USERS=""
if [ -f "$SSH_CONFIG" ]; then
    SAVED_USERS=$(awk -v begin="$BEGIN_MARKER" -v end="$END_MARKER" '
        $0 == begin { inblock = 1; next }
        $0 == end { inblock = 0 }
        inblock && $1 == "Match" && $2 == "host" && $4 == "user" { print $5; exit }' "$SSH_CONFIG")
    [[ "$SAVED_USERS" =~ ^[A-Za-z_][A-Za-z0-9_.,-]*$ ]] || SAVED_USERS=""
fi
if [ -z "$LOGIN_USER" ]; then
    LOGIN_USER="${SAVED_USERS%%,*}"
    LOGIN_USER="${LOGIN_USER:-root}"
    if [ "$LOGIN_USER" != root ]; then
        echo "Logging in as $LOGIN_USER, as last time. As someone else: ./serverus-sshnape.sh user@$SERVER"
        echo ""
    fi
fi

# Reuse one TCP connection for every check we make. Without this the script
# opens a fresh connection per step and trips the very `ufw limit 22/tcp` rule
# it just installed (6 connections in 30s = blocked), and then fails its own
# verification. %C is a short hash - a long ControlPath overflows the ~104 char
# unix socket limit on macOS.
SSH_MUX=(-o ControlMaster=auto -o "ControlPath=$HOME/.ssh/.serverus-sshnape-%C" -o ControlPersist=120)

# Every user we opened a shared connection as: root, then the user made for you
MUX_USERS="$LOGIN_USER"
# What the terminal was like before a hidden paste, to put it back
TTY_STATE=""

close_mux() {
    local mux_user
    for mux_user in $MUX_USERS; do
        ssh "${SSH_MUX[@]}" -O exit "$mux_user@$SERVER" 2>/dev/null || true
    done
    rm -f "$HOME"/.ssh/.serverus-sshnape-* 2>/dev/null || true
}

cleanup() {
    [ -z "$TTY_STATE" ] || stty "$TTY_STATE" 2>/dev/null || true
    close_mux
}
trap cleanup EXIT

mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"

# Asked up front, so everything interactive happens before the long part.
TELEGRAM=""
TG_TOKEN=""
TG_CHAT=""
TG_NAME=""
# One bot serves all your servers. It is remembered on this machine, so the
# next server takes one keypress instead of a trip to BotFather.
TG_SAVED="$HOME/.config/serverus-sshnape/telegram"

# The token reaches curl on stdin, not in its arguments, where `ps` shows it
tg_api() {
    local method="$1"
    shift
    curl -s --max-time 10 "$@" -K - <<< "url = \"https://api.telegram.org/bot$TG_TOKEN/$method\""
}

tg_bot_name() {
    tg_api getMe | grep -oE '"username":"[^"]+"' | head -1 | cut -d'"' -f4
}

echo "Telegram alerts: logins from new IPs, changed SSH keys/users/cron, new open ports,"
echo "full disk, OOM kills, reboots. /status answers with a health check. Free."
echo "One bot is enough for all your servers."
read -rp "Set up Telegram alerts? (y/n) [n]: " want_telegram
if [ "$want_telegram" = "y" ] || [ "$want_telegram" = "Y" ]; then
    TELEGRAM=1
    BOT_NAME=""

    # The bot from an earlier run, if it still works
    if [ -r "$TG_SAVED" ]; then
        { read -r TG_TOKEN; read -r TG_CHAT; } < "$TG_SAVED" || true
        if [[ "$TG_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] && [[ "$TG_CHAT" =~ ^-?[0-9]+$ ]]; then
            BOT_NAME=$(tg_bot_name || true)
        fi
        if [ -n "$BOT_NAME" ]; then
            read -rp "Add this server to your bot @$BOT_NAME? (y/n) [y]: " reuse_bot
            if [ "$reuse_bot" = "n" ] || [ "$reuse_bot" = "N" ]; then
                BOT_NAME=""
            fi
        else
            print_warning "The bot remembered in $TG_SAVED did not answer. Setting one up again."
        fi
        if [ -z "$BOT_NAME" ]; then
            TG_TOKEN=""
            TG_CHAT=""
        fi
    fi

    if [ -z "$BOT_NAME" ]; then
        echo "New bot: message @BotFather in Telegram, send /newbot, paste the token here."
        echo "A bot you already have: in @BotFather send /mybots, pick the bot, tap API Token,"
        echo "paste it here. Servers share a bot without trouble."
        # Hidden, so it stays out of the terminal scrollback
        read -rsp "Bot token: " TG_TOKEN
        echo ""

        if ! [[ "$TG_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]]; then
            print_error "Not a bot token (expected 123456789:ABC...)"
            exit 1
        fi

        BOT_NAME=$(tg_bot_name || true)
        if [ -z "$BOT_NAME" ]; then
            print_error "Telegram rejected the token"
            exit 1
        fi

        # The bot can't message you until you've messaged it - and that first
        # message is also how we learn your chat id.
        echo "Now send any message to @$BOT_NAME (waiting up to 2 minutes)"
        for _ in $(seq 1 60); do
            TG_CHAT=$(tg_api getUpdates | \
                grep -oE '"chat":\{"id":-?[0-9]+' | tail -1 | grep -oE -- '-?[0-9]+$' || true)
            [ -n "$TG_CHAT" ] && break
            sleep 2
        done
        if [ -z "$TG_CHAT" ]; then
            print_error "No message arrived. Run again to retry."
            echo "  A server set up with an older version of this script takes the bot's messages"
            echo "  for itself. Run this script on that server once more (answer n to the"
            echo "  questions), then it shares."
            exit 1
        fi
    fi

    # The name is how you tell servers apart: every alert starts with it, and
    # commands take it (/status web1).
    echo "Name for this server in Telegram, like web1. Alerts start with it, commands take it."
    read -rp "Server name [Enter: the server's hostname, or the name it has now]: " TG_NAME
    TG_NAME=$(printf '%s' "$TG_NAME" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9._-]+/-/g; s/^-+//; s/-+$//' | cut -c1-32)

    # Proves the bot can send to this chat, not just receive
    if ! tg_api sendMessage -f -o /dev/null \
        --data-urlencode "chat_id=$TG_CHAT" \
        --data-urlencode "text=Hello! Setting up ${TG_NAME:-a server} now. Its alerts will arrive here, and you'll get a message when it's done."; then
        print_error "Could not send a message to this chat"
        exit 1
    fi
    print_success "Telegram: @$BOT_NAME said hello"

    mkdir -p "$(dirname "$TG_SAVED")"
    ( umask 077; printf '%s\n%s\n' "$TG_TOKEN" "$TG_CHAT" > "$TG_SAVED" )
    chmod 600 "$TG_SAVED"
    echo "  Bot remembered in ~${TG_SAVED#"$HOME"} (only you can read it) for your next server."
fi

# Asked up front as well. The token is hidden like Telegram's, and reaches the
# server the same way: on stdin, never in a command line.
CF_TOKEN=""
echo ""
echo "Cloudflare Tunnel: visitors reach your sites through Cloudflare. Free DDoS protection,"
echo "and the server's IP stays out of DNS. Ports 80 and 443 get closed: the tunnel becomes"
echo "the only way in besides SSH. Needs a free Cloudflare account with your domain on it."
read -rp "Set up a Cloudflare Tunnel? (y/n) [n]: " want_tunnel
if [ "$want_tunnel" = "y" ] || [ "$want_tunnel" = "Y" ]; then
    echo "Get the token, it takes a minute:"
    echo "  1. Open https://dash.cloudflare.com and go to Networking > Tunnels > Create Tunnel."
    echo "  2. Give it a name, this server's for example, and click Create Tunnel."
    echo "  3. The page shows commands to install and run cloudflared. Don't run them, this"
    echo "     script does that part. The token is the long eyJ... text at the end of the"
    echo "     command: copy it, or just copy the whole command. The operating system you"
    echo "     pick on that page doesn't matter."
    echo "  4. Leave the page open. Once this script is done it shows the tunnel as connected,"
    echo "     and you click Continue."
    echo "Paste it below and press Enter. It stays hidden, so nothing shows as you paste."
    read -rsp "Tunnel token: " CF_INPUT
    echo ""

    # A token is base64 of a small JSON object, so it always starts with eyJ
    CF_TOKEN=$(printf '%s\n' "$CF_INPUT" | grep -oE 'eyJ[A-Za-z0-9+/_=-]{80,}' | tail -1 || true)
    CF_INPUT=""
    if [ -z "$CF_TOKEN" ]; then
        print_error "Not a tunnel token (expected eyJ... about 180 characters)"
        exit 1
    fi
    print_success "Tunnel token read. Whether it works shows once the server connects with it."
fi


# -----------------------------------------------------------------------------
# SSH key
# -----------------------------------------------------------------------------
print_step "Key"

# Everything this machine remembers about the server: every known_hosts line
# for it (all key types, hashed entries, [ip]:port entries from a custom SSH
# port) and every key file for it, including .backup copies.
forget_server() {
    local port
    ssh-keygen -R "$SERVER" >/dev/null 2>&1 || true
    for port in $(grep -oE "(^|,)\[$(echo "$SERVER" | sed 's/\./\\./g')\]:[0-9]+" "$HOME/.ssh/known_hosts" 2>/dev/null | sed 's/.*\]://' | sort -u); do
        ssh-keygen -R "[$SERVER]:$port" >/dev/null 2>&1 || true
    done
    rm -f "$KEY_PATH" "${KEY_PATH}.pub" "$KEY_PATH".backup.* "${KEY_PATH}".pub.backup.*
}

make_key() {
    ssh-keygen -t ed25519 -f "$KEY_PATH" -N "" -C "serverus-sshnape-$SERVER" -q
}

# Runs a command on the server over the shared connection, as who we log in as
ssh_login() {
    ssh -i "$KEY_PATH" "${SSH_MUX[@]}" -o PasswordAuthentication=no -o ConnectTimeout=10 "$LOGIN_USER@$SERVER" "$@"
}

# One look at the server before any question is asked. It tells us whether the
# key we already have still gets in, and whether the server's host key changed.
# BatchMode stops at the host key check or at auth, so this never prompts.
PROBE_ARGS=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10)
[ -f "$KEY_PATH" ] && PROBE_ARGS+=(-i "$KEY_PATH" -o IdentitiesOnly=yes)
PROBE_STATUS=0
PROBE_OUTPUT=$(ssh "${PROBE_ARGS[@]}" "$LOGIN_USER@$SERVER" true 2>&1) || PROBE_STATUS=$?

# How we get in:
#   saved     the key from an earlier run still logs in, nothing to ask
#   agent     no key for this server yet, but ssh got in with a key of yours
#   password  the account's password, typed once
#   paste     an SSH key you already have, pasted
# The last two are a question further down.
GET_IN=""
key_choice=""
if [ -f "$KEY_PATH" ] && [ "$PROBE_STATUS" -eq 0 ]; then
    GET_IN="saved"
    print_success "Key: $KEY_PATH"
elif [ -f "$KEY_PATH" ]; then
    echo "Key exists at $KEY_PATH."
    if echo "$PROBE_OUTPUT" | grep -q "Permission denied"; then
        echo "$LOGIN_USER@$SERVER does not accept it."
    fi
    echo "  a) Reuse it"
    echo "  b) Start fresh (reinstalled server): delete every key for $SERVER"
    echo "     ($KEY_PATH, .pub, old .backup copies) and remove every $SERVER"
    echo "     line from ~/.ssh/known_hosts"
    while [ "$key_choice" != "a" ] && [ "$key_choice" != "b" ]; do
        read -rp "a or b: " key_choice
        key_choice=$(echo "$key_choice" | tr 'AB' 'ab')
    done
    # Refused rather than unknown: the server showed the host key we know, so
    # it was not reinstalled. The key may still be how another user gets in.
    if [ "$key_choice" = "b" ] && echo "$PROBE_OUTPUT" | grep -q "Permission denied"; then
        print_warning "$SERVER shows the same host key as last time, so it was not reinstalled."
        echo "  If this key is how another user gets in there (root?) and password login is"
        echo "  off, deleting it can leave you with no way back in."
        read -rp "Delete it anyway? (y/n): " delete_anyway
        if [ "$delete_anyway" != "y" ] && [ "$delete_anyway" != "Y" ]; then
            key_choice="a"
        fi
    fi
    if [ "$key_choice" = "b" ]; then
        forget_server
        print_success "Old keys and known_hosts lines for $SERVER removed"
    else
        print_success "Key: $KEY_PATH"
    fi
elif [ "$PROBE_STATUS" -eq 0 ]; then
    GET_IN="agent"
fi

# -----------------------------------------------------------------------------
# Check the server's host key against known_hosts
# -----------------------------------------------------------------------------
# A reinstalled VPS comes back with a new host key, and ssh refuses to connect
# until the old one is removed. Catch that before asking for the password
# instead of failing on it. Starting fresh above already removed it.
if [ "$key_choice" != "b" ] && echo "$PROBE_OUTPUT" | grep -q "REMOTE HOST IDENTIFICATION HAS CHANGED"; then
    print_warning "$SERVER has a different host key than last time."
    echo "  Expected after a reinstall. If you did not reinstall it, someone may be"
    echo "  intercepting the connection - stop here."
    read -rp "Reinstalled it? Forget the old host key? (y/n): " forget_hostkey
    if [ "$forget_hostkey" != "y" ] && [ "$forget_hostkey" != "Y" ]; then
        print_error "Stopped. Nothing was changed."
        exit 1
    fi
    ssh-keygen -R "$SERVER" >/dev/null 2>&1
    print_success "Old host key removed from ~/.ssh/known_hosts"
fi

# -----------------------------------------------------------------------------
# Get in: the password, or an SSH key you already have
# -----------------------------------------------------------------------------
if [ -z "$GET_IN" ]; then
    # A refusal lists what the server takes: "Permission denied (publickey)".
    # No password in the list: asking for one would be pointless.
    AUTH_LIST=$(echo "$PROBE_OUTPUT" | grep -oE 'Permission denied \([^)]*\)' | head -1)
    if [ -n "$AUTH_LIST" ] && ! echo "$AUTH_LIST" | grep -qE 'password|keyboard-interactive'; then
        echo "$LOGIN_USER@$SERVER takes SSH keys only, no password."
        if [ "$LOGIN_USER" = root ]; then
            echo "Root login turned off there? Then stop here (Ctrl-C) and log in as your user:"
            echo "  ./serverus-sshnape.sh user@$SERVER"
        fi
        GET_IN="paste"
    else
        echo "How do you get in as $LOGIN_USER@$SERVER?"
        echo "  a) With the password of $LOGIN_USER"
        echo "  b) With an SSH key you already have: you paste the private key"
        get_choice=""
        while [ "$get_choice" != "a" ] && [ "$get_choice" != "b" ]; do
            read -rp "a or b: " get_choice
            get_choice=$(echo "$get_choice" | tr 'AB' 'ab')
        done
        GET_IN="password"
        [ "$get_choice" = "a" ] || GET_IN="paste"
    fi
fi

drain_input() {
    local rest
    while IFS= read -r -t 1 rest; do :; done
}

# Reads a pasted private key into PASTED without showing it. Echo goes off for
# the whole paste, not line by line: between two hidden reads the terminal
# shows whatever is still arriving.
read_pasted_key() {
    local line complete=""
    PASTED=""
    # Off before the first word of the prompt, not after it
    TTY_STATE=$(stty -g 2>/dev/null || true)
    [ -z "$TTY_STATE" ] || stty -echo 2>/dev/null || true
    echo "Paste the private key, everything from -----BEGIN to -----END, then press Enter."
    echo "It stays hidden: nothing shows as you paste."
    while IFS= read -r line || [ -n "$line" ]; do
        line=$(printf '%s' "$line" | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        if [ -z "$PASTED" ]; then
            case "$line" in
                "-----BEGIN "*"PRIVATE KEY-----"*) ;;
                *) break ;;
            esac
        fi
        PASTED+="$line"$'\n'
        case "$line" in
            *"-----END "*"PRIVATE KEY-----") complete=1; break ;;
        esac
    done
    # Swallow what else arrives, until a second of silence. After a key: the
    # Enter pressed on top of a paste that ended in one already, which would
    # answer the next question. After something that is no key: the rest of
    # it, which would land in your shell as commands once this script is gone.
    drain_input
    [ -n "$complete" ] || PASTED=""
    PASTED=${PASTED%$'\n'}
    [ -z "$TTY_STATE" ] || stty "$TTY_STATE" 2>/dev/null || true
    TTY_STATE=""
    echo ""

    # Pasted as one line, the line breaks turned into spaces: put them back
    if [ "$(printf '%s' "$PASTED" | grep -c .)" -eq 1 ]; then
        PASTED=$(printf '%s' "$PASTED" | awk '{
            if (!match($0, /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/)) exit
            head = substr($0, RSTART, RLENGTH); rest = substr($0, RSTART + RLENGTH)
            if (!match(rest, /-----END [A-Z0-9 ]*PRIVATE KEY-----/)) exit
            tail = substr(rest, RSTART, RLENGTH); body = substr(rest, 1, RSTART - 1)
            gsub(/[[:space:]]+/, "\n", body); sub(/^\n/, "", body); sub(/\n$/, "", body)
            print head; print body; print tail
        }')
    fi
}

# The pasted key becomes this server's key: checked, tried on the server, and
# only then saved where a key made by this script would be.
use_pasted_key() {
    local tmp pub="" old_pub stamp err locked=""
    read_pasted_key
    if [ -z "$PASTED" ]; then
        print_error "That was not a private key. Nothing was saved or changed."
        echo "  It starts with -----BEGIN OPENSSH PRIVATE KEY----- and ends with -----END"
        echo "  OPENSSH PRIVATE KEY-----. The line starting with ssh-ed25519 or ssh-rsa is"
        echo "  the public half, which won't do."
        exit 1
    fi

    # In ~/.ssh and named like the connection sockets: gone when the script
    # exits, however it exits. mktemp makes it readable by you only.
    tmp=$(mktemp "$HOME/.ssh/.serverus-sshnape-key.XXXXXX")
    printf '%s\n' "$PASTED" > "$tmp"
    PASTED=""

    if ! pub=$(ssh-keygen -y -P "" -f "$tmp" 2>/dev/null); then
        pub=""
        if ssh-keygen -y -P "" -f "$tmp" 2>&1 | grep -qi "passphrase"; then
            locked=1
            echo "This key has a passphrase. The copy kept here is saved without one, like the"
            echo "keys this script makes: it has to work with nobody there to type it."
            ssh-keygen -p -N "" -f "$tmp" > /dev/null || true
            pub=$(ssh-keygen -y -P "" -f "$tmp" 2>/dev/null) || pub=""
        fi
    fi
    if [ -z "$pub" ]; then
        rm -f "$tmp"
        if [ -n "$locked" ]; then
            print_error "Wrong passphrase. Nothing was saved or changed."
        else
            print_error "ssh can't read this as a private key. Nothing was saved or changed."
            echo "  Copy it again, all of it, from -----BEGIN to -----END."
        fi
        exit 1
    fi
    pub=$(echo "$pub" | awk '{print $1, $2}')

    # A connection of its own, with this key and nothing else
    if ! err=$(ssh -i "$tmp" -o IdentitiesOnly=yes -o BatchMode=yes -o ControlPath=none \
            -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$LOGIN_USER@$SERVER" true 2>&1 < /dev/null); then
        rm -f "$tmp"
        print_error "$LOGIN_USER@$SERVER did not let this key in. Nothing was saved or changed."
        echo "$err" | grep -vE '^\s*$|^Warning: Permanently added' | tail -2 | sed 's/^/  /'
        echo "  Check the address, and that this is the key of $LOGIN_USER."
        if [ "$LOGIN_USER" = root ]; then
            echo "  Root login turned off there? Log in as your user: ./serverus-sshnape.sh user@$SERVER"
        fi
        exit 1
    fi

    # A different key in its place is moved aside, never deleted
    if [ -f "$KEY_PATH" ]; then
        old_pub=$(ssh-keygen -y -P "" -f "$KEY_PATH" 2>/dev/null | awk '{print $1, $2}') || old_pub=""
        if [ "$old_pub" != "$pub" ]; then
            stamp=$(date +%s)
            mv "$KEY_PATH" "$KEY_PATH.backup.$stamp"
            [ ! -f "$KEY_PATH.pub" ] || mv "$KEY_PATH.pub" "$KEY_PATH.pub.backup.$stamp"
            echo "  The key that was there is now $KEY_PATH.backup.$stamp"
        fi
    fi
    mv -f "$tmp" "$KEY_PATH"
    chmod 600 "$KEY_PATH"
    echo "$pub serverus-sshnape-$SERVER" > "$KEY_PATH.pub"
    chmod 644 "$KEY_PATH.pub"
    # An Enter that came late, while the key was being tried
    drain_input
    print_success "Key gets in. Saved as $KEY_PATH, readable by you only"
}

if [ "$GET_IN" = "paste" ]; then
    use_pasted_key
elif [ "$GET_IN" = "password" ] || [ "$GET_IN" = "agent" ]; then
    # A key made just now can't be on the server yet. -f skips ssh-copy-id's
    # test for that: it logs in to see, and another key of yours getting in
    # looks to it like this one being installed already.
    COPY_ARGS=()
    if [ ! -f "$KEY_PATH" ]; then
        make_key
        COPY_ARGS=(-f)
        print_success "New key: $KEY_PATH"
    fi
    # ssh-copy-id logs in the way ssh does: with a key of yours if one gets in,
    # with the password if not
    if [ "$GET_IN" = "agent" ]; then
        echo "ssh already gets in as $LOGIN_USER@$SERVER with a key of yours. Adding this one next to it."
    else
        echo "Password of $LOGIN_USER (asked once):"
    fi

    set +e
    COPY_OUTPUT=$(ssh-copy-id "${COPY_ARGS[@]}" -i "$KEY_PATH" -o StrictHostKeyChecking=accept-new "$LOGIN_USER@$SERVER" 2>&1)
    COPY_STATUS=$?
    set -e

    if [ $COPY_STATUS -ne 0 ]; then
        print_error "Could not copy the key to $LOGIN_USER@$SERVER"
        echo "$COPY_OUTPUT" | grep -vE '^\s*$|^/usr/bin/ssh-copy-id|^INFO:' | sed 's/^/  /'
        echo "  Check the address, the password, and that $LOGIN_USER may log in with a password."
        echo "  No password login there? Run again and paste an SSH key that gets in."
        if [ "$LOGIN_USER" = root ]; then
            echo "  Root login turned off there? Log in as your user: ./serverus-sshnape.sh user@$SERVER"
        fi
        exit 1
    fi
fi

# -----------------------------------------------------------------------------
# Test SSH key authentication
# -----------------------------------------------------------------------------
if ! ssh_login "echo ok" < /dev/null &> /dev/null; then
    print_error "Key login failed. Nothing was changed; whatever got you in before still does."
    echo "  Check ~/.ssh/authorized_keys of $LOGIN_USER on the server."
    exit 1
fi

print_success "Key login works"

# -----------------------------------------------------------------------------
# Update local SSH config
# -----------------------------------------------------------------------------

# Who the key is for in ~/.ssh/config: who you log in as - and root next to
# them, if root was in there and stays allowed to log in.
config_users() {
    local users="$LOGIN_USER"
    if [ "$LOGIN_USER" != root ] && [ -z "$DISABLE_ROOT" ] && [[ ",$SAVED_USERS," == *,root,* ]]; then
        users="$users,root"
    fi
    echo "$users"
}

# Writes the block for this server. Called again when who you log in as
# changes along the way; does nothing when the block already says so.
SSH_CONFIG_USERS=""
SSH_CONFIG_UNMANAGED=""
sync_ssh_config() {
    local users
    users=$(config_users)
    if [ "$users" = "$SSH_CONFIG_USERS" ] || [ -n "$SSH_CONFIG_UNMANAGED" ]; then
        return 0
    fi

    touch "$SSH_CONFIG"

    # Drop any block we wrote previously so re-runs update the key instead of
    # stacking duplicate entries.
    if grep -qxF "$BEGIN_MARKER" "$SSH_CONFIG"; then
        sed -i.bak "/^${BEGIN_MARKER}$/,/^${END_MARKER}$/d" "$SSH_CONFIG"
        rm -f "${SSH_CONFIG}.bak"
    elif grep -qxF "Host $SERVER" "$SSH_CONFIG"; then
        # An unmanaged entry from an older run (or hand-written) - leave it alone.
        # ssh takes the first value it sees for each option, so that block's
        # IdentityFile would win over ours anyway.
        SSH_CONFIG_UNMANAGED=1
        if awk -v host="Host $SERVER" -v key="$KEY_PATH" '
            $0 == host { inblock = 1; next }
            /^[[:space:]]*(Host|Match)[[:space:]]/ { inblock = 0 }
            inblock && $1 == "IdentityFile" && $2 == key { found = 1 }
            END { exit !found }' "$SSH_CONFIG"; then
            print_success "~/.ssh/config: your 'Host $SERVER' entry already uses this key"
        else
            print_warning "$SSH_CONFIG already has 'Host $SERVER' with a different key."
            echo "  Change its IdentityFile to $KEY_PATH, or delete that entry and re-run."
        fi
        return 0
    fi

    # Add newline if file exists and doesn't end with one
    if [ -s "$SSH_CONFIG" ]; then
        tail -c1 "$SSH_CONFIG" | read -r _ || echo "" >> "$SSH_CONFIG"
        echo "" >> "$SSH_CONFIG"
    fi

    # Match on host *and* user rather than a plain Host block: you connect the
    # normal way, spelling out who you are - ssh root@$SERVER - instead of
    # relying on a User line here. The user is also how the next run of this
    # script knows who to log in as.
    cat >> "$SSH_CONFIG" << EOF
$BEGIN_MARKER
# Added $(date +%Y-%m-%d) - connect with: ssh $LOGIN_USER@$SERVER
Match host $SERVER user $users
    IdentityFile $KEY_PATH
    IdentitiesOnly yes
$END_MARKER
EOF

    chmod 600 "$SSH_CONFIG"
    SSH_CONFIG_USERS=$users
    print_success "~/.ssh/config: ssh $LOGIN_USER@$SERVER uses this key"
}

# Root now; a user comes after the questions below
NEW_USER=""
NEW_USER_PASS=""
DISABLE_ROOT=""
if [ "$LOGIN_USER" = root ]; then
    sync_ssh_config
fi

# -----------------------------------------------------------------------------
# Root, or a user with sudo
# -----------------------------------------------------------------------------

# How both scripts that run on the server begin
remote_head() {
    cat << 'REMOTE_HEAD'
#!/bin/bash

set -eE

# Colors for remote output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'
ok()   { echo -e "${GREEN}✔${NC} $1"; }
warn() { echo -e "${YELLOW}⚠${NC} $1"; }
fail() { echo -e "${RED}✖${NC} $1"; }

# Most steps run with their output hidden - never stop without saying where
trap 'fail "Stopped at: $BASH_COMMAND"' ERR

# Debian (12+) or Ubuntu only
PRETTY_NAME="an unknown system"
[ -f /etc/os-release ] && . /etc/os-release
case "${ID:-}" in
    debian)
        # testing/sid have no VERSION_ID - let those through
        if [ -n "${VERSION_ID:-}" ] && [ "${VERSION_ID%%.*}" -lt 12 ] 2>/dev/null; then
            fail "This is $PRETTY_NAME. Debian 12 or newer is needed. Nothing was changed."
            exit 1
        fi
        ;;
    ubuntu) ;;
    *)
        fail "This is $PRETTY_NAME. Only Debian and Ubuntu are supported. Nothing was changed."
        exit 1
        ;;
esac

# On re-runs, pause the alert watcher so it doesn't report this script's own
# changes. Restarted even if we bail out halfway.
if systemctl cat serverus-sshnape-watch.timer > /dev/null 2>&1; then
    systemctl stop serverus-sshnape-watch.timer > /dev/null 2>&1 || true
    trap 'systemctl start serverus-sshnape-watch.timer > /dev/null 2>&1 || true' EXIT
fi

# A VPS a few minutes old is often still in its own first-boot setup
# (cloud-init): upgrading every package, installing more, adding its users.
# That holds the apt lock on and off for minutes and makes the update step
# fail on it. Only waits while it is actually running; capped, so a stuck one
# can't hang us.
if command -v cloud-init > /dev/null 2>&1 && cloud-init status 2> /dev/null | grep -q '^status: running'; then
    echo "  The server is still finishing its first-boot setup, waiting for it"
    timeout 600 cloud-init status --wait > /dev/null 2>&1 || true
fi
REMOTE_HEAD
}

# Everything on the server is done as root. Logged in as someone else, that
# goes through sudo. The script travels on stdin either way, and the sudo
# password with it, as the first line: sudo reads that one line and leaves the
# rest to bash. Never in a command line, where `ps` on the server shows it.
# -k: sudo must not go by a password it remembers, or the line meant for it
# would reach bash as a command.
SUDO_PASS=""
as_root() {
    local cmd='bash -s'
    if [ "$LOGIN_USER" != root ]; then
        if [ -n "$SUDO_PASS" ]; then
            # sudo's own prompt goes nowhere; what the script says, errors
            # included, comes out on stdout
            cmd='sudo -k -S bash -c '\''export HOME=/root SSH_CLIENT="$0"; exec bash -s 2>&1'\'' "$SSH_CLIENT" 2>/dev/null'
        else
            cmd='sudo -k -n bash -c '\''export HOME=/root SSH_CLIENT="$0"; exec bash -s'\'' "$SSH_CLIENT"'
        fi
    fi
    {
        [ "$LOGIN_USER" = root ] || [ -z "$SUDO_PASS" ] || printf '%s\n' "$SUDO_PASS"
        cat
    } | ssh_login "$cmd"
}

# Finds out how sudo works for who we log in as: without a password, or with
# one, which is then asked for. Goes through as_root, so what is checked is
# exactly what the setup will run. Leaves the answer of the server in SUDO_OUT:
# along with the check it says whether root may log in over SSH.
SUDO_CHECK='echo SUDO_OK; sshd -T 2>/dev/null | grep -i "^permitrootlogin " || true'
SUDO_OUT=""
check_sudo() {
    local pass="$SUDO_PASS" tries=0
    SUDO_PASS=""
    SUDO_OUT=$(printf '%s\n' "$SUDO_CHECK" | as_root 2>/dev/null) || true
    if echo "$SUDO_OUT" | grep -qx "SUDO_OK"; then
        return 0
    fi
    if ! ssh_login "command -v sudo" < /dev/null > /dev/null 2>&1; then
        print_error "There is no sudo on $SERVER, so $LOGIN_USER can't do the setup."
        echo "  Log in as root for this: ./serverus-sshnape.sh root@$SERVER"
        exit 1
    fi
    while true; do
        tries=$((tries + 1))
        if [ -z "$pass" ]; then
            IFS= read -rsp "sudo password for $LOGIN_USER (hidden): " pass
            echo ""
        fi
        if [ -n "$pass" ]; then
            SUDO_PASS=$pass
            SUDO_OUT=$(printf '%s\n' "$SUDO_CHECK" | as_root 2>&1) || true
            if echo "$SUDO_OUT" | grep -qx "SUDO_OK"; then
                return 0
            fi
        fi
        pass=""
        SUDO_PASS=""
        if [ "$tries" -ge 3 ]; then
            print_error "sudo does not work for $LOGIN_USER: wrong password, or $LOGIN_USER may not use sudo."
            echo "  On the server, as root: usermod -aG sudo $LOGIN_USER"
            exit 1
        fi
        print_warning "sudo did not take that. Once more."
    done
}

if [ "$LOGIN_USER" = root ]; then
    echo ""
    echo "You are logging in as root. Safer is a user of your own with sudo: root then"
    echo "can't log in over SSH at all, and root is the name every attacker tries."
    read -rp "Create a user to use instead of root? (y/n) [n]: " want_user
    if [ "$want_user" = "y" ] || [ "$want_user" = "Y" ]; then
        read -rp "Name for the user, like deploy: " NEW_USER
        if ! [[ "$NEW_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || [ "$NEW_USER" = root ]; then
            print_error "Not a name for a user: lowercase letters, digits, - and _, a letter first"
            exit 1
        fi

        NEW_USER_ID=$(ssh_login "id -u $NEW_USER 2>/dev/null" < /dev/null || true)
        if [[ "$NEW_USER_ID" =~ ^[0-9]+$ ]]; then
            if [ "$NEW_USER_ID" -lt 1000 ]; then
                print_error "$NEW_USER is a system account on the server. Pick another name."
                exit 1
            fi
            echo "$NEW_USER is already on the server. It gets this key and sudo, and a password"
            echo "typed below replaces the one it has."
        fi

        echo "A password for sudo, or just Enter for none: sudo then asks for nothing, as it"
        echo "does for the default user of a cloud image. With a password, $NEW_USER can also log in"
        echo "on your provider's web console. Over SSH only the key works either way."
        IFS= read -rsp "sudo password for $NEW_USER (hidden) [Enter: none]: " NEW_USER_PASS
        echo ""
        if [ -n "$NEW_USER_PASS" ]; then
            IFS= read -rsp "Once more: " pass_again
            echo ""
            if [ "$NEW_USER_PASS" != "$pass_again" ]; then
                print_error "The two are not the same. Run again; nothing was changed for $NEW_USER."
                exit 1
            fi
            pass_again=""
        fi

        print_warning "Root will no longer be able to log in over SSH. You connect with"
        echo "  ssh $NEW_USER@$SERVER and become root there with: sudo -i"
    else
        NEW_USER=""
    fi
fi

if [ -n "$NEW_USER" ]; then
    print_step "User"

    # The user gets the key root has. Only the public half goes to the server.
    PUBKEY=$(ssh-keygen -y -P "" -f "$KEY_PATH" | awk '{print $1, $2}')

    # The password travels on stdin with the script, like the tokens below
    USER_STATUS=0
    {
        printf 'NEW_USER=%q\nNEW_USER_PASS=%q\nPUBKEY=%q\nKEY_COMMENT=%q\n' \
            "$NEW_USER" "$NEW_USER_PASS" "$PUBKEY" "serverus-sshnape-$SERVER"
        remote_head
        cat << 'REMOTE_USER'

# sudo is not on every minimal image
if ! command -v sudo > /dev/null 2>&1 || ! command -v visudo > /dev/null 2>&1; then
    for _ in 1 2 3 4 5 6; do
        apt-get update < /dev/null > /dev/null 2>&1 && break
        sleep 10
    done
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y -o DPkg::Lock::Timeout=300 sudo \
        < /dev/null > /dev/null 2>&1; then
        fail "Could not install sudo. No user was made."
        exit 1
    fi
fi

if id "$NEW_USER" > /dev/null 2>&1; then
    if [ "$(id -u "$NEW_USER")" -lt 1000 ]; then
        fail "$NEW_USER is a system account. No user was made."
        exit 1
    fi
    ok "User $NEW_USER: already here"
else
    # No password: useradd leaves the account locked for passwords, the way a
    # cloud image makes its default user. Keys still get in.
    useradd --create-home --shell /bin/bash "$NEW_USER"
    ok "User $NEW_USER: created"
fi

# A rule of its own rather than the sudo group: it says exactly what was asked
# for, and comes after the group's rule, so it is the one that counts. Checked
# by visudo before it goes live - a broken file there breaks sudo for everyone.
if [ -n "$NEW_USER_PASS" ]; then
    printf '%s:%s\n' "$NEW_USER" "$NEW_USER_PASS" | chpasswd
    SUDO_RULE="$NEW_USER ALL=(ALL:ALL) ALL"
else
    SUDO_RULE="$NEW_USER ALL=(ALL:ALL) NOPASSWD: ALL"
fi
SUDOERS_NEW=$(mktemp)
printf '# Managed by serverus-sshnape\n%s\n' "$SUDO_RULE" > "$SUDOERS_NEW"
if ! visudo -cf "$SUDOERS_NEW" > /dev/null 2>&1; then
    rm -f "$SUDOERS_NEW"
    fail "The sudo rule for $NEW_USER did not pass visudo. sudo was not changed."
    exit 1
fi
install -m 0440 -o root -g root "$SUDOERS_NEW" "/etc/sudoers.d/90-serverus-sshnape-$NEW_USER"
rm -f "$SUDOERS_NEW"
if [ -n "$NEW_USER_PASS" ]; then
    ok "sudo for $NEW_USER: with its password"
else
    ok "sudo for $NEW_USER: without a password"
fi

# The same key root has. Compared without its comment, so a re-run finds it.
USER_HOME=$(getent passwd "$NEW_USER" | cut -d: -f6)
USER_GROUP=$(id -gn "$NEW_USER")
AUTH_KEYS="$USER_HOME/.ssh/authorized_keys"
install -d -m 700 -o "$NEW_USER" -g "$USER_GROUP" "$USER_HOME/.ssh"
touch "$AUTH_KEYS"
if ! grep -qF -- "$PUBKEY" "$AUTH_KEYS"; then
    # A last line without its line break would swallow the key
    if [ -s "$AUTH_KEYS" ] && [ -n "$(tail -c1 "$AUTH_KEYS")" ]; then
        echo "" >> "$AUTH_KEYS"
    fi
    echo "$PUBKEY $KEY_COMMENT" >> "$AUTH_KEYS"
fi
chown "$NEW_USER:$USER_GROUP" "$AUTH_KEYS"
chmod 600 "$AUTH_KEYS"

# With alerts on: the watcher starts reading after this, as it does after the
# setup itself. A user you just asked for is not news.
if [ -f /var/lib/serverus-sshnape/audit.since ]; then
    echo $(( $(date +%s) + 1 )) > /var/lib/serverus-sshnape/audit.since
fi

REMOTE_USER
    } | as_root || USER_STATUS=$?

    if [ "$USER_STATUS" -ne 0 ]; then
        print_error "The user was not set up. Root logs in as before."
        echo "  Fix what the line above says and run the script again."
        exit 1
    fi

    # From here on as the new user. Root is only turned away once this user
    # has logged in with the key and run sudo - both are checked from here,
    # the way you will use them.
    MUX_USERS="$MUX_USERS $NEW_USER"
    LOGIN_USER=$NEW_USER
    SUDO_PASS=$NEW_USER_PASS
    NEW_USER_PASS=""
    DISABLE_ROOT=1
    if ! ssh_login "echo ok" < /dev/null &> /dev/null; then
        print_error "Key login as $NEW_USER failed. Root logs in as before."
        echo "  Does the server's sshd let the user in? Look for AllowUsers and AllowGroups"
        echo "  in /etc/ssh/sshd_config there."
        exit 1
    fi
    print_success "Key login works for $NEW_USER"
fi

if [ "$LOGIN_USER" != root ]; then
    check_sudo
    if [ -n "$SUDO_PASS" ]; then
        print_success "sudo works for $LOGIN_USER, with its password"
    else
        print_success "sudo works for $LOGIN_USER, without a password"
    fi

    # Root over SSH: off already stays off without a question
    if [ -z "$DISABLE_ROOT" ]; then
        ROOT_NOW=$(echo "$SUDO_OUT" | awk 'tolower($1) == "permitrootlogin" {print $2; exit}')
        if [ "$ROOT_NOW" = "no" ]; then
            DISABLE_ROOT=1
        else
            echo "You log in as $LOGIN_USER, so root has no need to log in over SSH."
            read -rp "Turn off SSH login for root? (y/n) [y]: " off_root
            if [ "$off_root" != "n" ] && [ "$off_root" != "N" ]; then
                DISABLE_ROOT=1
            fi
        fi
    fi

    sync_ssh_config
fi

# -----------------------------------------------------------------------------
# Run hardening on remote server
# -----------------------------------------------------------------------------
print_step "Server"

# The Telegram and tunnel tokens travel on stdin with the script, not on the
# command line, where `ps` on the server would show them.
REMOTE_STATUS=0
{
    printf 'TG_TOKEN=%q\nTG_CHAT=%q\nTG_NAME=%q\nCF_TOKEN=%q\nLOGIN_USER=%q\nDISABLE_ROOT=%q\n' \
        "$TG_TOKEN" "$TG_CHAT" "$TG_NAME" "$CF_TOKEN" "$LOGIN_USER" "$DISABLE_ROOT"
    remote_head
    cat << 'REMOTE_SCRIPT'

ok "OS: $PRETTY_NAME"

# -------------------------------------------------------------------------
# Update system
# -------------------------------------------------------------------------
# stdin is this script. Anything that reads it would eat the steps that
# follow, so package managers get /dev/null.
# A fresh VPS is often still running its own first-boot apt job,
# which holds the lock for a minute or two
APT_UPDATED=""
for _ in 1 2 3 4 5 6; do
    if apt-get update < /dev/null > /dev/null 2>&1; then
        APT_UPDATED=1
        break
    fi
    sleep 10
done
[ -n "$APT_UPDATED" ] || warn "apt-get update failed, using the package lists already here"

# -------------------------------------------------------------------------
# Install required packages
# -------------------------------------------------------------------------
INSTALL_LOG=$(mktemp)

# python3-systemd: needed by fail2ban's systemd backend
# nftables: Debian 13's fail2ban bans with `nft`, and the Debian cloud image
# doesn't have it. apt won't add it on its own (iptables satisfies the same
# Recommends), and then fail2ban runs but every ban fails.
# Lock::Timeout: wait for another apt instead of failing on its lock.
# force-confold: keep config files as they are, without asking
if ! DEBIAN_FRONTEND=noninteractive apt-get install -y \
    -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold \
    ufw \
    fail2ban \
    nftables \
    python3-systemd \
    curl \
    unattended-upgrades \
    apt-listchanges \
    auditd \
    audispd-plugins \
    acct \
    chrony \
    < /dev/null > "$INSTALL_LOG" 2>&1; then
    fail "Package install failed:"
    tail -20 "$INSTALL_LOG" | sed 's/^/  /'
    exit 1
fi

rm -f "$INSTALL_LOG"

ok "Packages installed"

# -------------------------------------------------------------------------
# Configure SSH
# -------------------------------------------------------------------------

SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
SSHD_DROPIN="$SSHD_DROPIN_DIR/00-hardening.conf"

# The config as it was before the first run is kept for good. For undoing
# this run there's a throwaway copy - not in /etc/ssh, re-runs would pile up.
if ! ls "${SSHD_CONFIG}".backup.* > /dev/null 2>&1; then
    cp -p "$SSHD_CONFIG" "${SSHD_CONFIG}.backup.$(date +%s)"
fi
SSHD_BACKUP=$(mktemp)
cp "$SSHD_CONFIG" "$SSHD_BACKUP"

restore_sshd_config() {
    cp "$SSHD_BACKUP" "$SSHD_CONFIG"
    rm -f "$SSHD_DROPIN"
}

# Function to set SSH config option
set_ssh_option() {
    local key="$1"
    local value="$2"
    if grep -qE "^${key}\b" "$SSHD_CONFIG"; then
        sed -i -E "s/^${key}\b.*/${key} ${value}/" "$SSHD_CONFIG"
    elif grep -qE "^#${key}\b" "$SSHD_CONFIG"; then
        sed -i -E "s/^#${key}\b.*/${key} ${value}/" "$SSHD_CONFIG"
    else
        echo "${key} ${value}" >> "$SSHD_CONFIG"
    fi
}

# Root over SSH: with a key only. Or not at all, when you log in as a user of
# your own and said so - never while root is the one running this, which
# sudo's SUDO_USER tells us.
LOGIN_USER="${LOGIN_USER:-root}"
ROOT_LOGIN=prohibit-password
if [ -n "${DISABLE_ROOT:-}" ] && [ "$LOGIN_USER" != root ] && [ "${SUDO_USER:-root}" != root ]; then
    ROOT_LOGIN=no
fi

# Apply SSH hardening (ChallengeResponse is the pre-8.7 name for KbdInteractive)
set_ssh_option "PermitRootLogin" "$ROOT_LOGIN"
set_ssh_option "PasswordAuthentication" "no"
set_ssh_option "PermitEmptyPasswords" "no"
set_ssh_option "ChallengeResponseAuthentication" "no"
set_ssh_option "KbdInteractiveAuthentication" "no"
set_ssh_option "UsePAM" "yes"
set_ssh_option "X11Forwarding" "no"
set_ssh_option "MaxAuthTries" "3"
set_ssh_option "ClientAliveInterval" "300"
set_ssh_option "ClientAliveCountMax" "2"
set_ssh_option "LoginGraceTime" "60"

# Cloud images ship drop-ins like sshd_config.d/50-cloud-init.conf that set
# "PasswordAuthentication yes" and silently override the main config (sshd uses
# the first value it sees). A 00- prefixed drop-in sorts first and wins.
if [ -d "$SSHD_DROPIN_DIR" ] && grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' "$SSHD_CONFIG"; then
    cat > "$SSHD_DROPIN" << EOF
# Managed by serverus-sshnape
PermitRootLogin $ROOT_LOGIN
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 60
EOF
fi

# Validate syntax before restarting
if ! sshd -t; then
    fail "sshd config invalid - restored the original"
    restore_sshd_config
    exit 1
fi

# Verify the effective config - catches any drop-in still overriding us.
# -C: as it applies to root and to you, connecting from where you are, so a
# Match block that turns passwords back on is caught too. Plain -T skips Match
# blocks.
SSHD_CLIENT="${SSH_CLIENT%% *}"
sshd_effective() {
    sshd -T -C "user=$1,host=${SSHD_CLIENT:-localhost},addr=${SSHD_CLIENT:-127.0.0.1}" 2>/dev/null || \
        sshd -T 2>/dev/null || true
}
for SSHD_USER in root "$LOGIN_USER"; do
    if ! sshd_effective "$SSHD_USER" | grep -qiE '^passwordauthentication\s+no'; then
        fail "Password auth still on for $SSHD_USER in the effective config - restored the original. Check /etc/ssh/sshd_config.d/"
        restore_sshd_config
        exit 1
    fi
done
if [ "$ROOT_LOGIN" = no ]; then
    ROOT_LOGIN_WANTED='no'
else
    ROOT_LOGIN_WANTED='(prohibit-password|without-password)'
fi
if ! sshd_effective root | grep -qiE "^permitrootlogin\s+$ROOT_LOGIN_WANTED\$"; then
    fail "PermitRootLogin is not '$ROOT_LOGIN' in the effective config - restored the original"
    restore_sshd_config
    exit 1
fi

systemctl restart ssh
rm -f "$SSHD_BACKUP"
if [ "$ROOT_LOGIN" = no ]; then
    ok "SSH: key only, no passwords, no root login"
else
    ok "SSH: key only, no passwords"
fi

# -------------------------------------------------------------------------
# Cloudflare Tunnel
# -------------------------------------------------------------------------
# Before the firewall, because the firewall depends on it: on a tunnel-only
# server 80 and 443 are closed, and they are only closed once the tunnel has
# been seen connected - a mistyped token must not take a site offline.
#
# Tunnel-only is remembered on the server (the tunnel-only file), so a plain
# re-run keeps the ports closed instead of opening them again.
CF_DIR=/etc/serverus-sshnape
CF_TOKEN_FILE=$CF_DIR/cloudflared-token
CF_UNIT=/etc/systemd/system/cloudflared.service
TUNNEL_ONLY_MARK=$CF_DIR/tunnel-only
mkdir -p "$CF_DIR" /usr/local/lib/serverus-sshnape

cat > /usr/local/lib/serverus-sshnape/tunnel-state << 'EOF'
#!/bin/bash
# Prints "up" or "down": does cloudflared hold a connection to Cloudflare?
# cloudflared answers /ready on its metrics port: 200 with a connection, 503
# without. Ours is pinned to 20241; one set up by hand takes the first free
# port of 20241-20245.
for PORT in 20241 20242 20243 20244 20245; do
    CODE=$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/ready" 2>/dev/null)
    case "$CODE" in
        200) echo up; exit 0 ;;
        503) echo down; exit 1 ;;
    esac
done
# No answer anywhere: an old cloudflared on a random metrics port. systemd
# calls the service active once it has connected.
if systemctl is-active --quiet cloudflared; then
    echo up
    exit 0
fi
echo down
exit 1
EOF
chmod 755 /usr/local/lib/serverus-sshnape/tunnel-state

# cloudflared isn't in Debian. Cloudflare's own apt repo, so apt keeps it
# updated (see the automatic updates step).
install_cloudflared() {
    install -d -m 0755 /usr/share/keyrings || return 1
    curl -fsSL --max-time 30 -o /usr/share/keyrings/cloudflare-main.gpg.new \
        https://pkg.cloudflare.com/cloudflare-main.gpg || return 1
    mv /usr/share/keyrings/cloudflare-main.gpg.new /usr/share/keyrings/cloudflare-main.gpg || return 1
    echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' \
        > /etc/apt/sources.list.d/cloudflared.list || return 1
    apt-get update < /dev/null > /dev/null 2>&1 || return 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y -o DPkg::Lock::Timeout=300 cloudflared \
        < /dev/null > /dev/null 2>&1 || return 1
}

# Not `cloudflared service install <token>`: that takes the token as a command
# line argument. The token goes into a file that root and the service can read,
# nobody else. The service runs as its own account with no privileges: all it
# does is make outgoing connections and talk to your web server on 127.0.0.1.
write_cloudflared_unit() {
    cat > "$CF_UNIT" << 'EOF'
# Managed by serverus-sshnape
[Unit]
Description=Cloudflare Tunnel
After=network-online.target
Wants=network-online.target

[Service]
# notify: cloudflared reports ready once it is connected to Cloudflare, so a
# start that succeeds means the tunnel is up
Type=notify
TimeoutStartSec=30
User=cloudflared
Group=cloudflared
Environment=TUNNEL_METRICS=127.0.0.1:20241
ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run --token-file /etc/serverus-sshnape/cloudflared-token
Restart=always
RestartSec=5s

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
}

# Up to 20 seconds for the first connection
tunnel_connected() {
    local _
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ "$(/usr/local/lib/serverus-sshnape/tunnel-state)" = up ] && return 0
        sleep 2
    done
    return 1
}

if [ -n "$CF_TOKEN" ]; then
    echo "  Setting up the Cloudflare Tunnel"
    if ! install_cloudflared; then
        fail "Tunnel: could not install cloudflared from pkg.cloudflare.com. Nothing changed for the tunnel; run again to retry."
    else
        # What is there now, to put back if the new token doesn't connect: a
        # tunnel from an earlier run, or one set up by hand
        CF_OLD=$(mktemp -d)
        [ -f "$CF_UNIT" ] && cp -p "$CF_UNIT" "$CF_OLD/unit"
        [ -f "$CF_TOKEN_FILE" ] && cp -p "$CF_TOKEN_FILE" "$CF_OLD/token"

        id cloudflared > /dev/null 2>&1 || \
            useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin cloudflared
        ( umask 077; printf '%s\n' "$CF_TOKEN" > "$CF_TOKEN_FILE" )
        chown root:cloudflared "$CF_TOKEN_FILE"
        chmod 640 "$CF_TOKEN_FILE"
        write_cloudflared_unit

        # The tunnel speaks QUIC, which wants larger UDP buffers than the
        # kernel allows by default. Without this cloudflared warns at every
        # start and is slower under load. Raises the ceiling only.
        cat > /etc/sysctl.d/99-serverus-sshnape-tunnel.conf << 'EOF'
# Managed by serverus-sshnape: UDP buffer ceiling for cloudflared (QUIC)
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
EOF
        sysctl -q -p /etc/sysctl.d/99-serverus-sshnape-tunnel.conf > /dev/null 2>&1 || true

        systemctl daemon-reload
        systemctl enable cloudflared > /dev/null 2>&1 || true

        if systemctl restart cloudflared > /dev/null 2>&1 && tunnel_connected; then
            touch "$TUNNEL_ONLY_MARK"
            ok "Tunnel: connected to Cloudflare"
        elif [ -f "$CF_OLD/unit" ]; then
            cp -p "$CF_OLD/unit" "$CF_UNIT"
            if [ -f "$CF_OLD/token" ]; then cp -p "$CF_OLD/token" "$CF_TOKEN_FILE"; else rm -f "$CF_TOKEN_FILE"; fi
            systemctl daemon-reload
            systemctl restart cloudflared > /dev/null 2>&1 || true
            fail "Tunnel: the new token did not connect, so the tunnel that was here before is back. Copy the token again from the tunnel's page and re-run."
        else
            systemctl disable --now cloudflared > /dev/null 2>&1 || true
            rm -f "$CF_UNIT" "$CF_TOKEN_FILE"
            systemctl daemon-reload
            fail "Tunnel: the token did not connect (wrong token, or the tunnel was deleted?). Nothing changed for the tunnel. Copy it again from the tunnel's page and re-run."
        fi
        rm -rf "$CF_OLD"
    fi
fi

# Where this server stands now
TUNNEL_ONLY=""
TUNNEL_BY_HAND=""
if [ -f "$TUNNEL_ONLY_MARK" ]; then
    TUNNEL_ONLY=1
    if [ -z "$CF_TOKEN" ]; then
        if [ "$(/usr/local/lib/serverus-sshnape/tunnel-state)" = up ]; then
            ok "Tunnel: kept, connected to Cloudflare"
        else
            warn "Tunnel: kept, but not connected right now. Look: journalctl -u cloudflared -n 30"
        fi
    fi
elif systemctl is-enabled --quiet cloudflared 2> /dev/null; then
    # cloudflared someone installed themselves. Could be the only way in, could
    # sit next to sites served directly - not ours to decide.
    TUNNEL_BY_HAND=1
fi

# -------------------------------------------------------------------------
# Configure Firewall
# -------------------------------------------------------------------------

# First run: start from a clean slate. Re-runs skip the reset - it
# would throw away rules you've added since, and switches the
# firewall off until it's enabled again a few lines down.
FW_KEPT=""
if ufw status 2>/dev/null | grep -qE '^22/tcp +LIMIT'; then
    FW_KEPT=", your other rules kept"
else
    ufw --force reset > /dev/null 2>&1
fi

# ufw has to filter IPv6 as well, or every port is open on the server's IPv6
# address. It does by default; put it back if someone switched it off.
if [ -e /proc/net/if_inet6 ] && ! grep -q '^IPV6=yes' /etc/default/ufw; then
    if grep -q '^IPV6=' /etc/default/ufw; then
        sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
    else
        echo 'IPV6=yes' >> /etc/default/ufw
    fi
fi

# Set defaults
ufw default deny incoming > /dev/null 2>&1
ufw default allow outgoing > /dev/null 2>&1

# Allow SSH with rate limiting (MUST be before enabling!)
# 'limit' blocks IPs making 6+ connections in 30 seconds
ufw limit 22/tcp > /dev/null 2>&1

if [ -n "$TUNNEL_ONLY" ]; then
    # Sites come in through the tunnel. An open 80 or 443 is how scanners
    # (Censys, Shodan) tie a domain to the server's IP within hours.
    ufw delete allow 80/tcp > /dev/null 2>&1 || true
    ufw delete allow 443/tcp > /dev/null 2>&1 || true
    # Mail a server delivers itself carries its IP in the headers. Port 25 is
    # only used for that; sending through a mail API (HTTPS, or SMTP on 587)
    # is not affected.
    ufw reject out 25/tcp > /dev/null 2>&1
elif [ -n "$TUNNEL_BY_HAND" ] && [ -n "$FW_KEPT" ]; then
    warn "Tunnel: cloudflared is here, set up by hand, so 80 and 443 are left as they are. Re-run and answer y to the tunnel question to make this a tunnel-only server."
else
    # Allow common web ports (comment out if not needed)
    ufw allow 80/tcp > /dev/null 2>&1
    ufw allow 443/tcp > /dev/null 2>&1
fi

# Enable firewall
ufw --force enable > /dev/null 2>&1

# What the firewall says now. The Docker rules below follow it.
FW_STATUS_NOW=$(ufw status 2> /dev/null || true)
WEB_OPEN=""
if echo "$FW_STATUS_NOW" | grep -qE '^(80|443)/tcp +ALLOW'; then
    WEB_OPEN=1
fi

if [ -n "$TUNNEL_ONLY" ]; then
    ok "Firewall: only 22 (rate-limited) open. 80 and 443 closed, sites come in through the tunnel"
    # Rules of your own that let something else in
    ALSO_OPEN=$(echo "$FW_STATUS_NOW" | awk '/ ALLOW / && !/\(v6\)/ && !/ALLOW (OUT|FWD)/ {gsub(/ +/, " "); print}' | paste -sd';' - | sed 's/;/; /g')
    if [ -n "$ALSO_OPEN" ]; then
        warn "Firewall: also open, by rules of your own: $ALSO_OPEN. Each open port can give the IP away. Close: ufw delete allow <port>"
    fi
elif [ -n "$WEB_OPEN" ]; then
    WEB_PORTS=$(echo "$FW_STATUS_NOW" | sed -nE 's#^(80|443)/tcp +ALLOW.*#\1#p' | sort -un | paste -sd, - | sed 's/,/, /g')
    ok "Firewall: 22 (rate-limited), $WEB_PORTS open${FW_KEPT:-, everything else closed}"
else
    ok "Firewall: 22 (rate-limited) open, 80 and 443 left closed${FW_KEPT}"
fi

# -------------------------------------------------------------------------
# Stop Docker from bypassing the firewall
# -------------------------------------------------------------------------
# Docker writes its own iptables rules into the DOCKER chain, which is
# evaluated BEFORE ufw's chains. The result: `docker run -p 6791:6791` is
# reachable from the internet while `ufw status` still swears the port is
# closed. The DOCKER-USER chain is the one hook Docker leaves for us - it is
# consulted before any of Docker's own rules, and Docker never rewrites it.
#
# This must run AFTER the firewall step: `ufw --force reset` restores a stock
# after.rules.
# Forwarded packets nothing allowed stay dropped, which is ufw's default.
# Docker puts its own rules ahead of ufw's in the FORWARD chain, so containers
# don't need the policy opened - and ACCEPT lets the box route anything, on
# IPv4 and IPv6. Earlier versions of this script set ACCEPT; this undoes it.
if grep -qE '^DEFAULT_FORWARD_POLICY=' /etc/default/ufw; then
    sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="DROP"/' /etc/default/ufw
else
    echo 'DEFAULT_FORWARD_POLICY="DROP"' >> /etc/default/ufw
fi

# For putting things back if the new rules don't load
AFTER_RULES_BACKUP=$(mktemp)
cp /etc/ufw/after.rules "$AFTER_RULES_BACKUP"

# Idempotent: strip any block we added before, then append a fresh one
if grep -q '^# BEGIN UFW AND DOCKER$' /etc/ufw/after.rules; then
    sed -i '/^# BEGIN UFW AND DOCKER$/,/^# END UFW AND DOCKER$/d' /etc/ufw/after.rules
fi

{
cat << 'EOF'
# BEGIN UFW AND DOCKER
*filter
:ufw-user-forward - [0:0]
:ufw-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -j ufw-user-forward

EOF
if [ -n "$TUNNEL_ONLY" ]; then
cat << 'EOF'
# Tunnel-only server: no container delivers mail itself (port 25). Mail a
# server sends directly carries the server's IP in its headers.
-A DOCKER-USER -p tcp -m tcp --dport 25 -j REJECT --reject-with icmp-port-unreachable

EOF
fi
cat << 'EOF'
# Established/related traffic and container-to-container stay untouched
-A DOCKER-USER -j RETURN -s 10.0.0.0/8
-A DOCKER-USER -j RETURN -s 172.16.0.0/12
-A DOCKER-USER -j RETURN -s 192.168.0.0/16

# Container DNS replies
-A DOCKER-USER -p udp -m udp --sport 53 --dport 1024:65535 -j RETURN

EOF
# Only where the firewall has 80/443 open at all - not on a tunnel-only server
if [ -n "$WEB_OPEN" ]; then
cat << 'EOF'
# Ports 80 and 443 of the server reach whichever container publishes them: a
# containerised reverse proxy (kamal-proxy, Traefik, Caddy in Docker). Matched
# on the port the client connected to, before Docker's NAT swapped in the
# container's port - so `-p 8080:80` stays closed and `-p 80:3000` works.
-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 80 --ctdir ORIGINAL -j RETURN
-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 443 --ctdir ORIGINAL -j RETURN

EOF
fi
cat << 'EOF'
# Anything from outside aimed at a container gets dropped unless a ufw rule
# allowed it. Published ports are no longer world-open by default.
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 172.16.0.0/12
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 172.16.0.0/12

-A DOCKER-USER -j RETURN

-A ufw-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw-docker-logging-deny -j DROP

COMMIT
# END UFW AND DOCKER
EOF
} >> /etc/ufw/after.rules

# Earlier versions of this script opened 80/443 with `ufw route allow`. That
# matches the port *inside* the container, so `-p 8080:80` was reachable from
# the internet. The rules above replace them; your own route rules still work.
ufw route delete allow proto tcp from any to any port 80 > /dev/null 2>&1 || true
ufw route delete allow proto tcp from any to any port 443 > /dev/null 2>&1 || true

if ufw reload > /dev/null 2>&1; then
    if [ -n "$WEB_OPEN" ]; then
        ok "Docker: containers reachable from outside on 80 and 443 only"
    else
        ok "Docker: containers not reachable from outside, whatever ports they publish"
    fi
else
    cp "$AFTER_RULES_BACKUP" /etc/ufw/after.rules
    ufw reload > /dev/null 2>&1 || true
    warn "Docker: new firewall rules did not load, the old after.rules is back. Published container ports may be open. Check: ufw reload"
fi
rm -f "$AFTER_RULES_BACKUP"

# -------------------------------------------------------------------------
# Configure Fail2ban
# -------------------------------------------------------------------------

# systemd backend reads the journal directly - no logpath needed
cat > /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
# Ban for 1 hour
bantime = 3600
# Find failures within 10 minutes
findtime = 600
# Ban after 5 failures
maxretry = 5
# Read auth events from the systemd journal
backend = systemd

[sshd]
enabled = true
port = ssh
filter = sshd
maxretry = 3
bantime = 3600

# Repeat offenders: banned 3 times within a day = banned for a week, on all
# ports. Reads fail2ban's own log, not the journal.
[recidive]
enabled = true
backend = auto
logpath = /var/log/fail2ban.log
findtime = 86400
maxretry = 3
bantime = 604800
EOF

# recidive needs fail2ban logging to a file, and fail2ban refuses to start at
# all if a jail's logpath is missing.
cat > /etc/fail2ban/fail2ban.local << 'EOF'
[Definition]
logtarget = /var/log/fail2ban.log
EOF
touch /var/log/fail2ban.log

systemctl enable fail2ban > /dev/null 2>&1
if ! systemctl restart fail2ban > /dev/null 2>&1; then
    warn "Fail2ban not running: journalctl -u fail2ban"
else
    ok "Fail2ban: 3 failures = 1 hour ban, 3 bans = 1 week"
fi

# -------------------------------------------------------------------------
# Configure time sync
# -------------------------------------------------------------------------

# A drifting clock breaks TLS, TOTP and log correlation. chrony replaces
# systemd-timesyncd.
timedatectl set-timezone UTC > /dev/null 2>&1 || true
systemctl enable --now chrony > /dev/null 2>&1 || true

if systemctl is-active --quiet chrony; then
    ok "Clock: chrony, UTC"
else
    warn "chrony not running: systemctl status chrony"
fi

# -------------------------------------------------------------------------
# Configure swap
# -------------------------------------------------------------------------

# Without swap, running out of RAM means the kernel kills a process - usually
# the biggest one, which is usually your database. Swap turns that crash into
# a slowdown. Existing swap is left alone.
if [ -n "$(swapon --show --noheadings 2>/dev/null)" ]; then
    ok "Swap: already present"
else
    RAM_MB=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
    # Match RAM, clamped to 1-4 GB. It's a safety net, not extra memory.
    SWAP_MB=$(( RAM_MB < 1024 ? 1024 : (RAM_MB > 4096 ? 4096 : RAM_MB) ))
    FREE_MB=$(df -Pm / | awk 'NR == 2 {print $4}')

    if [ "$FREE_MB" -lt $(( SWAP_MB + 2048 )) ]; then
        warn "Swap: skipped, only ${FREE_MB} MB free on /"
    else
        rm -f /swapfile
        touch /swapfile
        chmod 600 /swapfile
        # btrfs refuses copy-on-write swap files; a no-op error elsewhere
        chattr +C /swapfile 2>/dev/null || true

        if { fallocate -l "${SWAP_MB}M" /swapfile 2>/dev/null || \
             dd if=/dev/zero of=/swapfile bs=1M count="$SWAP_MB" status=none; } && \
           mkswap /swapfile > /dev/null 2>&1 && \
           swapon /swapfile 2>/dev/null; then
            grep -qE '^/swapfile\s' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
            # Only reach for swap under real memory pressure
            echo 'vm.swappiness = 10' > /etc/sysctl.d/99-swap.conf
            sysctl -q -p /etc/sysctl.d/99-swap.conf || true
            ok "Swap: ${SWAP_MB} MB at /swapfile"
        else
            # Container-based VPSes (OpenVZ, LXC) don't allow swapon
            rm -f /swapfile
            warn "Swap: not allowed on this VPS, skipped"
        fi
    fi
fi

# -------------------------------------------------------------------------
# Cap log sizes
# -------------------------------------------------------------------------

# A full disk takes the app down with it - SQLite can't write, deploys fail.
# Unbounded logs are the usual way a box you don't babysit gets there.
mkdir -p /etc/systemd/journald.conf.d
# Persistent: Debian without rsyslog has no auth.log, the journal is the only
# login history, and security-check reads 7 days of it.
cat > /etc/systemd/journald.conf.d/00-serverus-sshnape.conf << 'EOF'
[Journal]
Storage=persistent
SystemMaxUse=500M
EOF
systemctl restart systemd-journald > /dev/null 2>&1 || true

# Docker keeps container logs forever by default. Written before Docker is
# installed so it applies from the first container. Merged into any existing
# daemon.json rather than replacing it; a log setup that's already there wins.
# Docker isn't restarted - that would restart every container. New containers
# (i.e. the next deploy) pick it up.
mkdir -p /etc/docker
DOCKER_LOGS=$(python3 - << 'PYEOF'
import json, os
path = "/etc/docker/daemon.json"
cfg = {}
if os.path.exists(path):
    try:
        with open(path) as f:
            cfg = json.load(f)
    except ValueError:
        cfg = None
if not isinstance(cfg, dict):
    print("invalid")
    raise SystemExit
driver = cfg.get("log-driver", "json-file")
if driver != "json-file" or "max-size" in cfg.get("log-opts", {}):
    print("kept")
    raise SystemExit
cfg["log-driver"] = "json-file"
cfg.setdefault("log-opts", {}).update({"max-size": "10m", "max-file": "3"})
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
print("set")
PYEOF
) || DOCKER_LOGS=invalid

case "$DOCKER_LOGS" in
    set)     ok "Logs: journal 500 MB, Docker 10 MB x 3 per container" ;;
    kept)    ok "Logs: journal 500 MB, Docker settings kept as they were" ;;
    *)       warn "Logs: journal 500 MB; Docker not capped, /etc/docker/daemon.json is not valid JSON" ;;
esac

# -------------------------------------------------------------------------
# Kernel hardening
# -------------------------------------------------------------------------

# Reverse-path filtering is left at the distro default: strict mode drops
# legitimate traffic on hosts with a private network or asymmetric routing.
cat > /etc/sysctl.d/99-serverus-sshnape.conf << 'EOF'
# Managed by serverus-sshnape

# SYN flood protection
net.ipv4.tcp_syncookies = 1

# Don't let other hosts rewrite our routes
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Ignore source-routed packets
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Ignore broadcast pings and bogus ICMP errors
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Keep kernel addresses and logs away from unprivileged users
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
EOF

# -e: skip keys this kernel doesn't have instead of failing
sysctl -q -e -p /etc/sysctl.d/99-serverus-sshnape.conf > /dev/null 2>&1 || true
ok "Kernel: SYN cookies, no redirects, no source routing"

# -------------------------------------------------------------------------
# Configure Automatic Updates
# -------------------------------------------------------------------------

# The distro's own 50unattended-upgrades knows which updates are security
# updates, so it stays as it is and our settings go in a file next to it.
# (Debian's also takes stable point releases, which are fixes only.)

# Kernel fixes do nothing until a reboot. Reboot only when an update
# actually needs it, at a quiet hour (server time is UTC).
cat > /etc/apt/apt.conf.d/52unattended-upgrades-serverus-sshnape << 'EOF'
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF

cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

# cloudflared comes from Cloudflare's repo, and unattended-upgrades only takes
# the distro's own packages unless told otherwise. A new version is used from
# the next restart of the tunnel (or reboot) on.
if [ -f /etc/apt/sources.list.d/cloudflared.list ]; then
    cat > /etc/apt/apt.conf.d/53unattended-upgrades-serverus-sshnape-cloudflared << 'EOF'
Unattended-Upgrade::Origins-Pattern {
    "origin=cloudflared";
};
EOF
fi

# Don't leave an old image unpatched until tonight's timer: do that run now.
# Only what it would install anyway. Not `apt-get upgrade`: on a re-run that
# would also upgrade Docker from its own repo and restart every container.
echo "  Installing pending updates, this can take a few minutes"
UPDATES_NOW="installed now, then automatic"
if ! unattended-upgrade < /dev/null > /dev/null 2>&1; then
    UPDATES_NOW="automatic"
    warn "Updates: could not install them now, tonight's run will. Look: unattended-upgrade -d"
fi
if [ -f /var/run/reboot-required ]; then
    ok "Updates: $UPDATES_NOW. Reboot pending, it happens at 04:00 UTC"
else
    ok "Updates: $UPDATES_NOW, reboot at 04:00 UTC when needed"
fi

# -------------------------------------------------------------------------
# Configure Security Auditing
# -------------------------------------------------------------------------

# Configure auditd rules for intrusion detection
cat > /etc/audit/rules.d/hardening.rules << 'EOF'
# Delete all existing rules
-D

# Set buffer size
-b 8192

# Failure mode (1 = printk, 2 = panic)
-f 1

# ============================================================
# AUTHENTICATION & LOGIN MONITORING
# ============================================================

# Monitor authentication files
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity

# Monitor sudoers
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# ============================================================
# SSH MONITORING
# ============================================================

# Monitor SSH configuration. One rule for the whole directory: with a second
# one for sshd_config itself, changes to that file carry the second rule's
# key, and whoever reads only ssh_config misses them.
-w /etc/ssh/ -p wa -k ssh_config

# ============================================================
# USER & SESSION MONITORING
# ============================================================

# Monitor user/group management commands
-w /usr/sbin/useradd -p x -k user_modification
-w /usr/sbin/usermod -p x -k user_modification
-w /usr/sbin/userdel -p x -k user_modification
-w /usr/sbin/groupadd -p x -k group_modification
-w /usr/sbin/groupmod -p x -k group_modification
-w /usr/sbin/groupdel -p x -k group_modification

# Monitor PAM configuration
-w /etc/pam.d/ -p wa -k pam

# ============================================================
# PRIVILEGED COMMAND EXECUTION
# ============================================================

# Monitor sudo usage
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k privileged_command
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k privileged_command

# ============================================================
# SYSTEM CHANGES
# ============================================================

# Monitor cron
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /etc/cron.daily/ -p wa -k cron
-w /etc/cron.hourly/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron

# Monitor systemd services
-w /etc/systemd/ -p wa -k systemd
-w /lib/systemd/ -p wa -k systemd

# Monitor network configuration
-w /etc/hosts -p wa -k network_config
EOF

# Watches on missing paths abort the whole rule set - only add ones that exist
for LOGIN_LOG in /var/log/lastlog /var/log/faillog /var/log/tallylog; do
    [ -e "$LOGIN_LOG" ] && echo "-w $LOGIN_LOG -p wa -k logins" >> /etc/audit/rules.d/hardening.rules
done
[ -e /etc/security/opasswd ] && echo "-w /etc/security/opasswd -p wa -k identity" >> /etc/audit/rules.d/hardening.rules
[ -d /etc/network ] && echo "-w /etc/network/ -p wa -k network_config" >> /etc/audit/rules.d/hardening.rules

# SSH keys of every account that can log in - cloud images ship a default
# user with passwordless sudo next to root. The whole ~/.ssh is watched rather
# than authorized_keys: sshd reads authorized_keys2 as well, and a watch can't
# be set on a file that isn't there yet. sort -u: a duplicate rule is an error.
awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $6}' /etc/passwd | sort -u | \
    while read -r HOME_DIR; do
        if [ -d "$HOME_DIR/.ssh" ]; then
            echo "-w $HOME_DIR/.ssh/ -p wa -k authorized_keys"
        fi
    done >> /etc/audit/rules.d/hardening.rules

cat >> /etc/audit/rules.d/hardening.rules << 'EOF'

# Make the configuration immutable (requires reboot to change)
-e 2
EOF

# auditd.service ships with ProtectHome=true, and augenrules loads the rules
# from inside that sandbox. /root and /home are hidden there, so the ~/.ssh
# watches fail with "No such file or directory" - and auditctl stops at the
# first failure, silently dropping every rule after it. Read-only is enough
# for the paths to resolve.
mkdir -p /etc/systemd/system/auditd.service.d
cat > /etc/systemd/system/auditd.service.d/serverus-sshnape.conf << 'EOF'
# Managed by serverus-sshnape: let augenrules see ~/.ssh of root and users
[Service]
ProtectHome=read-only
EOF
systemctl daemon-reload

# On re-runs the rules are locked (-e 2) until the next reboot
AUDIT_LOCKED=""
auditctl -s 2>/dev/null | grep -q '^enabled 2' && AUDIT_LOCKED=1

systemctl enable auditd > /dev/null 2>&1 || true
service auditd restart > /dev/null 2>&1 || systemctl restart auditd > /dev/null 2>&1 || true

# A rule that fails to load takes all the rules after it down. The lock is
# the last line of the file: if it's on, everything before it made it in.
sleep 1
AUDIT_STATE=ok
if ! auditctl -s 2>/dev/null | grep -q '^enabled 2'; then
    AUDIT_STATE=broken
elif [ -n "$AUDIT_LOCKED" ]; then
    # Locked before we came: is every watch in the file among the loaded ones?
    AUDIT_LOADED=$(auditctl -l 2>/dev/null)
    AUDIT_MISSING=$(sed -nE 's|^-w ([^ ]*[^ /])/? .*|\1|p' /etc/audit/rules.d/hardening.rules | \
        while read -r WATCHED; do
            echo "$AUDIT_LOADED" | grep -qF -- "-w $WATCHED -p " || echo "$WATCHED"
        done)
    [ -z "$AUDIT_MISSING" ] || AUDIT_STATE=reboot
fi

# Enable process accounting
systemctl enable --now acct > /dev/null 2>&1 || true

case $AUDIT_STATE in
    ok)     ok "Audit: SSH keys, users, sudoers, cron, systemd, PAM" ;;
    reboot) warn "Audit: new rules are saved, they load at the next reboot (locked until then)" ;;
    *)      warn "Audit: not all rules loaded, so change alerts may not fire. Check: augenrules --load" ;;
esac

# -------------------------------------------------------------------------
# Create security check script
# -------------------------------------------------------------------------

# What changed, who did it, with what. Used by security-check and by the
# Telegram watcher.
mkdir -p /usr/local/lib/serverus-sshnape
cat > /usr/local/lib/serverus-sshnape/audit-changes << 'EOF'
#!/bin/bash
# Usage: audit-changes <audit key> <from> <to>    (times in epoch seconds)
# Prints one line per change auditd recorded under that key in that window:
#   file <tab> who <tab> program
# who is the account that logged in (auid), however it became root later;
# 4294967295 means nobody logged in, e.g. a service. "-" stands for unknown.
# Skipped: rule loads by auditctl, and the temp files editors, sed -i and
# passwd leave behind (authorized_keys~, .swp, sedAbC123, shadow+). Relative
# paths are made absolute with the CWD record - vim saves by a relative name.
# --input-logs: without it ausearch reads stdin whenever stdin isn't a tty.
KEY=$1
FROM=$2
TO=$3
# ~/.ssh is watched as a whole; only the files sshd reads keys from count
ONLY=""
[ "$KEY" = authorized_keys ] && ONLY='/authorized_keys2?$'

ausearch --input-logs -k "$KEY" \
        -ts "$(date -d "@$FROM" '+%x')" "$(date -d "@$FROM" '+%T')" 2>/dev/null | \
    awk -v from="$FROM" -v to="$TO" -v only="$ONLY" '
        function field(k,   v) {
            if (!match($0, " " k "=(\"[^\"]*\"|[^ ]+)")) return ""
            v = substr($0, RSTART + length(k) + 2, RLENGTH - length(k) - 2)
            gsub(/"/, "", v)
            return v
        }
        match($0, /msg=audit\([0-9.]+:[0-9]+\)/) {
            id = substr($0, RSTART + 10, RLENGTH - 11)
            t = substr(id, 1, index(id, ":") - 1) + 0
            if (t < from || t >= to) next
            if ($0 ~ /^type=SYSCALL/) {
                if (field("exe") ~ /\/auditctl$/) next
                sys[id] = 1; who[id] = field("auid"); exe[id] = field("exe")
            } else if ($0 ~ /^type=CWD/) {
                cwd[id] = field("cwd")
            } else if ($0 ~ /^type=PATH/ && $0 !~ /nametype=PARENT/) {
                n = field("name")
                if (n != "" && n != "(null)") names[id] = names[id] SUBSEP n
            }
        }
        END {
            for (id in sys) {
                c = split(substr(names[id], 2), list, SUBSEP)
                # No file name on record, e.g. a chmod through an open file
                if (c == 0) {
                    if (only == "") print "-\t" who[id] "\t" exe[id]
                    continue
                }
                for (i = 1; i <= c; i++) {
                    f = list[i]
                    if (f !~ /^\//) f = cwd[id] "/" f
                    if (f ~ /(~|\+|-|\.sw[a-p]|\/4913|\.lock)$/) continue
                    if (f ~ /\/sed[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]$/) continue
                    if (only != "" && f !~ only) continue
                    print f "\t" who[id] "\t" exe[id]
                }
            }
        }' | \
    while IFS=$'\t' read -r FILE AUID EXE; do
        if [ -z "$AUID" ] || [ "$AUID" = 4294967295 ]; then
            WHO="a system service (nobody logged in)"
        else
            WHO=$(getent passwd "$AUID" | cut -d: -f1)
            WHO=${WHO:-uid $AUID}
        fi
        PROG=${EXE##*/}
        PROG=${PROG%.basic}
        PROG=${PROG%.tiny}
        printf '%s\t%s\t%s\n' "$FILE" "$WHO" "${PROG:--}"
    done | sort -u
EOF
chmod 755 /usr/local/lib/serverus-sshnape/audit-changes

# auditd records every write to /etc/ssh, also one that leaves the file as it
# was: some providers run `sed -i` on sshd_config at every boot. Comparing two
# of these tells a real change from a rewrite.
cat > /usr/local/lib/serverus-sshnape/ssh-config-sum << 'EOF'
#!/bin/bash
# Prints the state of /etc/ssh: a content hash for every file, then
# permissions and owner for everything. Same output twice = nothing changed.
# LC_ALL=C: the order must not depend on who runs it.
{
    find /etc/ssh -type f -exec sha256sum {} +
    find /etc/ssh -exec stat -c '%a %U:%G %N' {} +
} 2>/dev/null | LC_ALL=C sort
EOF
chmod 755 /usr/local/lib/serverus-sshnape/ssh-config-sum

cat > /usr/local/lib/serverus-sshnape/listening << 'EOF'
#!/bin/bash
# Prints what listens on a reachable address, one per line: tcp/22, udp/123.
# Skipped: loopback-only listeners, and the UDP sockets of the Cloudflare
# Tunnel. cloudflared talks to Cloudflare from four of them, on random ports
# that are new at every restart, and nothing connects to them from outside.
# Told apart by the service's process id, not by name: anything can call
# itself cloudflared.
CF_PID=$(systemctl show -p MainPID --value cloudflared 2>/dev/null)
[[ "$CF_PID" =~ ^[0-9]+$ ]] || CF_PID=0
ss -Hltunp 2>/dev/null | awk -v cf="$CF_PID" '{
    if (cf > 0 && $1 == "udp" && index($0, "pid=" cf ",")) next
    n = split($5, a, ":"); port = a[n]; addr = substr($5, 1, length($5) - length(port) - 1)
    if (addr !~ /^127\./ && addr != "[::1]") print $1 "/" port
}' | sort -u
EOF
chmod 755 /usr/local/lib/serverus-sshnape/listening

cat > /usr/local/bin/security-check << 'SECSCRIPT'
#!/bin/bash
# =============================================================================
# Quick Security Check Script
# Run this to see if anything suspicious happened
# =============================================================================

BOLD='\033[1m'
NC='\033[0m'

# sshd logs under 'sshd', or 'sshd-session' since OpenSSH 9.8. Read the journal
# directly: wtmp (behind `last`) is going away on newer releases.
ssh_log() {
    journalctl -t sshd -t sshd-session --since "$1" --no-pager -o short-iso 2>/dev/null
}

# The verdict: a few lines saying whether anything needs a look. Plain text,
# so the same output works in a terminal and in Telegram (/status).
brief() {
    local WARN=()
    local DAY="24 hours ago"
    local SINCE SETUP_DONE
    # Setup changes SSH keys, config and users itself - count from when it finished
    SINCE=$(date -d "$DAY" +%s)
    SETUP_DONE=$(cat /var/lib/serverus-sshnape/setup-done 2>/dev/null)
    [ "${SETUP_DONE:-0}" -gt "$SINCE" ] 2>/dev/null && SINCE=$SETUP_DONE

    # Changes to who can get in - always worth a look, even when it was you
    local ENTRY KEY LABEL CHANGES FILES BY
    local SSH_SUM=/var/lib/serverus-sshnape/ssh-config.sum SSH_SUM_NOW
    for ENTRY in "authorized_keys:SSH login keys" "ssh_config:SSH server config" "sudoers:sudo rules" \
                 "identity:Users, groups or passwords" "cron:Scheduled jobs (cron)"; do
        KEY=${ENTRY%%:*}
        LABEL=${ENTRY#*:}
        CHANGES=$(/usr/local/lib/serverus-sshnape/audit-changes "$KEY" "$SINCE" "$(date +%s)")
        [ -n "$CHANGES" ] || continue
        # Written to, but nothing in /etc/ssh differs from the state saved
        # before this window began: a rewrite, like the `sed -i` some
        # providers run on sshd_config at every boot. The saved state is from
        # setup or from the last real change (its file's date says when).
        if [ "$KEY" = ssh_config ] && [ -f "$SSH_SUM" ] && [ "$(stat -c %Y "$SSH_SUM")" -lt "$SINCE" ]; then
            SSH_SUM_NOW=$(/usr/local/lib/serverus-sshnape/ssh-config-sum)
            [ -n "$SSH_SUM_NOW" ] && [ "$SSH_SUM_NOW" = "$(cat "$SSH_SUM")" ] && continue
        fi
        FILES=$(echo "$CHANGES" | cut -f1 | grep -vx -- - | sort -u | head -3 | paste -sd, - | sed 's/,/, /g')
        BY=$(echo "$CHANGES" | awk -F'\t' '{print $2 ($3 != "-" ? " using " $3 : "")}' | sort -u | paste -sd';' - | sed 's/;/; /g')
        WARN+=("$LABEL changed${FILES:+: $FILES} (by $BY)")
    done

    local KILLED
    KILLED=$(journalctl -k --since "$DAY" --no-pager -o cat 2>/dev/null | \
        sed -nE 's/.*Killed process [0-9]+ \(([^)]+)\).*/\1/p' | sort -u | paste -sd, -)
    [ -n "$KILLED" ] && WARN+=("Out of memory - killed: $KILLED")

    local DISK
    DISK=$(df -P / | awk 'NR == 2 {gsub("%", "", $5); print $5}')
    [ "$DISK" -ge 90 ] && WARN+=("Disk is ${DISK}% full")

    local FAILED_UNITS
    FAILED_UNITS=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, -)
    [ -n "$FAILED_UNITS" ] && WARN+=("Failed services: $FAILED_UNITS")

    local FIREWALL="off"
    if ufw status 2>/dev/null | grep -q '^Status: active'; then
        FIREWALL="on"
    fi
    [ "$FIREWALL" = "on" ] || WARN+=("Firewall is off")

    local F2B="on"
    systemctl is-active --quiet fail2ban || { F2B="off"; WARN+=("Fail2ban is not running"); }

    local CLOCK="synced"
    [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = "yes" ] || { CLOCK="not synced"; WARN+=("Clock is not synced"); }

    # Tunnel-only server: the tunnel is how visitors get in, and 80/443 stay shut
    local TUNNEL=""
    if [ -f /etc/serverus-sshnape/tunnel-only ]; then
        TUNNEL=" · tunnel $(/usr/local/lib/serverus-sshnape/tunnel-state)"
        [ "$TUNNEL" = " · tunnel up" ] || WARN+=("Cloudflare Tunnel is down - your sites are unreachable")
        if ufw status 2>/dev/null | grep -qE '^(80|443)(/tcp)? +ALLOW'; then
            WARN+=("Port 80 or 443 is open in the firewall - this server is meant to be reachable through the tunnel only")
        fi
    fi

    # Informational - logins are counted, not judged
    local LOGIN_COUNT LOGIN_IPS
    LOGIN_COUNT=$(ssh_log "$DAY" | grep -cE 'Accepted [a-z-]+ for ')
    LOGIN_IPS=$(ssh_log "$DAY" | sed -nE 's/.*Accepted [a-z-]+ for [^ ]+ from ([^ ]+) port.*/\1/p' | sort -u | grep -c .)

    local FAILS FAIL_COUNT FAIL_IPS BANNED
    FAILS=$(ssh_log "$DAY" | grep -E 'Invalid user|invalid user|Failed (publickey|password)|authenticating user|maximum authentication attempts')
    FAIL_COUNT=$(printf '%s' "$FAILS" | grep -c .)
    FAIL_IPS=$(echo "$FAILS" | sed -nE 's/.* ([0-9a-fA-F.:]+) port [0-9]+.*/\1/p' | sort -u | grep -c .)
    BANNED=$(fail2ban-client status sshd 2>/dev/null | sed -nE 's/.*Currently banned:\s*([0-9]+).*/\1/p')

    local MEM REBOOT="no reboot pending"
    MEM=$(free -h | awk '/^Mem:/ {m = $3 "/" $2} /^Swap:/ {s = $3} END {print "RAM " m " · swap " s}')
    if [ -f /var/run/reboot-required ]; then
        REBOOT="reboot pending (04:00 UTC)"
    fi

    if [ ${#WARN[@]} -eq 0 ]; then
        echo "All good"
    else
        echo "${#WARN[@]} thing(s) to look at:"
        printf '• %s\n' "${WARN[@]}"
    fi
    echo ""
    echo "Logins (24h): $LOGIN_COUNT from $LOGIN_IPS IPs"
    echo "Failed SSH attempts (24h): $FAIL_COUNT from $FAIL_IPS IPs · ${BANNED:-0} banned now"
    echo "Open ports: $(/usr/local/lib/serverus-sshnape/listening | sort -t/ -k2 -n -u | paste -sd, - | sed 's/,/, /g')"
    echo "Disk ${DISK}% · $MEM"
    echo "Firewall $FIREWALL · fail2ban $F2B · clock $CLOCK$TUNNEL"
    echo "$(uptime -p 2>/dev/null) · $REBOOT"
}

if [ "$1" = "--brief" ]; then
    brief
    exit 0
fi

brief
echo ""

echo -e "${BOLD}Logins, last 7 days${NC}"
LOGINS=$(ssh_log "7 days ago" | grep -E 'Accepted (publickey|password|keyboard-interactive)' | tail -10)
echo "${LOGINS:-none}"
echo ""

# With password auth off these are key failures and probes for users that
# don't exist, not "Failed password"
echo -e "${BOLD}Failed SSH attempts, last 24h, top sources${NC}"
FAILS=$(ssh_log "24 hours ago" | grep -E 'Invalid user|invalid user|Failed (publickey|password)|authenticating user|maximum authentication attempts')
if [ -n "$FAILS" ]; then
    echo "$FAILS" | sed -nE 's/.* ([0-9a-fA-F.:]+) port [0-9]+.*/\1/p' | sort | uniq -c | sort -rn | head -5
else
    echo "none"
fi
echo ""

echo -e "${BOLD}Logged in now${NC}"
WHO=$(who)
echo "${WHO:-nobody}"
echo ""

echo -e "${BOLD}Fail2ban${NC}"
if systemctl is-active --quiet fail2ban; then
    for JAIL in sshd recidive; do
        BANNED=$(fail2ban-client status "$JAIL" 2>/dev/null | sed -nE 's/.*Currently banned:\s*([0-9]+).*/\1/p')
        TOTAL=$(fail2ban-client status "$JAIL" 2>/dev/null | sed -nE 's/.*Total banned:\s*([0-9]+).*/\1/p')
        [ -n "$BANNED" ] && echo "$JAIL: $BANNED banned now, $TOTAL total"
    done
else
    echo "not running"
fi
echo ""

echo -e "${BOLD}User changes today (audit)${NC}"
EVENTS=$(ausearch --input-logs -k user_modification -ts today -i 2>/dev/null | grep "type=SYSCALL" | tail -5)
echo "${EVENTS:-none}"
echo ""

echo -e "${BOLD}SSH key changes today (audit)${NC}"
EVENTS=$(/usr/local/lib/serverus-sshnape/audit-changes authorized_keys "$(date -d 00:00 +%s)" "$(date +%s)" | \
    awk -F'\t' '{print $1 " - by " $2 " using " $3}')
echo "${EVENTS:-none}"
echo ""

echo -e "${BOLD}Listening${NC}"
ss -tlnp | grep LISTEN
echo ""

echo -e "${BOLD}Firewall${NC}"
ufw status | head -10
echo ""

echo "More: journalctl -t sshd -t sshd-session -f · ausearch -k authorized_keys -i · aureport --login"
SECSCRIPT

chmod 755 /usr/local/bin/security-check

# Older runs of this script left a copy in /root. Replace it with a symlink so
# both paths keep working.
if [ -e /root/security-check.sh ] && [ ! -L /root/security-check.sh ]; then
    rm -f /root/security-check.sh
fi
ln -sfn /usr/local/bin/security-check /root/security-check.sh

ok "security-check installed"

# -------------------------------------------------------------------------
# Disable unnecessary services
# -------------------------------------------------------------------------

# List of services to disable if they exist
SERVICES_TO_DISABLE="cups avahi-daemon rpcbind nfs-server"

for service in $SERVICES_TO_DISABLE; do
    if systemctl list-unit-files | grep -q "^${service}"; then
        systemctl disable "$service" > /dev/null 2>&1 || true
        systemctl stop "$service" > /dev/null 2>&1 || true
    fi
done

# systemd-resolved also answers LLMNR and mDNS, on every address (ports 5355
# and 5353). Those find machines by name on a home or office network; a server
# has no use for them. Ordinary DNS lookups are not affected.
if systemctl is-active --quiet systemd-resolved 2> /dev/null; then
    RESOLVED_CONF=/etc/systemd/resolved.conf.d/90-serverus-sshnape.conf
    if ! printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' | cmp -s - "$RESOLVED_CONF" 2> /dev/null; then
        mkdir -p /etc/systemd/resolved.conf.d
        printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$RESOLVED_CONF"
        systemctl restart systemd-resolved > /dev/null 2>&1 || true
    fi
fi

# -------------------------------------------------------------------------
# Quiet login message
# -------------------------------------------------------------------------
# Ubuntu's login banner advertises Ubuntu Pro, ESM and docs links on every
# login. Turn those parts off; updates pending, reboot required and new
# release stay. chmod -x is how update-motd parts are meant to be disabled.
# Debian has none of this, so it's Ubuntu only.
if [ "$ID" = "ubuntu" ]; then
    for part in 10-help-text 50-motd-news 88-esm-announce 91-contract-ua-esm-status 90-updates-available; do
        [ -f "/etc/update-motd.d/$part" ] && chmod -x "/etc/update-motd.d/$part"
    done
    [ -f /etc/default/motd-news ] && sed -i 's/^ENABLED=.*/ENABLED=0/' /etc/default/motd-news
    systemctl disable --now motd-news.timer > /dev/null 2>&1 || true
    command -v pro > /dev/null 2>&1 && pro config set apt_news=false > /dev/null 2>&1 || true

    # The update count, minus the ESM lines Ubuntu mixes into it
    cat > /etc/update-motd.d/90-serverus-sshnape-updates << 'EOF'
#!/bin/sh
# Managed by serverus-sshnape: 90-updates-available without the ESM ads
stamp=/var/lib/update-notifier/updates-available
[ -r "$stamp" ] || exit 0
grep -viE 'esm|expanded security|pro status' "$stamp" | cat -s
EOF
    chmod 755 /etc/update-motd.d/90-serverus-sshnape-updates
    ok "Login message: no Ubuntu Pro ads"
fi

# -------------------------------------------------------------------------
# Lock root password
# -------------------------------------------------------------------------
passwd -l root > /dev/null 2>&1
ok "Root password locked"

# You aren't always the only way in: cloud images come with a default user
# ("debian", "ubuntu"), usually with passwordless sudo
OTHERS=$(awk -F: -v me="$LOGIN_USER" '$3 >= 1000 && $3 < 65000 && $1 != me && $7 !~ /(nologin|false)$/ {print $1 ":" $6}' /etc/passwd | \
    while IFS=: read -r ACCOUNT HOME_DIR; do
        if grep -qsE '^[[:space:]]*[^#[:space:]]' "$HOME_DIR/.ssh/authorized_keys" "$HOME_DIR/.ssh/authorized_keys2"; then
            echo "$ACCOUNT"
        fi
    done | paste -sd, - | sed 's/,/, /g')
if [ -n "$OTHERS" ]; then
    warn "Can also log in with an SSH key: $OTHERS. Not yours? Empty their ~/.ssh/authorized_keys"
fi

# -------------------------------------------------------------------------
# Tunnel-only: is anything else set up to answer the internet?
# -------------------------------------------------------------------------
# cloudflared reaches your web server on 127.0.0.1, so nothing but SSH needs
# to listen on a public address. Whatever does is one firewall rule away from
# showing the world what runs on this IP.
if [ -n "$TUNNEL_ONLY" ]; then
    LISTENING=$(ss -Hltnp 2> /dev/null | awk '{
        n = split($4, a, ":"); port = a[n]; addr = substr($4, 1, length($4) - length(port) - 1)
        if (addr ~ /^127\./ || addr == "[::1]" || port == 22) next
        prog = "?"
        if (match($0, /\(\("[^"]+"/)) prog = substr($0, RSTART + 3, RLENGTH - 4)
        print port " (" prog ")"
    }' | sort -un | paste -sd, - | sed 's/,/, /g')
    if [ -n "$LISTENING" ]; then
        warn "Listening on every address instead of 127.0.0.1: $LISTENING. Only the firewall keeps these private. Bind them to 127.0.0.1"
    fi

    if command -v docker > /dev/null 2>&1; then
        PUBLISHED=$(docker ps --format '{{.Names}} {{.Ports}}' 2> /dev/null < /dev/null | \
            awk '$0 ~ /(0\.0\.0\.0|\[::\]|::):[0-9]/ {print $1}' | sort -u | paste -sd, - | sed 's/,/, /g')
        if [ -n "$PUBLISHED" ]; then
            warn "Containers publishing ports on every address: $PUBLISHED. Write them as \"127.0.0.1:PORT:PORT\""
        fi
    fi
fi

# /etc/ssh as this run leaves it. A later write to it only counts as a change
# when the result differs from this.
mkdir -p /var/lib/serverus-sshnape
/usr/local/lib/serverus-sshnape/ssh-config-sum > /var/lib/serverus-sshnape/ssh-config.sum

# -------------------------------------------------------------------------
# Telegram alerts
# -------------------------------------------------------------------------
# Runs last: every file this script touches is audited, and the watcher's
# starting point is set below, so none of our own changes get reported.
if [ -n "$TG_TOKEN" ]; then
    mkdir -p /etc/serverus-sshnape
    # The name alerts start with and commands take. Given just now, or the one
    # this server already had, or its hostname.
    TG_LABEL=$TG_NAME
    [ -n "$TG_LABEL" ] || TG_LABEL=$( . /etc/serverus-sshnape/telegram.env 2> /dev/null; echo "${TG_LABEL:-}" )
    [ -n "$TG_LABEL" ] || TG_LABEL=$(hostname -s 2>/dev/null || hostname)
    TG_LABEL=$(printf '%s' "$TG_LABEL" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9._-]+/-/g; s/^-+//; s/-+$//' | cut -c1-32)
    [ -n "$TG_LABEL" ] || TG_LABEL=server
    ( umask 077; printf 'TG_TOKEN=%q\nTG_CHAT=%q\nTG_LABEL=%q\n' "$TG_TOKEN" "$TG_CHAT" "$TG_LABEL" > /etc/serverus-sshnape/telegram.env )
fi

# Also refreshed on plain re-runs, so a box that already has alerts keeps them
if [ -f /etc/serverus-sshnape/telegram.env ]; then
    mkdir -p /usr/local/lib/serverus-sshnape /var/lib/serverus-sshnape

    cat > /usr/local/bin/send-alert << 'EOF'
#!/bin/bash
# Send a Telegram alert: send-alert "backup failed"
# Exits non-zero if the message didn't go out.
CONF=/etc/serverus-sshnape/telegram.env
[ -r "$CONF" ] || { echo "Alerts not configured ($CONF missing)" >&2; exit 1; }
[ $# -gt 0 ] || { echo "Usage: send-alert <message>" >&2; exit 1; }
. "$CONF"
# The URL holds the token: handed to curl on stdin, not as an argument, where
# every user on the box could read it from `ps`
curl -sf --max-time 10 -o /dev/null \
    --data-urlencode "chat_id=$TG_CHAT" \
    --data-urlencode "text=[$TG_LABEL] $*" \
    -K - <<< "url = \"https://api.telegram.org/bot$TG_TOKEN/sendMessage\""
EOF
    chmod 755 /usr/local/bin/send-alert

    # SSH logins, via PAM. Only new IPs alert: your own logins and deploys
    # (Kamal connects several times per deploy) go quiet after the first.
    cat > /usr/local/lib/serverus-sshnape/login-alert << 'EOF'
#!/bin/bash
# Called by pam_exec when an SSH session opens. Must never block or fail a
# login, so all the work happens in the background and this exits at once.
[ "$PAM_TYPE" = "open_session" ] || exit 0
# PAM doesn't promise a PATH
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
(
    KNOWN=/var/lib/serverus-sshnape/known-ips
    IP="${PAM_RHOST:-unknown}"
    NOW=$(date +%s)
    MONTH=2592000

    exec 9> "$KNOWN.lock"
    flock -w 5 9 || exit 0
    touch "$KNOWN"
    LAST=$(awk -v ip="$IP" '$1 == ip {print $2}' "$KNOWN")
    # Refresh this IP, forget any not seen for a month
    awk -v ip="$IP" -v now="$NOW" -v month="$MONTH" '$1 != ip && now - $2 < month' "$KNOWN" > "$KNOWN.tmp"
    echo "$IP $NOW" >> "$KNOWN.tmp"
    mv "$KNOWN.tmp" "$KNOWN"

    if [ -z "$LAST" ] || [ $((NOW - LAST)) -ge "$MONTH" ]; then
        /usr/local/bin/send-alert "SSH login from a new IP"
    fi
) < /dev/null > /dev/null 2>&1 &
exit 0
EOF
    chmod 755 /usr/local/lib/serverus-sshnape/login-alert

    # 'optional' + quiet: if the hook breaks, logins carry on regardless
    PAM_LINE="session optional pam_exec.so quiet /usr/local/lib/serverus-sshnape/login-alert"
    grep -qxF "$PAM_LINE" /etc/pam.d/sshd || echo "$PAM_LINE" >> /etc/pam.d/sshd

    # Everything else is checked once a minute
    cat > /usr/local/lib/serverus-sshnape/watch << 'EOF'
#!/bin/bash
# Runs every minute from serverus-sshnape-watch.timer. Collects anything critical
# since the last run into one Telegram message.
STATE=/var/lib/serverus-sshnape
MSG=""
NOW=$(date +%s)

# Changes to the files that decide who gets in. auditd records them; each run
# reads the window from where the last one stopped to a few seconds ago, which
# leaves time for auditd to finish writing the newest events.
# Not ausearch --checkpoint: it saves the last event of any kind, then can't
# find it again under -k, and silently discards everything after it.
AUDIT_FROM=$(cat "$STATE/audit.since" 2>/dev/null)
AUDIT_TO=$((NOW - 5))
if [ -n "$AUDIT_FROM" ] && [ "$AUDIT_FROM" -lt "$AUDIT_TO" ]; then
    for KEY in authorized_keys ssh_config sudoers identity cron; do
        CHANGES=$(/usr/local/lib/serverus-sshnape/audit-changes "$KEY" "$AUDIT_FROM" "$AUDIT_TO")
        [ -n "$CHANGES" ] || continue
        if [ "$KEY" = ssh_config ]; then
            # Written to, but is anything different? Some providers run
            # `sed -i` on sshd_config at every boot, which rewrites it as it
            # was. Only a /etc/ssh that differs from the last known one alerts.
            SSH_SUM=$(/usr/local/lib/serverus-sshnape/ssh-config-sum)
            if [ -n "$SSH_SUM" ]; then
                [ "$SSH_SUM" = "$(cat "$STATE/ssh-config.sum" 2>/dev/null)" ] && continue
                echo "$SSH_SUM" > "$STATE/ssh-config.sum"
            fi
        fi
        FILES=$(echo "$CHANGES" | cut -f1 | grep -vx -- - | sort -u)
        BY=$(echo "$CHANGES" | awk -F'\t' '{print $2 ($3 != "-" ? " using " $3 : "")}' | sort -u | paste -sd';' - | sed 's/;/; /g')
        case $KEY in
            authorized_keys)
                # Whose keys: the owner of the home directory the file sits in
                OWNERS=$(echo "$FILES" | while read -r FILE; do stat -c %U "${FILE%/.ssh/*}" 2>/dev/null; done | \
                    sort -u | paste -sd, - | sed 's/,/, /g')
                OWNERS=${OWNERS:-an account}
                HEAD="SSH login keys changed for $OWNERS"; FALLBACK="~/.ssh/authorized_keys"
                IFNOT="Not you? Someone can now log in as $OWNERS. Check the file and remove any key you don't know, right away." ;;
            ssh_config) HEAD="SSH server config changed"; FALLBACK=/etc/ssh/
                IFNOT="Not you? Someone may be opening a way in, like turning password login back on." ;;
            sudoers) HEAD="sudo rules changed"; FALLBACK=/etc/sudoers
                IFNOT="Not you? Someone may be giving an account full root rights." ;;
            identity) HEAD="Users, groups or passwords changed"; FALLBACK="/etc/passwd, /etc/shadow or /etc/group"
                IFNOT="Not you? Someone may have added an account or set a password to get back in." ;;
            cron) HEAD="Scheduled jobs (cron) changed"; FALLBACK=/etc/cron*
                IFNOT="Not you? Attackers add cron jobs so they come back even after you kick them out." ;;
        esac
        FILES=$(echo "$FILES" | head -5 | paste -sd, - | sed 's/,/, /g')
        MSG+=$'\n\n'"$HEAD"$'\n'"File: ${FILES:-$FALLBACK}"$'\n'"By: $BY"$'\n'"$IFNOT"
    done
fi
[ -n "$AUDIT_FROM" ] && [ "$AUDIT_FROM" -ge "$AUDIT_TO" ] || echo "$AUDIT_TO" > "$STATE/audit.since"

# Processes killed for running out of memory
SINCE=$(cat "$STATE/kernel.since" 2>/dev/null)
echo "$NOW" > "$STATE/kernel.since"
if [ -n "$SINCE" ] && [ "$SINCE" -lt "$NOW" ]; then
    KILLED=$(journalctl -k --since "@$SINCE" --until "@$((NOW - 1))" --no-pager -o cat 2>/dev/null | \
        sed -nE 's/.*Killed process [0-9]+ \(([^)]+)\).*/\1/p' | sort -u | paste -sd, -)
    [ -n "$KILLED" ] && MSG+=$'\n\n'"Out of memory - killed: $KILLED"
fi

# Something new listening on a reachable address - your new app, or not.
# Loopback-only listeners and the tunnel's own UDP sockets are skipped. The
# baseline only grows, so a service that restarts doesn't re-alert.
PORTS="$STATE/listen-ports"
CURRENT=$(/usr/local/lib/serverus-sshnape/listening)
if [ -f "$PORTS" ]; then
    NEW=$(comm -13 "$PORTS" <(echo "$CURRENT") | paste -sd, - | sed 's/,/, /g')
    if [ -n "$NEW" ]; then
        MSG+=$'\n\n'"New listening port(s): $NEW"
        sort -u "$PORTS" <(echo "$CURRENT") > "$PORTS.tmp" && mv "$PORTS.tmp" "$PORTS"
    fi
else
    echo "$CURRENT" > "$PORTS"
fi

# Tunnel-only server: the tunnel is how visitors get in. Down on two checks in
# a row alerts once (a restart is over by then), and so does coming back.
if [ -f /etc/serverus-sshnape/tunnel-only ]; then
    if [ "$(/usr/local/lib/serverus-sshnape/tunnel-state)" = up ]; then
        [ -f "$STATE/tunnel-alerted" ] && MSG+=$'\n\n'"Cloudflare Tunnel is connected again"
        rm -f "$STATE/tunnel-down" "$STATE/tunnel-alerted"
    elif [ ! -f "$STATE/tunnel-down" ]; then
        touch "$STATE/tunnel-down"
    elif [ ! -f "$STATE/tunnel-alerted" ]; then
        MSG+=$'\n\n'"Cloudflare Tunnel is down - your sites are unreachable"$'\n'"Look: journalctl -u cloudflared -n 30"
        touch "$STATE/tunnel-alerted"
    fi
fi

# Monday morning check-in, so silence can't be mistaken for "all good"
DIGEST="$STATE/digest-sent"
if [ "$(date -u +%u%H)" = "108" ] && { [ ! -f "$DIGEST" ] || [ $((NOW - $(stat -c %Y "$DIGEST"))) -ge 518400 ]; }; then
    /usr/local/bin/send-alert "Weekly check-in
$(/usr/local/bin/security-check --brief)" && touch "$DIGEST"
fi

# Disk almost full - once a day while it stays that way
DISK=$(df -P / | awk 'NR == 2 {gsub("%", "", $5); print $5}')
if [ "$DISK" -ge 90 ]; then
    FLAG="$STATE/disk-alerted"
    if [ ! -f "$FLAG" ] || [ $((NOW - $(stat -c %Y "$FLAG"))) -ge 86400 ]; then
        MSG+=$'\n\n'"Disk is ${DISK}% full"
        touch "$FLAG"
    fi
else
    rm -f "$STATE/disk-alerted"
fi

# Anything that failed to send last time goes out with this batch
PENDING="$STATE/pending"
[ -s "$PENDING" ] && MSG="$(cat "$PENDING")$MSG"
[ -n "$MSG" ] || exit 0
MSG=${MSG:0:3500}
if /usr/local/bin/send-alert "Needs a look$MSG"; then
    rm -f "$PENDING"
else
    printf '%s' "$MSG" > "$PENDING"
fi
EOF
    chmod 755 /usr/local/lib/serverus-sshnape/watch

    cat > /etc/systemd/system/serverus-sshnape-watch.service << 'EOF'
[Unit]
Description=serverus-sshnape alert checks

[Service]
Type=oneshot
ExecStart=/usr/local/lib/serverus-sshnape/watch
EOF

    cat > /etc/systemd/system/serverus-sshnape-watch.timer << 'EOF'
[Unit]
Description=Run serverus-sshnape alert checks every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

    # Tells you the 04:00 auto-reboot happened - or that something crashed.
    # Retries because the network may not be fully up yet.
    cat > /etc/systemd/system/serverus-sshnape-boot-alert.service << 'EOF'
[Unit]
Description=Send a Telegram alert when the server boots
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'for i in 1 2 3 4 5 6 7 8 9 10; do /usr/local/bin/send-alert "Server booted" && exit 0; sleep 10; done'

[Install]
WantedBy=multi-user.target
EOF

    # Turns alerts off again. The bot runs it on /remove, or you do by hand.
    cat > /usr/local/lib/serverus-sshnape/telegram-off << 'EOF'
#!/bin/bash
# Stops this server's Telegram alerts and forgets the bot's token. The bot runs
# it on "/remove <name>"; by hand it does the same. To turn alerts back on, run
# the setup script again and answer yes to Telegram.
systemctl disable --now serverus-sshnape-watch.timer serverus-sshnape-boot-alert.service > /dev/null 2>&1
systemctl stop serverus-sshnape-watch.service > /dev/null 2>&1
sed -i '\|pam_exec.so quiet /usr/local/lib/serverus-sshnape/login-alert|d' /etc/pam.d/sshd
rm -f /etc/serverus-sshnape/telegram.env
rm -f /etc/systemd/system/serverus-sshnape-watch.service /etc/systemd/system/serverus-sshnape-watch.timer \
    /etc/systemd/system/serverus-sshnape-boot-alert.service
systemctl disable serverus-sshnape-bot.service > /dev/null 2>&1
rm -f /etc/systemd/system/serverus-sshnape-bot.service
systemctl daemon-reload
# Last: when the bot itself started this, stopping the bot can end this script
systemctl stop serverus-sshnape-bot.service > /dev/null 2>&1
exit 0
EOF
    chmod 755 /usr/local/lib/serverus-sshnape/telegram-off

    # Answers commands in Telegram. Python because it has to parse Telegram's
    # JSON replies; python3 is already here as a fail2ban dependency.
    cat > /usr/local/lib/serverus-sshnape/bot.py << 'EOF'
#!/usr/bin/env python3
"""Answers Telegram commands for this server.

One bot serves any number of servers. Each server runs this program, and they
all read the same incoming messages: Telegram keeps handing a message out until
someone confirms it, so no server confirms a message before every server has
had time to read it.

Only the chat picked during setup gets an answer; everyone else is ignored.
Nothing typed in Telegram is executed. Every command maps to one fixed action:
  /status [name]        the security-check verdict (read-only)
  /servers              one line from every server (read-only)
  /reboot <name>        reboot this server
  /shutdown <name> yes  power this server off
  /remove <name>        stop this server's alerts and forget the bot
The three that change something only act when they carry this server's name.
"""
import email.utils
import json
import random
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

# Let bash read the env file it wrote with printf %q
TOKEN, CHAT, LABEL = subprocess.check_output(
    ["bash", "-c", '. /etc/serverus-sshnape/telegram.env && printf "%s\\n%s\\n%s" "$TG_TOKEN" "$TG_CHAT" "$TG_LABEL"'],
    universal_newlines=True,
).split("\n")
NAME = LABEL.lower()

API = "https://api.telegram.org"
POLL = 3    # seconds between looks at the incoming messages
KEEP = 120  # seconds a message is left for the other servers to read
ONLY_MESSAGES = json.dumps(["message"])

# Telegram's clock, from its answers. Message times are Telegram's too, so a
# server whose own clock is wrong can't throw away messages the others need.
clock = 0


def api(method, params, timeout=20):
    global clock
    url = "{}/bot{}/{}".format(API, TOKEN, method)
    data = urllib.parse.urlencode(params).encode()
    with urllib.request.urlopen(url, data, timeout=timeout) as response:
        try:
            clock = email.utils.parsedate_to_datetime(response.headers["Date"]).timestamp()
        except Exception:
            clock = clock or time.time()
        return json.loads(response.read().decode())


def reply(text, gap=" "):
    """Send to the chat. Several servers may answer at once, and Telegram
    slows a busy chat down: it says how long to wait, so wait and try again."""
    for _ in range(6):
        try:
            api("sendMessage", {"chat_id": CHAT, "text": "[{}]{}{}".format(LABEL, gap, text)[:4000]})
            return True
        except urllib.error.HTTPError as error:
            wait = 2
            try:
                wait = json.loads(error.read().decode())["parameters"]["retry_after"]
            except Exception:
                pass
            time.sleep(min(wait, 30) + random.random() * 2)
        except Exception:
            time.sleep(2)
    return False


def check():
    try:
        return subprocess.run(
            ["/usr/local/bin/security-check", "--brief"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            universal_newlines=True, timeout=90,
        ).stdout.strip()
    except subprocess.TimeoutExpired:
        return "security-check timed out"


def status():
    try:
        api("sendChatAction", {"chat_id": CHAT, "action": "typing"})
    except Exception:
        pass
    reply(check(), "\n")


def one_line():
    verdict = (check().split("\n") or [""])[0].rstrip(":")
    try:
        up = subprocess.check_output(["uptime", "-p"], stderr=subprocess.DEVNULL, universal_newlines=True).strip()
    except Exception:
        up = ""
    reply(" · ".join(part for part in (verdict, up) if part))


def run(*command):
    return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def remove():
    reply("Removed. No more alerts from this server and it no longer answers here. "
          "To add it back, run the setup script on it again.")
    off = "/usr/local/lib/serverus-sshnape/telegram-off"
    # As its own unit, so it survives stopping this service
    if run("systemd-run", "--quiet", "--collect", off) != 0:
        run(off)
    time.sleep(60)


def handle(text):
    words = text.strip().lower().split()
    if not words:
        return
    command = words[0].split("@")[0]
    target = words[1] if len(words) > 1 else ""
    mine = target == NAME

    if command in ("/status", "status"):
        if mine or not target:
            status()
    elif command in ("/servers", "/start", "/help"):
        one_line()
    elif command == "/reboot":
        if mine:
            reply("Rebooting now. You get a message when it is back.")
            run("systemctl", "--no-block", "reboot")
            time.sleep(60)
        elif not target:
            reply("To reboot this server: /reboot {}".format(LABEL))
    elif command == "/shutdown":
        if mine and words[2:3] == ["yes"]:
            reply("Shutting down now. It stays off until you start it in your provider's panel.")
            run("systemctl", "--no-block", "poweroff")
            time.sleep(60)
        elif mine:
            reply("This turns the server off. It only comes back from your provider's panel, "
                  "not from here. To do it: /shutdown {} yes".format(LABEL))
        elif not target:
            reply("To shut this server down: /shutdown {} yes".format(LABEL))
    elif command == "/remove":
        if mine:
            remove()
        elif not target:
            reply("To stop alerts from this server: /remove {}".format(LABEL))
    # Anything else: silence. With many servers on one bot, a typo would
    # otherwise be answered by every one of them.


try:
    api("setMyCommands", {"commands": json.dumps([
        {"command": "status", "description": "Health check. One server: /status name"},
        {"command": "servers", "description": "Which servers are on this bot"},
        {"command": "reboot", "description": "Reboot a server: /reboot name"},
        {"command": "shutdown", "description": "Power a server off: /shutdown name"},
        {"command": "remove", "description": "Stop a server's alerts: /remove name"},
    ])})
except Exception:
    pass

started = None  # Telegram's time when we first looked; older messages are not for us
seen = {}       # update_id -> message time, for the messages already handled
while True:
    time.sleep(POLL + random.random())
    try:
        # No offset: asks from the oldest unconfirmed message and confirms nothing
        updates = api("getUpdates", {"timeout": 0, "limit": 100, "allowed_updates": ONLY_MESSAGES}).get("result", [])
    except Exception:
        # Also where it lands when two servers ask in the same instant (409)
        time.sleep(2 + random.random() * 3)
        continue
    if started is None:
        # A reboot we were told to do must not be done again after the reboot
        started = clock
    if not updates:
        continue

    fresh = []
    for update in updates:
        message = update.get("message") or {}
        sent = message.get("date", 0)
        if clock - sent <= KEEP:
            fresh.append(update["update_id"])
        if update["update_id"] in seen:
            continue
        seen[update["update_id"]] = sent
        if sent < started or clock - sent > KEEP:
            continue
        if str(message.get("chat", {}).get("id")) != CHAT:
            continue
        handle(message.get("text") or "")

    # Confirm what every server has had its two minutes with. A full page means
    # a flood (anyone can write to a bot): confirm it all, or commands never surface.
    if len(updates) >= 100 or not fresh:
        confirm = updates[-1]["update_id"] + 1
    else:
        confirm = min(fresh)
    if confirm > updates[0]["update_id"]:
        try:
            api("getUpdates", {"offset": confirm, "timeout": 0, "limit": 1, "allowed_updates": ONLY_MESSAGES})
        except Exception:
            pass
    for update_id in [u for u, sent in seen.items() if clock - sent > KEEP * 5]:
        del seen[update_id]
EOF
    chmod 755 /usr/local/lib/serverus-sshnape/bot.py

    cat > /etc/systemd/system/serverus-sshnape-bot.service << 'EOF'
[Unit]
Description=Telegram bot answering for this server
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/serverus-sshnape/bot.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

    # Start reading from now, so nothing this script just did is reported.
    # From the next full second: audit times have fractions, and the root
    # password lock a moment ago falls into the second we're in.
    rm -f /var/lib/serverus-sshnape/audit-*.checkpoint
    echo $(( $(date +%s) + 1 )) > /var/lib/serverus-sshnape/audit.since
    date +%s > /var/lib/serverus-sshnape/kernel.since
    rm -f /var/lib/serverus-sshnape/pending

    # Today's listeners are the baseline - only ports that appear later alert
    /usr/local/lib/serverus-sshnape/listening > /var/lib/serverus-sshnape/listen-ports

    # The IP running this script is you - don't alert on its next login
    SETUP_IP="${SSH_CLIENT%% *}"
    if [ -n "$SETUP_IP" ]; then
        touch /var/lib/serverus-sshnape/known-ips
        awk -v ip="$SETUP_IP" '$1 != ip' /var/lib/serverus-sshnape/known-ips > /var/lib/serverus-sshnape/known-ips.tmp
        echo "$SETUP_IP $(date +%s)" >> /var/lib/serverus-sshnape/known-ips.tmp
        mv /var/lib/serverus-sshnape/known-ips.tmp /var/lib/serverus-sshnape/known-ips
    fi

    systemctl daemon-reload
    systemctl enable serverus-sshnape-boot-alert.service > /dev/null 2>&1 || true
    systemctl enable --now serverus-sshnape-watch.timer > /dev/null 2>&1 || true
    systemctl enable serverus-sshnape-bot.service > /dev/null 2>&1 || true
    systemctl restart serverus-sshnape-bot.service > /dev/null 2>&1 || true

    if [ -n "$TG_TOKEN" ]; then
        if /usr/local/bin/send-alert "Server set up. Alerts on: logins from new IPs, changed SSH keys/config/users/sudoers/cron, new listening ports, OOM kills, disk over 90%, reboots. Check-in every Monday. /status for a health check, /servers for every server on this bot."; then
            ok "Telegram: test message sent"
        else
            warn "Telegram: test message failed. On the server: send-alert test"
        fi
    else
        ok "Telegram: kept"
    fi
fi

# Everything above is us. security-check reports changes from here on.
mkdir -p /var/lib/serverus-sshnape
echo $(( $(date +%s) + 1 )) > /var/lib/serverus-sshnape/setup-done

REMOTE_SCRIPT
} | as_root || REMOTE_STATUS=$?

if [ "$REMOTE_STATUS" -ne 0 ]; then
    print_error "Setup stopped before it finished. Every ✔ above is done and stays done."
    echo "  Fix what the line above says and run the script again. Running it twice is safe."
    exit 1
fi

# -----------------------------------------------------------------------------
# Final verification
# -----------------------------------------------------------------------------
print_step "Check"

# Drop the connection opened before sshd was restarted, so this check proves the
# *new* sshd accepts the key. It becomes the master the status check reuses.
ssh "${SSH_MUX[@]}" -O exit "$LOGIN_USER@$SERVER" 2>/dev/null || true
if ssh_login "echo 'success'" < /dev/null &>/dev/null; then
    print_success "ssh $LOGIN_USER@$SERVER works"
else
    print_error "ssh $LOGIN_USER@$SERVER failed"
    echo "  The firewall allows 6 connections per 30 seconds. Wait a minute, then: ssh $LOGIN_USER@$SERVER"
    echo "  Still no? Password login is off now - use your provider's rescue mode."
    FINAL_FAILED=1
fi

# Ask the server, from out here, what it accepts besides a key. With no key
# and nothing to type the login fails, and the refusal lists the ways in that
# are left: "Permission denied (publickey)". A connection of its own - through
# the shared one we'd already be logged in.
AUTH_OFFERED=$(ssh -o ControlPath=none -o BatchMode=yes -o PubkeyAuthentication=no -o ConnectTimeout=10 \
    "$LOGIN_USER@$SERVER" true 2>&1 | grep -oE 'Permission denied \([^)]*\)' | head -1 | sed 's/.*(//; s/)$//' || true)
if [ -z "$AUTH_OFFERED" ]; then
    print_warning "Password login: could not verify it is refused"
elif echo "$AUTH_OFFERED" | grep -qE 'password|keyboard-interactive'; then
    print_error "Server still accepts: $AUTH_OFFERED. Password login is not off."
    FINAL_FAILED=1
else
    print_success "Password login refused (server accepts: $AUTH_OFFERED)"
fi

# One connection for both checks, not two - see the SSH_MUX note above. As
# root, like the setup: ufw tells nobody else its status.
STATUS_SCRIPT='
    FW=$(ufw status 2>/dev/null | head -1 | sed "s/^Status: //")
    echo "FW=${FW:-unknown}"
    echo "F2B=$(systemctl is-active fail2ban 2>/dev/null || echo unknown)"
    echo "FAILED=$(systemctl --failed --no-legend --plain 2>/dev/null | awk "{print \$1}" | paste -sd, -)"
    if [ -f /etc/serverus-sshnape/tunnel-only ]; then
        echo "TUNNEL=$(/usr/local/lib/serverus-sshnape/tunnel-state)"
    else
        echo "TUNNEL=off"
    fi
'
STATUS_OUT=$(printf '%s\n' "$STATUS_SCRIPT" | as_root 2>/dev/null) || true

FW_STATUS=$(echo "$STATUS_OUT" | sed -n 's/^FW=//p')
F2B_STATUS=$(echo "$STATUS_OUT" | sed -n 's/^F2B=//p')
FAILED_UNITS=$(echo "$STATUS_OUT" | sed -n 's/^FAILED=//p')
TUNNEL_STATUS=$(echo "$STATUS_OUT" | sed -n 's/^TUNNEL=//p')

if [ "$FW_STATUS" = "active" ]; then
    print_success "Firewall: active"
elif [ -n "$FW_STATUS" ] && [ "$FW_STATUS" != "unknown" ]; then
    print_error "Firewall: $FW_STATUS. On the server: ufw enable"
    FINAL_FAILED=1
else
    print_warning "Firewall: could not verify"
fi

if [ "$F2B_STATUS" = "active" ]; then
    print_success "Fail2ban: active"
else
    print_warning "Fail2ban: ${F2B_STATUS:-unknown}"
fi

# Tunnel-only server: the tunnel has to be up, and from out here 80 and 443
# must not answer. A timeout or a refusal is what closed looks like; anything
# else means something on that port talks to the whole internet.
case "$TUNNEL_STATUS" in
    up)
        print_success "Tunnel: connected to Cloudflare"
        ;;
    down)
        print_error "Tunnel: not connected. On the server: journalctl -u cloudflared -n 30"
        FINAL_FAILED=1
        ;;
    *)
        if [ -n "$CF_TOKEN" ]; then
            print_error "Tunnel: not set up, see the message above. Until it is, 80 and 443 are open as on a server without a tunnel. Run again with the token."
            FINAL_FAILED=1
        fi
        ;;
esac
if [ "$TUNNEL_STATUS" = "up" ] || [ "$TUNNEL_STATUS" = "down" ]; then
    PROBE_HOST="$SERVER"
    [[ "$SERVER" == *:* ]] && PROBE_HOST="[$SERVER]"
    STILL_OPEN=""
    for port in 80 443; do
        PORT_RC=0
        curl -s -o /dev/null --connect-timeout 4 --max-time 5 "http://$PROBE_HOST:$port/" || PORT_RC=$?
        if [ "$PORT_RC" -ne 7 ] && [ "$PORT_RC" -ne 28 ]; then
            STILL_OPEN="$STILL_OPEN $port"
        fi
    done
    if [ -z "$STILL_OPEN" ]; then
        print_success "Ports 80 and 443 do not answer from the outside"
    else
        print_error "Answering from the internet on the server's own address: port$STILL_OPEN. That gives the IP away."
        FINAL_FAILED=1
    fi
fi

# Nothing this script does fails a unit, so these were broken before we came.
# Shown here so /status isn't the first place you see them.
if [ -n "$FAILED_UNITS" ]; then
    print_warning "Failed services, not ours: $FAILED_UNITS"
    echo "  Look: systemctl status <name>. Harmless? Clear it: systemctl reset-failed <name>"
fi

# -----------------------------------------------------------------------------
# Print summary
# -----------------------------------------------------------------------------
print_step "Done"
echo "Connect:      ssh $LOGIN_USER@$SERVER"
echo "Key:          $KEY_PATH"
if [ "$LOGIN_USER" = root ]; then
    echo "On server:    security-check · fail2ban-client status sshd · aureport --login"
else
    if [ -n "$DISABLE_ROOT" ]; then
        echo "Root:         no SSH login. Root shell on the server: sudo -i"
    else
        echo "Root:         SSH login with a key still on. Root shell on the server: sudo -i"
    fi
    echo "On server:    sudo security-check · sudo fail2ban-client status sshd · sudo aureport --login"
    if [ -z "$SSH_CONFIG_UNMANAGED" ]; then
        echo "Run again:    ./serverus-sshnape.sh $SERVER   (it remembers to log in as $LOGIN_USER)"
    else
        echo "Run again:    ./serverus-sshnape.sh $LOGIN_USER@$SERVER"
    fi
fi
[ -n "$TELEGRAM" ] && echo "Telegram:     /status, /servers, /reboot, /shutdown, /remove · send-alert \"text\" from your own jobs"
[ "$TUNNEL_STATUS" = "up" ] && echo "Tunnel:       systemctl status cloudflared · journalctl -u cloudflared"
echo ""
echo "1. Back up the key now. It is the only way in; the root password is locked."
echo "   Password managers store SSH keys (1Password, Bitwarden). Lost it: provider's rescue mode."
if [ -n "$SUDO_PASS" ]; then
    echo "   Keep the sudo password of $LOGIN_USER with it: sudo asks for it, and so does this script."
fi
echo "2. Add an outside uptime check. A dead server can't text you."
if [ "$TUNNEL_STATUS" = "up" ] || [ "$TUNNEL_STATUS" = "down" ]; then
    echo "3. Publish container ports on 127.0.0.1 only. Nothing but SSH is open."
    echo "4. Put your sites on the tunnel. In Cloudflare: Networking > Tunnels > your tunnel >"
    echo "   Routes > Add route > Published application. Enter the hostname, set Service URL"
    echo "   to http://127.0.0.1:80 and click Add route. Cloudflare creates the DNS record"
    echo "   itself. Your web server listens on 127.0.0.1:80 in plain HTTP; Cloudflare does"
    echo "   the HTTPS."
    echo ""
    echo -e "${BOLD}Behind the tunnel: keep this server's IP secret${NC}"
    echo "One place that shows the IP undoes all the others, and it can't be taken back."
    echo "The only fix after a leak is a new IP."
    echo "  Sites    Every hostname is a route of the tunnel, added as in step 4. All sites on"
    echo "           this server go through the tunnel, or none: one outside it shows the IP."
    echo "  DNS      Never a record with this IP: no A, AAAA, wildcard or MX, not as DNS-only,"
    echo "           not for ssh. or dev., not for five minutes - DNS history sites keep it"
    echo "           forever. No reverse DNS (PTR) with your domain either. IPv6 counts too."
    echo "  Ports    Never open 80 or 443, not even to get a certificate. Bind every service"
    echo "           to 127.0.0.1; in Docker write \"127.0.0.1:PORT:PORT\". No other public"
    echo "           service on this server: no mail, game, VPN or FTP server."
    echo "  Mail     Send through a mail API (Resend, Brevo, ...). Mail the server delivers"
    echo "           itself shows its IP in the headers, so outgoing port 25 is blocked."
    echo "  Fetches  When the server fetches a URL someone else chose (webhooks, link previews,"
    echo "           importing a file or feed from a URL), that someone sees the IP. Send"
    echo "           those through a relay, like a Cloudflare Worker."
    echo "  You      Keep the IP out of code, docs, commits, issues and screenshots. SSH by"
    echo "           IP from ~/.ssh/config; point uptime checks at the domain."
    echo "  Check    Now and then look the IP up on search.censys.io and shodan.io:"
    echo "           SSH only, and no domain name next to it."
    if [[ "$SERVER" =~ [A-Za-z] ]] && [[ "$SERVER" != *:* ]]; then
        echo ""
        print_warning "You connected to $SERVER by name, so a DNS record points at this server."
        echo "  That record is public. Delete it, use the IP for SSH - and if it named this"
        echo "  IP for long, treat the IP as known."
    fi
else
    echo "3. Publish container ports on 127.0.0.1 behind a reverse proxy. Only 80/443 are open."
fi

[ -z "${FINAL_FAILED:-}" ] || exit 1
