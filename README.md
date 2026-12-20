# Serverus SSHnape

Secure a VPS with one command.

Fresh VPS, one command, done. A few minutes later it's locked down and ready for your production apps.

**Made for Debian 12 (bookworm) and 13 (trixie).** Pick Debian when your provider asks for an image. Ubuntu still works, but it's not recommended.

```bash
curl -sLO https://raw.githubusercontent.com/chalmovsky/serverus-sshnape/main/serverus-sshnape.sh && chmod +x serverus-sshnape.sh && ./serverus-sshnape.sh <ip>
```

You type the root password once, or paste the SSH key your provider set the server up with. That's the last time you'll need either.

Not root? Put the user in front: `./serverus-sshnape.sh deploy@<ip>`. More in [Getting in](#getting-in).

## What it does

- Gets in with the account's password or an SSH key you paste, as root or as a user with sudo
- Keeps one SSH key for the server: a new ed25519 key, or the one you pasted
- Verifies the key works before changing anything
- Disables password login, root is key-only
- Optional: creates a user with sudo for you and turns SSH login for root off altogether
- Overrides the provider sshd drop-ins that keep password login on
- Checks the effective sshd config before restarting sshd
- Locks the root password
- Firewall: deny all incoming, allow 22 (rate-limited), 80, 443
- Stops Docker from bypassing the firewall, containers are only reachable on the server's ports 80 and 443
- Fail2ban: 3 failed SSH logins = 1 hour ban, repeat offenders = 1 week
- Installs pending security updates right away, then automatically, reboots at 04:00 UTC only when an update needs it
- Checks from the outside that the server refuses password login
- Time sync with chrony, timezone set to UTC
- Adds a swap file if there is no swap, sized to RAM (1–4 GB)
- Caps log sizes: journal at 500 MB, Docker at 10 MB × 3 per container
- Hardens kernel network settings: SYN cookies, no ICMP redirects, no source routing
- auditd watches the SSH keys of every account that can log in, plus users, sudoers, cron, systemd and PAM
- Disables cups, avahi, rpcbind and nfs if present, and the LLMNR and mDNS listeners of systemd-resolved
- On Ubuntu: takes the Ubuntu Pro and ESM ads out of the login message, keeps the update count
- Installs `security-check`: tells you "All good" or what needs a look, then the details
- Adds the key to your `~/.ssh/config`
- Optional: puts the server behind a Cloudflare Tunnel, with 80 and 443 closed ([below](#behind-a-cloudflare-tunnel))

Then connect with:

```bash
ssh root@<ip>
```

or `ssh deploy@<ip>`, if that is who you set it up as.

For Debian 12+ servers. Ubuntu works but is not recommended. Run it from macOS or Linux.

Safe to re-run: a key that still gets in is used without a question, and firewall rules you added yourself are kept. Reinstalled the server? Run it again and pick "start fresh" - it forgets the old key and the old host key for you.

## Getting in

The script has to get in once, as an account that is already on the server. It asks how:

- **With the password.** Typed once. The script makes an ed25519 key for this server and installs it.
- **With an SSH key you already have.** For a server your provider set up with your key and no password. Paste the private key, everything from `-----BEGIN` to `-----END`. Nothing shows as you paste. The script tries the key on the server first and saves it only if it gets in.

Either way there is one key per server, in `~/.ssh/vps_<ip>`, readable only by you, and an entry in `~/.ssh/config` that makes `ssh <user>@<ip>` use it. Back it up: it is the only way in.

About a pasted key:

- A key with a passphrase is saved without it. You type the passphrase once, when asked. The key has to work with nobody there to type it, like the keys the script makes.
- A different key already saved for that server is moved to `~/.ssh/vps_<ip>.backup.<time>`, not deleted.
- Paste something that is no private key, or a key the server doesn't know, and nothing is saved or changed.

No question at all when ssh already gets in with a key of yours, from ssh-agent or `~/.ssh/id_ed25519`: the server's own key is added next to it. And when the server takes no passwords, the script goes straight to the paste.

### As a user that is not root

```bash
./serverus-sshnape.sh deploy@<ip>
```

`deploy` has to be on the server already and be allowed to use sudo. The script does all its work through sudo. If sudo wants a password it asks for it, hidden. The password goes over the SSH connection with the script, never in a command line, and is stored nowhere.

It then asks whether to turn off SSH login for root. The default is yes: you don't log in as root, so nobody should. Say no if something else still does, like a deploy tool that connects as root.

### A user instead of root

Logging in as root, the script asks: "Create a user to use instead of root?" Say yes and give it a name, like `deploy`:

- The user gets the same key and full sudo rights.
- You pick a sudo password or press Enter for none. None means sudo asks for nothing, as for the default user of a cloud image. A password also lets the user log in on your provider's web console.
- The script logs in as the new user and runs sudo before going on. Only when both work is root turned away. If either fails it stops, and root logs in as before.
- Root can then no longer log in over SSH, with any key. You connect with `ssh deploy@<ip>` and get a root shell with `sudo -i`.

A name that is already on the server works too: that user gets the key and sudo.

### Running it again

`./serverus-sshnape.sh <ip>` logs in as whoever it logged in as last time. It reads that from its entry in `~/.ssh/config`, so it still gets in after root login is off. On another machine, or to switch user, write `user@<ip>`.

Nothing is asked twice without need: a saved key that gets in is used, and root login that is off stays off. A sudo password is asked for on every run.

To let root log in again, on the server:

```bash
sudo sed -i 's/^PermitRootLogin no/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-hardening.conf
sudo systemctl restart ssh
```

Then answer n when the next run asks about root. Root still needs a key in `/root/.ssh/authorized_keys`; it has one if you first ran the script as root.

## Alerts on your phone

The script asks if you want alerts. Say yes and the server texts you when something critical happens:

- SSH login from an IP that hasn't logged in during the last 30 days
- SSH keys, SSH config, users, sudoers or cron changed - with the file, who did it and with what
- A process killed for running out of memory
- A new port starts listening (just the port number)
- Disk over 90% full
- Server rebooted
- Every Monday morning, a short check-in, so silence never means "the bot died"

It walks you through it: create a bot with @BotFather, paste the token, send the bot a message, and it says hello back. Free. You can add it later too: re-run the script on a hardened server and say yes.

Send `/status` to the bot any time and it answers with the health check:

```
[web1]
All good

Logins (24h): 3 from 1 IPs
Failed SSH attempts (24h): 212 from 48 IPs · 5 banned now
Open ports: tcp/22, tcp/80, tcp/443
Disk 34% · RAM 1.1Gi/1.9Gi · swap 0B/1.0Gi
Firewall on · fail2ban on · clock synced
up 3 days, 2 hours · no reboot pending
```

### One bot for all your servers

You need one bot, however many servers you have. The script remembers it on your machine, in `~/.config/serverus-sshnape/telegram`, readable only by you. On the next server it asks "Add this server to your bot?" and you press Enter. On another machine, or for a bot you made earlier, paste its token: in @BotFather send `/mybots`, pick the bot and tap API Token.

It also asks for a name for the server, like `web1`. Every alert starts with it and commands take it. Give each server a different one; leave it empty and the server's hostname is used.

| Send | What happens |
| --- | --- |
| `/servers` | Every server answers with one line: its name, how it's doing, how long it's been up |
| `/status` | Every server answers with its health check. `/status web1` asks just one |
| `/reboot web1` | Reboots that server. It texts you when it's back |
| `/shutdown web1 yes` | Powers that server off. It stays off until you start it in your provider's panel |
| `/remove web1` | Takes that server off the bot: no more alerts from it, and it forgets the bot's token |

To add a server, run the script on it and say yes to Telegram. To put a removed one back, do the same. A server you deleted at your provider needs no removing: it just stops answering.

No answer to a command? Check the name with `/servers`. A reboot, shutdown or removal only happens on the server whose name you typed, never on all of them.

The bot only listens to your chat, and nothing you type is run as a command: each word above maps to one fixed action. Still, whoever gets into your Telegram account can now reboot or shut down your servers, so turn on two-step verification in Telegram.

Servers set up with an older version of this script take the bot's messages for themselves. Run the script on them once more, then they share.

Your own jobs can text you too:

```bash
send-alert "backup failed"
```

A dead server can't text you, so use an outside uptime check for that.

## Behind a Cloudflare Tunnel

The script asks if you want a tunnel. Say yes and visitors reach your sites through Cloudflare instead of connecting to the server: free DDoS protection, and the server's IP appears in no DNS record. It works on Cloudflare's free plan.

You need a Cloudflare account with your domain on it. The script walks you through getting the token when it asks:

1. In the [Cloudflare dashboard](https://dash.cloudflare.com) go to Networking > Tunnels and click Create Tunnel.
2. Give it a name and click Create Tunnel.
3. The page shows commands to install and run `cloudflared`. Don't run them. The token is the long `eyJ...` text at the end of the command: copy it, or the whole command. The operating system you pick there doesn't matter.
4. Paste it into the script. Leave the page open: once the script is done it shows the tunnel as connected, and you click Continue.

Then the script:

- Installs `cloudflared` from Cloudflare's apt repo, kept up to date with the other automatic updates
- Runs it as a service under its own account with no privileges. The token sits in a file only root and that service can read, never in a command line
- Closes 80 and 443 once the tunnel is connected. Only SSH stays open, on IPv4 and IPv6. A token that doesn't connect is undone and closes nothing
- Makes containers unreachable from outside, whatever ports they publish
- Blocks outgoing port 25, for the server and its containers: mail a server delivers itself shows its IP
- Warns about anything listening on a public address and containers publishing ports without `127.0.0.1`
- Checks from your machine that 80 and 443 don't answer
- With Telegram alerts on: texts you when the tunnel goes down and when it's back, and shows it in `/status`

Then put your sites on the tunnel. For each hostname: Networking > Tunnels > your tunnel > Routes > Add route > Published application, enter the hostname, set Service URL to `http://127.0.0.1:80` and click Add route. Cloudflare creates the DNS record itself. Your web server listens there in plain HTTP and Cloudflare does the HTTPS. With Caddy that means `http://example.com { ... }` site blocks and `default_bind 127.0.0.1`.

The server remembers it is tunnel-only: re-running the script keeps 80 and 443 closed. To add a tunnel later, or swap the token, re-run and say yes. To go back: `rm /etc/serverus-sshnape/tunnel-only`, `systemctl disable --now cloudflared`, `ufw delete reject out 25/tcp`, and re-run.

### Keeping the IP secret

The tunnel only protects you while nobody knows the server's IP. One place that shows it undoes all the others, and you can't take it back: the only fix after a leak is a new IP.

**DNS**

- Never point a record at the server. No `A` or `AAAA`, not as "DNS only", not for a minute, not for a harmless-looking `ssh.` or `dev.`. Every hostname is a tunnel route.
- No wildcard records, no `MX` to the server, and never its IP in an SPF record.
- No reverse DNS (PTR) with your domain on the IP.
- Deleted records stay public. DNS history sites keep a record that existed for five minutes forever.

**The server answering the internet**

- Never open 80 or 443, not even to get a certificate. Scanners sweep every IP, read the page or certificate, and tie your domain to the IP within hours.
- Bind every service to `127.0.0.1`, never `0.0.0.0`. In Docker: `"127.0.0.1:PORT:PORT"`.
- No other public service on the same server: no mail, game, VPN or FTP server.
- All sites on the server go through the tunnel, or none. One site outside it exposes the rest.

**The server calling out**

When the server fetches a URL someone else chose, that someone sees its IP: webhooks, link previews, "import from URL", avatar URLs, RSS and calendar imports, rendering user HTML to PDF. Send those through a relay, such as a small Cloudflare Worker. Calls to services you picked yourself (a mail API, a payment provider, object storage) are fine.

**Mail**

Send through a mail API (Resend, Brevo, ...), never from the server, and don't run a mail server on it.

**Your own content**

- Keep the IP out of code, docs, commits, issues and screenshots, private repos included. It belongs in `~/.ssh/config` and gitignored env files; use a placeholder like `203.0.113.10` elsewhere.
- No error or debug pages that print server details, no `X-Backend` or `Via` headers.
- SSH to the IP, never to a domain. Point uptime checks at the domain, never the IP.

**IPv6 counts too.** The server has an IPv6 address and every rule applies to it.

**Now and then**, look the IP up on search.censys.io and shodan.io: it should show SSH only, with no domain next to it. If it leaks anyway, get a new IP (IPv4 and IPv6), then find and close what leaked it.

## Running containers

Bind to localhost and put a reverse proxy in front:

```yaml
ports:
  - "127.0.0.1:3000:3000"
```

Without a tunnel, the reverse proxy is the one thing that answers on 80 and 443. Behind a tunnel the reverse proxy binds to `127.0.0.1:80` as well, and nothing answers publicly.

## Lost your key

Boot the server into your provider's rescue mode, mount the disk and add a new key to `/root/.ssh/authorized_keys`, or to `/home/<user>/.ssh/authorized_keys` if you log in as a user.

The provider's web console only helps if your user has a sudo password: log in there with it and add the key. Root's password is locked, and a user without a password can't log in on a console.

## License

MIT. See [LICENSE](LICENSE).
