# Run a public ARMax node (testnet) / Ejecutar un nodo público

*English first, resumen en español al final.*

Phones only dial out, so the network needs nodes with a **public IP and an open port** that
accept connections. Anyone can run one. A public node relays blocks and shares; it does **not**
mine and holds no funds. The more of them, the better phones keep connecting.

> The network is a **testnet**: coins have no value, the chain may be reset, and this guide may
> change. Nothing here is investment advice.

## What you need

* A Linux machine that is on 24/7 with a **public IPv4 address** (a small VPS is enough:
  1 vCPU, 1 GB RAM **plus 2 GB swap**, ~10 GB disk). Checking proof-of-work uses about 384 MiB of
  transient memory, so with 1 GB of RAM add swap.
* **TCP port 8333** reachable from the internet (provider firewall, `ufw allow 8333/tcp`, or a
  port-forward on your home router).
* A phone behind mobile data (CGNAT) or a PC behind a router **without** port-forwarding cannot be a
  public node. It can still join as a normal, outbound-only node.

## Steps

1. Build (needs [Rust](https://rustup.rs)): `cargo build --release -p armax-node -j 1`
   (on 1 GB of RAM compiling needs swap too).
2. Install: create a user and copy the binary.
   ```
   sudo useradd --system --home /var/lib/armax --shell /usr/sbin/nologin armax
   sudo install -d /opt/armax && sudo install -m 755 target/release/armax-node /opt/armax/armax-node
   ```
3. Copy `deploy/armax-node-public.service.example` to `/etc/systemd/system/armax-node.service` and
   replace `SU_IP_PUBLICA` with your server's **public** IP.
4. Start it: `sudo systemctl daemon-reload && sudo systemctl enable --now armax-node`.
5. Check: `journalctl -u armax-node -f`. You should see `escuchando en 0.0.0.0:8333`, then peers and
   the chain height growing.
6. Back up `/var/lib/armax/node.key`: it is your node's identity.

## How it becomes visible

`--external IP:PORT` makes your node announce that address to the peers it connects to
(`--connect`). Phones connected to the project's seed ask it for known nodes and learn yours.
`--external` is rejected if the address is private, loopback or CGNAT, and it requires `--listen`
and at least one `--connect`.

Things to know:

* The announcement is **not verified**: nobody checks that the port is really open. If it is not,
  phones waste a few connection attempts and back off. Test from another machine:
  `nc -vz YOUR_IP 8333`.
* Connections are limited per IP (3) and per /24 subnet (4) to keep a single operator from filling
  the node. `--max-inbound N` (default 16) sets the total.
* To appear in the app **by default**, open an issue on this repository with your IP, port and
  public key (the node prints it at start). Default seeds live in
  `armax-android/app/src/main/res/values/seeds.xml`.
* Use a firewall and keep the system updated (`fail2ban` for SSH is a good idea).

## Resumen en español

Los teléfonos solo marcan hacia afuera, así que la red necesita nodos con **IP pública y puerto
abierto**. Cualquiera puede montar uno: no mina ni guarda fondos, solo retransmite. Necesitas un
Linux encendido siempre, IP pública, el **puerto TCP 8333** abierto y (con 1 GB de RAM) 2 GB de
swap. Compila con `cargo build --release -p armax-node -j 1`, copia el binario a
`/opt/armax/`, usa la plantilla `deploy/armax-node-public.service.example` cambiando
`SU_IP_PUBLICA` por tu IP pública, y arráncalo con systemd. `--external` hace que tu nodo se anuncie
a los pares a los que se conecta; los teléfonos conectados a la semilla del proyecto lo
descubren. El anuncio no se verifica: comprueba el puerto desde otra máquina (`nc -vz TU_IP 8333`).
Respalda `/var/lib/armax/node.key`. Para aparecer en la app de fábrica, abre un *issue* con IP,
puerto y clave pública.
