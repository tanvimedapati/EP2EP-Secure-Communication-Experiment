# EP2EP Secure Communication Experiment

Endpoint-to-endpoint VPN tunnels that open **on demand**, with post-quantum key exchange (ML-KEM), built on strongSwan.

An application just sends to a peer. A kernel firewall drops that first packet and reports it, a small agent asks a directory whether the peer is registered and allowed, and strongSwan builds an IKEv2 tunnel directly between the two endpoints. The application's own retry then goes through, encrypted. If anything fails, traffic to the protected addresses stays blocked instead of leaving in clear.

![How a tunnel comes up](report/diagrams/07-on-demand-flow.png)

## How it works

1. **Guard:** an nftables table on each endpoint drops traffic to protected addresses unless it is inside IPsec (IKE and ESP are allowed through). It works in the kernel, so it protects even when every service is stopped.
2. **Watcher:** the dropped packet is also copied to a log channel (nflog). The watcher reads it and finds the destination.
3. **Ask:** the watcher asks the directory who owns that address. The answer is signed and short-lived. Policy is checked.
4. **Tunnel:** if allowed, the connector tells strongSwan to start IKEv2 with the peer, using this endpoint's own certificate.
5. **Reuse and close:** a second application uses the same tunnel. A tunnel closes when policy denies it, when it is idle, or when the other side drops it. The next request opens a new one.

Registration, certificates and policy travel outbound over HTTPS and never use a tunnel.

## Set up

You need one **control machine** and two or more **endpoints**, all Ubuntu 24.04 with root access. Endpoints must reach the control machine on TCP 8443 and 8451, and each other on UDP 500 and 4500.

### 1. Control machine

```bash
sudo apt install -y strongswan-pki python3 openssl make
git clone https://github.com/tanvimedapati/EP2EP-Secure-Communication-Experiment && cd EP2EP-Secure-Communication-Experiment
./controlvm/setup.sh --host CONTROL_ADDRESS --endpoint ep-a.t1.vpn.1dome --endpoint ep-b.t1.vpn.1dome --install
make package
```

This creates a CA, a policy-signing key and one enrolment token per endpoint in `~/onedome-cp`, starts the signer (port 8443) and the directory (port 8451), and builds `dist/onedome-ep.tgz`.

### 2. Each endpoint

Install strongSwan 6.1 with ML-KEM once (a few minutes):

```bash
sudo apt install -y build-essential curl bzip2 pkg-config libssl-dev libsystemd-dev nftables tcpdump
git clone https://github.com/tanvimedapati/EP2EP-Secure-Communication-Experiment && cd EP2EP-Secure-Communication-Experiment
./endpoint/build-strongswan.sh
sudo systemctl enable --now strongswan
```

Copy `ca.crt`, `policy-sign.pub` and the endpoint's token from `~/onedome-cp` on the control machine, plus `dist/onedome-ep.tgz`, to the endpoint. Then install, replacing the id, the endpoint's own address and the network where the other endpoints sit:

```bash
sudo install -d -m 755 /etc/onedome /etc/swanctl/x509ca
sudo install -m 600 ep-a.t1.vpn.1dome.token /etc/onedome/enrol.token
sudo install -m 644 policy-sign.pub /etc/onedome/policy-sign.pub
sudo install -m 644 ca.crt /etc/swanctl/x509ca/vpn-ca.crt
tar -xzf onedome-ep.tgz
sudo ./onedome-ep/install.sh --id ep-a.t1.vpn.1dome --addr ENDPOINT_ADDRESS \
  --base https://CONTROL_ADDRESS:8451 --token-file /etc/onedome/enrol.token \
  --ca /etc/swanctl/x509ca/vpn-ca.crt --pubkey /etc/onedome/policy-sign.pub \
  --protected PEER_NETWORK_CIDR
```

This starts three services: `onedome-epcert` (gets and renews the 24 h certificate), `onedome-od-connector` (registers the endpoint, opens and closes tunnels) and `onedome-od-flow` (the watcher).

### 3. Try it

From endpoint A, ping endpoint B. The first one or two pings are lost while the tunnel comes up, then they are answered:

```bash
ping -c 6 ENDPOINT_B_ADDRESS
sudo swanctl --list-sas
journalctl -u onedome-od-flow -n 15 --no-pager
```

You should see one tunnel using `ML_KEM_768`, and the watcher's `flow_opened` line. To see that nothing is in clear, run `sudo tcpdump -ni any host ENDPOINT_B_ADDRESS` during the ping: you see only IKE and ESP.

If it does not work: `systemctl status onedome-od-connector onedome-epcert`, check that the token and `ca.crt` came from the same control machine, and check the ports above.

## Tests

No machines or root needed:

```bash
make test
```

## What is in the repository

| Folder | Contents |
|---|---|
| `ondemand/` | Guard, watcher, connector, directory, tests, live test scripts and recorded evidence. Its `README.md` has the design and results. |
| `agent2/`, `lifecycle/` | Agent and policy code, the signer and the certificate renewal loop. |
| `controlvm/` | Control machine setup and service units. |
| `endpoint/` | strongSwan build script. |
| `package/` | Builds and installs the endpoint package. |
| `report/diagrams/` | Figures. |

The live scripts in `ondemand/tests-live/` read their machines from `lab.env` (copy `lab.env.example`).

## What was shown

- **Encryption:** ECDH P-384 plus ML-KEM-768, AES-256-GCM, ECDSA P-384 certificates. Captures show zero application packets in clear, including while the directory or signer is down.
- **Any pair:** every pair among four endpoints opened a tunnel from nothing, 10 of 10 (started with the connector's `open` command, in an earlier run).
- **On demand:** a real application request (curl, ping, ssh) from one endpoint to another opened the tunnel by itself. The first request takes about 2 s, later ones have no wait. A second application reuses the tunnel and another peer gets its own. This was shown on three endpoints.
- **Policy:** a deny rule closes only that tunnel. An unregistered or refused peer never gets one.
- **Idle close and outages:** idle tunnels close and reopen on the next request. With the directory, signer or both down, open tunnels keep working, the guard keeps dropping, and everything recovers by itself.
- **Scale:** 50 identities opened tunnels to one endpoint. Tests: 275 on-demand, 234 agent, 22 lifecycle.

## Known limits

- The directory and signer are stand-ins for the real Endpoint Manager and Control Plane.
- Protected networks are given at install time, not pushed by the Control Plane.
- The first packet of a flow is dropped, not held. The retry carries the data.
- Policy is re-checked by timer, and an address change is picked up at the next registration (up to 6 hours).
- The key exchange is post-quantum (ML-KEM hybrid), but the certificates and policy signatures are ECDSA P-384, which is not.
- Only traffic to the protected networks is guarded. Everything else leaves as normal.
- An enrolment token is a long-lived secret that can fetch a certificate. There is no revocation list. A leaked token is cut by removing it from the control machine.
- One control machine, no high availability. Applications that do not retry (plain UDP) lose their first packet.
- IPv4 only, one tenant, keys are files. Tested with a handful of endpoints.
- The control-machine setup, the installer and the strongSwan build script were checked in pieces (generated files, a dry run of the installer, a build with systemd off). They have not yet been run end to end on fresh machines.
