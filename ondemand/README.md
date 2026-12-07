# Endpoints that are strangers to each other (02/12/2026)

What we built : four endpoints that know nothing about each other, each installed from the same package and given only the Control Plane address, the CA certificate, the policy-signing public key and one enrolment token. Any endpoint can open a direct tunnel to any other on demand, through a signed directory answer, with policy checked at both ends.

The four machines are dev-a (ep-a), dev-b (ep-b), dev-tanvi-1 (ep-c, 172.16.6.116) and dev-tanvi-2 (ep-d, 172.16.6.152). They sit on two private networks (10.200.5.0/24 and 10.200.6.0/24) behind 1:1 NAT with floating addresses (172.16.6.x), and the two networks cannot reach each other directly. This is the situation of two endpoints in different places.

## The question

How would endpoints that have never met find each other, trust each other and open a tunnel in real life, when nothing about the peer is configured in advance? The answer we built and tested :

1. An endpoint is installed from one package. It knows the Control Plane address, the CA certificate, the policy-signing public key and one token. It knows no other endpoint.
2. It talks only outbound over HTTPS to the Control Plane : it gets its certificate, registers its address, and polls its policy.
3. When it wants a peer, it asks the directory. The answer is signed by the Control Plane and says who the peer is, which address to use, who asked, and when it expires (60 seconds).
4. It checks the answer, adds the peer to its fail-closed list, loads a connection for that peer into strongSwan and starts IKEv2 directly with the peer.
5. The peer is a generic responder : it accepts any certificate from our CA and sets nothing up for the caller in advance. Both ends run the policy check, so either end can refuse or close.

![Figure 7 : how a tunnel comes up](../report/diagrams/07-on-demand-flow.png)

## The pieces

| Piece | File | What it does |
|---|---|---|
| Directory (Control Plane) | `directory.py` | Endpoints register their address. A lookup returns a signed answer with the peer, the address it claimed (`addr`) and the address the Control Plane saw it come from (`seen`). Lookups across tenants are refused. Registrations stay fresh for 120 s. |
| Connector (endpoint) | `connector.py` | `serve` registers every 30 s. `open PEER` asks the directory, verifies the answer (signature, asker, peer, expiry), picks the address, loads a connection over VICI and initiates. `close PEER` terminates and unloads. Both can be repeated safely. |
| Address choice | `connector.pick_addr` | If the peer's claimed address is on the caller's own /24 it is used. Otherwise the address the Control Plane saw is used. |
| Generic responder | `package/onedome-ep/install.sh` | Writes one strongSwan connection that accepts any peer from our CA, with `remote id %any` and dynamic selectors, and an `updown` hook. |
| Policy check | `agent2/ext_auth.py` and the agent | Unchanged. Runs on both ends on every authentication, and the agent closes live tunnels that policy no longer allows. |
| Fail-closed guard | `guard.py`, `updown.sh` | A firewall table of its own (`inet onedome_od`) with a set of known peers. Traffic to or from a known peer must be inside IPsec, apart from the key exchange and ESP. The connector adds a peer before it tries a tunnel, and the hook adds the caller when a tunnel is accepted. |
| Install package | `../package/onedome-ep` | The same files and the same installer on every machine. It names no peer. |

![Figure 9 : the fail-closed rule](../report/diagrams/09-fail-closed.png)

## Lab layout

![Figure 10 : the four machines](../report/diagrams/10-test-layout-on-demand.png)

- Control VM : certificate signer, EPM pool with balancer, directory (port 8451), alert checker.
- dev-a and dev-b : the earlier fixed pair, `t1-b`, kept exactly as it was. The package was added next to it (own code folder `/opt/onedome-od`, own firewall table, own connection file, own service). The fixed tunnel kept the same session through the install (dev-a #741, dev-b #944), and the pre-flight check of the demo still reads Ready.
- dev-tanvi-1 and dev-tanvi-2 : our own services only (`onedome-lab-*`). Their existing programs were not touched.
- Backups of the dev-a and dev-b configuration were taken in `/root/onedome-backup-02122026` before the install.

## Evidence

| Folder or file | Shows |
|---|---|
| `evidence/four-vm-1/matrix.txt` | Every pair among the four machines opened from nothing in both directions : 10 of 10, 3 of 3 pings each, ESP packets counted on both ends. |
| `evidence/four-vm-1/policy.txt` | A rule on the responder, a rule on the other side, a group rule between strangers, and a tenant-wide deny, each closing live tunnels. |
| `evidence/four-vm-1/outage.txt` | The Control Plane stopped and restarted with all four machines running. |
| `evidence/many-peers-1/` | 50 identities opening tunnels to one endpoint, with traffic and a watch across re-authentications. |
| `evidence/on-demand-1/` | The earlier run on dev-tanvi-1 and dev-tanvi-2 only : steps, fail-closed, 11.7-minute watch, unit tests, agent and directory logs. |
| `../package/build.sh` | Builds the install package (`dist/onedome-ep.tgz`) from the code in this repository. |
| `../report/diagrams/07` to `10` | PlantUML sources and images for the figures. |

## Results

### Every pair, both directions (matrix.txt)

Each line is a tunnel opened by one machine to another with nothing configured in advance. Each opened in about 1 second, answered 3 of 3 pings, and showed 3 packets in and 3 out on both ends.

| Pair | Direction 1 | Direction 2 | Address used |
|---|---|---|---|
| dev-a, dev-tanvi-1 | opened, 3/3 | opened, 3/3 | the peer's floating address (172.16.6.x) |
| dev-a, dev-tanvi-2 | opened, 3/3 | opened, 3/3 | the peer's floating address |
| dev-b, dev-tanvi-1 | opened, 3/3 | opened, 3/3 | the peer's floating address |
| dev-b, dev-tanvi-2 | opened, 3/3 | opened, 3/3 | the peer's floating address |
| dev-tanvi-1, dev-tanvi-2 | opened, 3/3 | opened, 3/3 | the peer's own address (same network) |
| dev-a, dev-b | the existing fixed tunnel, still up | | |

### NAT

The machines are behind 1:1 NAT. strongSwan detected it, moved to port 4500 and carried the ESP packets inside UDP (`TRANSPORT-in-UDP`). Transport mode worked across the NAT for ICMP, with the selectors adjusted to the addresses each side sees. This was our expectation to disprove, and it did not fail. The directory had to say which address to use : the claimed address (10.200.6.54) cannot be reached from another network, the address the Control Plane saw (172.16.6.132) can.

### Policy between strangers (policy.txt)

| Test | What we did | Result |
|---|---|---|
| P1 | A rule on dev-tanvi-1 denying dev-a, with their tunnel open | Closed on both ends after 5 s. A new attempt from either side was refused. Other pairs stayed up. Lifting the rule let it reopen. |
| P2 | A rule on dev-a (the side that did not open it) denying dev-tanvi-2 | Closed after 6 s. Refused from both sides. Reopened after the rule was lifted. |
| P3 | A group rule (CORP-IT may not reach SCADA), dev-a in CORP-IT and dev-tanvi-2 in SCADA | The tunnel between them closed after 8 s. dev-a to dev-tanvi-1 stayed up. |
| P4 | The Control Plane denies dev-tanvi-1 for the whole tenant | All its tunnels (to dev-a, dev-b and dev-tanvi-2) closed after 13 s. dev-a to dev-tanvi-2 stayed up. New attempts were refused. Lifting the deny let them reopen. |

The first attempt at P1 to P3 used a wrong rule format. The agent logged `'str' object has no attribute 'get'` on every poll, kept its last good policy and closed nothing. It is a clean failure, but the file format should be checked by whoever publishes it.

### Many peers per endpoint (many-peers-1)

50 identities on dev-tanvi-1 each opened a tunnel to one hub, an endpoint with its own strongSwan in a separate network namespace on the same machine. The namespace was needed because the lab network drops packets from addresses a machine does not own.

- 50 of 50 opened, each in about 0.4 s, 20 s for all 50. All 50 answered pings over ESP, with no plain traffic dropped or leaked. Each strongSwan used 12 to 16 MB of memory.
- One handshake in 100 attempts failed with `no private key found`. The renewal of dev-tanvi-1's own certificate runs `swanctl --load-creds --clear`, which removes every loaded key for a moment. A product should add credentials without clearing the old ones.
- The agent closed 49 of the 50 as duplicates, because it grouped sessions by the remote identity alone. It now groups by the pair (local identity, remote identity). The change is in `agent2/plan.py` with two new tests (234 tests pass). It was not run again against 50 live tunnels.
- For the watch we raised the duplicate grace to 3600 s so the sessions were kept. Over 7 minutes and three re-authentication cycles all 50 stayed up and answered, but the session count rose from 52 to 70, because both ends re-authenticate on the same schedule and nothing closed the extra sessions. The result is not a clean scale number.
- A per-peer deny at the hub was not tested, because the agent keeps its policy in `/etc/onedome`, which fits one identity per machine.

### Control Plane outage (outage.txt)

Stopped the signer, both EPMs, the load balancer and the directory at 08:11:11, with tunnels open between four pairs of machines.

- The four tunnels kept running. A request for a new tunnel failed at once (`Connection refused` from the directory), before strongSwan was touched. The agents logged errors and kept their last policy.
- The tunnels closed after 147 to 163 seconds, each when a certificate ran out (certificates last 6 minutes here, and the agents close a tunnel at their own expiry).
- The alert checker raised a CRITICAL alert for all four silent endpoints at 08:12:16 (65 seconds after the stop) and resolved it at 08:14:17.
- Plain traffic stayed blocked : a ping from dev-a to dev-tanvi-1 got 0 of 3 and the firewall counted 3 drops (0 before).
- The Control Plane returned at 08:14:00. All four tunnels were opened again 14 to 23 seconds later, opened one after another, and the first wait includes getting new certificates. The demo pre-flight check reads Ready afterwards, with the fixed dev-a to dev-b tunnel up.

### Earlier run on dev-tanvi-1 and dev-tanvi-2 (on-demand-1)

An 11.7-minute watch with the tunnel never dropping across 3 certificate renewals. A deny closing a live tunnel in about 10 s. Fail-closed in both directions after a deny and while strongSwan was stopped. A duplicate opened from both ends closed by the agent.

## What this established

- Endpoints that have never met can open a tunnel from a signed directory answer, with nothing configured per peer. The package that makes an endpoint ready is the same on every machine and names no peer.
- Both ends decide. A deny, a group rule or a tenant-wide deny closes live tunnels in 5 to 14 seconds, whichever end holds the rule.
- Direct tunnels work between endpoints on different networks behind NAT when each is reachable at the address the Control Plane saw. Two endpoints that are both unreachable from outside still need the relay in the design, which this lab cannot show.
- One endpoint can hold at least 50 tunnels at once, and a deny at the Control Plane reaches all of an endpoint's tunnels together.
- The agent and the fail-closed guard work on connections that did not exist when they started.
- A stopped Control Plane stops new tunnels at once, and existing tunnels end with their certificates (see the outage section).

## Lessons for the product

- Never pin the local certificate in a connection. After a renewal strongSwan kept sending the expired one and authentication failed.
- Test the tunnel, not the ping. Check ESP counters on both ends. On a node without a fail-closed rule, a ping can succeed with no tunnel.
- The directory must return an address the caller can reach. Return both the claimed address and the one the Control Plane saw, and choose by network.
- A configuration reload (`swanctl --load-conns`) unloads connections created on demand. A product connector should re-assert its connections.
- Reload credentials without `--clear`. A clearing reload leaves a window where handshakes fail.
- The duplicate rule must work per pair of identities, and the agent's file locations must allow more than one identity.
- A bad policy file must fail clean. It did : the error was logged and the last good policy stayed.
- The alert checker counts every enrolled identity. An enrolled endpoint that does not report raises an outage alert.
- Open and close must be safe to repeat.

## Known gaps

- Fail-closed starts when a peer becomes known (first open, or first accepted tunnel). Before that, plain traffic to an unknown address is not blocked. A product needs a default-deny for the whole endpoint-to-endpoint class.
- Peers are never removed from the firewall list, and the table is not kept across a reboot. IPv4 only.
- Both endpoints behind NAT with no inbound path need a relay. The lab has only 1:1 NAT with reachable floating addresses.
- The directory keeps registrations in memory and signs every lookup. At scale it needs a sharded store and signed registration records that caches can serve.
- Only ICMP is tunnelled (`--proto icmp`), so the shared machines keep working.
- The certificate signature is ECDSA, not post-quantum.
- Certificates last 6 minutes and re-authentication runs every 2 minutes. These are lab stress settings, not the design's values.
- The fixed dev-a to dev-b tunnel was not reopened through the directory, to leave it as it was.
- The package was installed on dev-a and dev-b. dev-tanvi-1 and dev-tanvi-2 run our earlier hand-installed copy of the same files.

## How to repeat

On any machine as root, with the package unpacked :

```bash
./install.sh --id ep-x.t42.vpn.1dome --addr PRIVATE_ADDRESS --token-file TOKEN --base https://CONTROL_PLANE:8451 --ca CA_FILE --pubkey POLICY_KEY
```

Then, from any endpoint :

```bash
python3 /opt/onedome-od/ondemand/connector.py open PEER_ID --id ep-x.t42.vpn.1dome --addr PRIVATE_ADDRESS --base https://CONTROL_PLANE:8451 --token-file TOKEN --ca CA_FILE --trust CA_FILE --pubkey POLICY_KEY --proto icmp
```

The test scripts are in `tests-live/` (`matrix.sh`, `policy.sh`, `outage.sh`, `pub.py`). The unit tests run with `python3 -m unittest test_connector test_directory test_guard test_updown`.
