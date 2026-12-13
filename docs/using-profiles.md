# Running HushivoWG v1 with transport profiles

A profile is a set of startup values. The operator chooses the values and
supplies them to each endpoint. The engine does not fetch profiles, exchange
profile IDs, or negotiate settings. A new combination of supported values
requires a restart with new inputs. A new packet format requires compatible
code at both endpoints.

Use this guide with an existing WireGuard deployment plan. You need an
assigned tunnel address for each peer, keys, a UDP endpoint, and an egress
policy. The examples use documentation addresses and placeholder keys.

## How a packet travels

```text
Sender      TUN → WireGuard → HushivoBind → UDP
Receiver    UDP → HushivoBind → WireGuard → TUN
```

[HushivoBind](../conn/bind_hushivo.go) wraps each WireGuard message,
including handshake messages. The [v1 codec](../internal/framing/v1.go)
writes a two-byte unsigned big-endian message length followed by the message.
The length excludes the prefix and any trailing padding. The current sender
adds no outer padding. The receiver checks the length and budget, discards
invalid datagrams and passes only the embedded message to WireGuard for
authentication. The packet carries no profile name or version selector.

## Choose a profile

| Setting | Owner | Example | Meaning |
| --- | --- | ---: | --- |
| `mtu` | TUN interface | 1360 | Maximum inner IP packet size in bytes |
| `udpBudget` | UDP bind | 1394 | Maximum UDP payload in bytes, excluding outer IP and UDP headers |
| `persistentKeepalive` | Local peer | 25 | Interval in seconds, with 0 disabling periodic keepalive |

For data packets, reserve 32 bytes for WireGuard and 2 bytes for v1.
At MTU 1360, the minimum budget is **1360 + 32 + 2 = 1394 bytes**.
A larger budget permits larger datagrams without forcing small messages
to grow. The configured ceiling does not guarantee that the network path
can carry a datagram of that size.

Use the same MTU and budget at both ends. Keepalive can differ by peer.
The UDP budget must be between 1314 and 65507 bytes. The MTU must be at
least 1280 bytes and fit both the device limit and the budget minus 34 bytes.
Keepalive accepts integers from 0 through 65535 seconds.

Validation checks local settings only. A successful handshake
with small packets cannot prove that full-size traffic works.

## Start a Linux server

1. [Build the binaries](../README.md#building) from this checkout. Use a host
   with TUN support and permission to create interfaces. Choose an unused
   interface name. The example uses `hv0`.
2. Run the server in the foreground from the repository root.

   ```sh
   HUSHIVOWG_UDP_BUDGET=1394 HUSHIVOWG_MTU=1360 ./wireguard-go -f hv0
   ```

3. In a second terminal, apply your existing server configuration through
   WireGuard UAPI. For example, with `wireguard-tools` and a prepared
   `wg setconf` file containing the server key, listen port and authorized
   peers, run the following commands with the required privileges.

   ```sh
   wg setconf hv0 /etc/wireguard/hv0.conf
   ip link set dev hv0 up
   ip link show dev hv0
   wg show hv0 listen-port
   ```

4. Verify that the interface reports MTU 1360 and that the listen port
   matches the client endpoint. Apply the assigned interface address,
   routes, forwarding and egress policy through your network manager.
   The Go process does not provision them. Keep address and route directives
   out of the `wg setconf` file.

The budget enables framing. Omitting both variables starts plain WireGuard.
Supplying only the budget derives the MTU. Supplying only the MTU fails.
The server reads peer keepalive through UAPI, independently of these variables.

### Run two profiles on one host

Use a separate process, interface, UAPI configuration and listen port for
each profile. The labels below belong to the deployment system.

| Label | Interface | Example port | MTU | Budget |
| --- | --- | ---: | ---: | ---: |
| Existing | hv0 | 51820 | 1360 | 1394 |
| Trial | hv1 | 51821 | 1280 | 1314 |

Start the second instance in another terminal and repeat the setup for
`hv1` with its own address plan and peer routes. Set the port in its UAPI
configuration. Avoid conflicting routes between the two instances.

```sh
HUSHIVOWG_UDP_BUDGET=1314 HUSHIVOWG_MTU=1280 ./wireguard-go -f hv1
```

A client selecting the trial instance must receive its endpoint, peer
credentials and matching settings. The server does not select a profile
from an incoming packet.

## Android integration

Use a mobile library built from this revision. The Android caller creates
the TUN with the chosen MTU, configures its address and routes, and supplies
the file descriptor, flat JSON string and socket protector to
[`Start`](../mobile/backend_android.go). The following example uses the existing
profile without domain rules.

```json
{
  "privateKey": "<client-private-key-base64>",
  "serverPublicKey": "<server-public-key-base64>",
  "host": "192.0.2.10",
  "port": 51820,
  "address": "10.66.0.2",
  "mtu": 1360,
  "udpBudget": 1394,
  "persistentKeepalive": 25
}
```

Use a literal IPv4 host and Base64 keys that each decode to 32 bytes.
Supply all three profile fields as JSON integers at the top level, even
when keepalive is zero. Keep keys out of logs and source control.

- Go duplicates the descriptor. The caller retains ownership of the original.
- `Status()` reports `active` for a running tunnel. Check `connected` for a
  handshake since the latest start or reconnect, then verify data transfer.
- `Reconnect()` keeps the same profile. To change it, call `Close()`, release
  the caller's old descriptor, establish the new TUN and call `Start` again.
  Android allows one active tunnel in this backend.

## Verify the connection with the probe

Use a dedicated authorized test peer. The [probe](../cmd/hushivowg-probe/main.go)
creates a userspace tunnel without changing system routes. It contacts
Cloudflare's trace endpoint, resolves `example.com` through the tunnel and
requests its HTTPS page. Run it where these external checks are permitted.

Supply one JSON object on stdin, at most 8192 bytes. The example targets
the trial profile. Replace both keys and all example addresses. Use the
assigned test peer address in `10.66.0.0/20` excluding `10.66.0.1`.
Set `expectedExit` to the public IPv4 address observed after egress, which
can differ from the server endpoint.

```json
{
  "privateKey": "<test-peer-private-key-base64>",
  "serverPublicKey": "<trial-server-public-key-base64>",
  "host": "192.0.2.10",
  "port": 51821,
  "address": "10.66.1.2",
  "expectedExit": "198.51.100.20",
  "mtu": 1280,
  "udpBudget": 1314,
  "persistentKeepalive": 0
}
```

Feed the prepared input from a private file outside the repository or
directly from a secret provider. Do not pass keys as command-line arguments.

```sh
./hushivowg-probe < "$HOME/.config/hushivo/trial.json"
```

Success returns exit code 0 and JSON with `status` equal to `connected`,
the expected `exitIpv4`, nonzero `rxBytes` and `txBytes`, and both
`dnsVerified` and `httpsVerified` set to true. Failure returns exit code 1
with `status` equal to `error` and an `error` code.

The probe rejects unknown fields. Omitting all three profile keys selects
1360/1394/25. Omission is unsafe for verifying a different profile because
the probe would test its defaults. The separate `expectRevoked` mode only
checks for absence of a handshake and failed HTTP access. A network outage
can produce the same result.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Server rejects the MTU | Supply a budget of at least MTU + 34 and check the allowed range. |
| `HUSHIVOWG_INVALID_TUN` | Check the supplied descriptor, socket protector and actual TUN MTU. |
| `HUSHIVOWG_INVALID_CONFIG` | Check the IPv4 endpoint, integer types and complete profile triple. |
| `INVALID_PROBE_INPUT` | Check the input size, unknown fields, missing keys, nulls and trailing JSON. |
| `EXTERNAL_HANDSHAKE_UNCONFIRMED` | Check the selected instance, framing on both ends, peer keys and UDP reachability. |
| `TUNNEL_IP_EGRESS_FAILED` | A handshake occurred. Check forwarding, egress and access to the trace endpoint. |
| `TUNNEL_EXIT_IP_MISMATCH` | Compare the expected public address with the trial instance's egress policy. |
| `TUNNEL_DNS_FAILED` or `TUNNEL_HTTPS_FAILED` | Check access to the probe's resolvers or HTTPS destination. |
| Small packets pass, larger transfers stall | Compare actual interface MTUs, both budgets and the path MTU. |

## Roll out and roll back

1. Retain the working instance and its complete settings. Update readers
   before sending new inputs. Legacy Android builds require 1360/1394/25,
   and legacy probes reject the extra keys.
2. Verify the trial instance with a test peer, then check an Android client
   and a sustained transfer. Confirm the selected interface and egress.
3. Move compatible clients to the verified endpoint. To roll back, restore
   the previous endpoint, keys, address and profile together and restart
   the client. Verify the previous path before retiring the trial instance.

When reverting a legacy framed server, keep its original UDP budget.
Removing both environment variables would switch it to plain WireGuard.
