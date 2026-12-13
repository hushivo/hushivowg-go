//go:build android

// Package hushivowg binds the HushivoWG userspace engine to Android VpnService.
package hushivowg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/domainroute"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type Protector interface{ ProtectSocket(fd int32) bool }
type Tunnel struct {
	mu                sync.Mutex
	dev               *device.Device
	frontend          *domainroute.Frontend
	peer              device.NoisePublicKey
	requiredHandshake int64
}

var lifecycle sync.Mutex
var active *Tunnel

// DomainDNSAddress is the local resolver address configured by Android.
func DomainDNSAddress() string { return domainroute.DNSAddress.String() }

func domainEgress(cfg settings, mtu int, protector Protector) (tun.Device, domainroute.Proxy, error) {
	invalid := errors.New("HUSHIVOWG_INVALID_DOMAIN_CONFIG")
	address, err := netip.ParseAddr(cfg.Address)
	if err != nil || !address.Is4() || len(cfg.Domains) == 0 || len(cfg.Domains) > 16 || len(cfg.IPRules) > 16 ||
		len(cfg.DNS) == 0 || len(cfg.DNS) > 4 {
		return nil, domainroute.Proxy{}, invalid
	}
	policy := domainroute.Policy{Domains: cfg.Domains}
	switch cfg.DomainMode {
	case "include":
		policy.Mode = domainroute.IncludeOnly
	case "exclude":
		policy.Mode = domainroute.Exclude
	default:
		return nil, domainroute.Proxy{}, invalid
	}
	for _, rule := range cfg.IPRules {
		prefix, err := netip.ParsePrefix(rule)
		if err != nil || !prefix.Addr().Is4() {
			return nil, domainroute.Proxy{}, invalid
		}
		policy.Prefixes = append(policy.Prefixes, prefix)
	}
	servers := make([]netip.Addr, 0, len(cfg.DNS))
	for _, value := range cfg.DNS {
		server, err := netip.ParseAddr(value)
		if err != nil || !server.Is4() || server == domainroute.DNSAddress || domainroute.VirtualPool.Contains(server) {
			return nil, domainroute.Proxy{}, invalid
		}
		servers = append(servers, server)
	}
	dns, err := domainroute.NewDNS(domainroute.VirtualPool, 16384)
	if err != nil {
		return nil, domainroute.Proxy{}, err
	}
	virtual, network, err := netstack.CreateNetTUN([]netip.Addr{address}, servers, mtu)
	if err != nil {
		return nil, domainroute.Proxy{}, err
	}
	direct := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, _ string, socket syscall.RawConn) error {
		var protected bool
		if err := socket.Control(func(fd uintptr) { protected = protector.ProtectSocket(int32(fd)) }); err != nil {
			return err
		}
		if !protected {
			return errors.New("HUSHIVOWG_PROTECT_FAILED")
		}
		return nil
	}}
	return virtual, domainroute.Proxy{
		DNS: dns, Policy: policy,
		Lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			// LookupContextHost adds the terminating dot before sending the DNS query.
			values, err := network.LookupContextHost(ctx, name)
			if err != nil {
				return nil, err
			}
			ips := make([]netip.Addr, 0, len(values))
			for _, value := range values {
				if ip, err := netip.ParseAddr(value); err == nil && ip.Is4() {
					ips = append(ips, ip)
				}
			}
			return ips, nil
		},
		Direct: func(ctx context.Context, transport string, destination netip.AddrPort) (net.Conn, error) {
			return direct.DialContext(ctx, transport+"4", destination.String())
		},
		Tunnel: func(ctx context.Context, transport string, destination netip.AddrPort) (net.Conn, error) {
			if transport == "udp" {
				return network.DialUDPAddrPort(netip.AddrPort{}, destination)
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return network.DialContextTCPAddrPort(ctx, destination)
		},
	}, nil
}

func rawKey(value string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("HUSHIVOWG_INVALID_KEY")
	}
	return raw, nil
}

// Start duplicates the Android TUN descriptor. Go owns only the duplicate;
// VpnService retains and closes its ParcelFileDescriptor independently.
func Start(fd int64, config string, protector Protector) (*Tunnel, error) {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if active != nil {
		return nil, errors.New("HUSHIVOWG_ALREADY_RUNNING")
	}
	if protector == nil || fd < 0 || fd > 2147483647 {
		return nil, errors.New("HUSHIVOWG_INVALID_TUN")
	}
	cfg, client, err := parseSettings(config)
	if err != nil {
		return nil, err
	}
	host, err := netip.ParseAddr(cfg.Host)
	if err != nil || !host.Is4() || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("HUSHIVOWG_INVALID_CONFIG")
	}
	private, err := rawKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	public, err := rawKey(cfg.ServerPublicKey)
	if err != nil {
		return nil, err
	}
	duplicate, err := unix.Dup(int(fd))
	if err != nil {
		return nil, errors.New("HUSHIVOWG_DUP_TUN_FAILED")
	}
	tunnel, _, err := tun.CreateUnmonitoredTUNFromFD(duplicate)
	if err != nil {
		unix.Close(duplicate)
		return nil, errors.New("HUSHIVOWG_TUN_FAILED")
	}
	mtu, err := tunnel.MTU()
	if err != nil || mtu != client.MTU {
		tunnel.Close()
		return nil, errors.New("HUSHIVOWG_INVALID_TUN")
	}
	engineTun := tunnel
	var proxy domainroute.Proxy
	if len(cfg.Domains) > 0 {
		engineTun, proxy, err = domainEgress(cfg, client.MTU, protector)
		if err != nil {
			tunnel.Close()
			return nil, errors.New("HUSHIVOWG_DOMAIN_SETUP_FAILED")
		}
	}
	conn.SetAndroidSocketProtector(protector.ProtectSocket)
	bind, err := conn.NewHushivoBind(conn.NewDefaultBind(), client.UDPBudget)
	if err != nil {
		engineTun.Close()
		if engineTun != tunnel {
			tunnel.Close()
		}
		conn.SetAndroidSocketProtector(nil)
		return nil, errors.New("HUSHIVOWG_BIND_FAILED")
	}
	dev := device.NewDevice(engineTun, bind, device.NewLogger(device.LogLevelSilent, ""))
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	value := &Tunnel{dev: dev, requiredHandshake: time.Now().UnixNano()}
	copy(value.peer[:], public)
	ipc := "private_key=" + hex.EncodeToString(private) + "\npublic_key=" + hex.EncodeToString(public) + "\nendpoint=" + net.JoinHostPort(host.String(), strconv.Itoa(cfg.Port)) + "\nallowed_ip=0.0.0.0/0\n" + client.KeepaliveLine()
	if dev.IpcSet(ipc) != nil || dev.Up() != nil {
		dev.Close()
		if engineTun != tunnel {
			tunnel.Close()
		}
		conn.SetAndroidSocketProtector(nil)
		return nil, errors.New("HUSHIVOWG_START_FAILED")
	}
	if engineTun != tunnel {
		value.frontend, err = domainroute.Attach(tunnel, client.MTU, proxy)
		if err != nil {
			tunnel.Close()
			dev.Close()
			conn.SetAndroidSocketProtector(nil)
			return nil, errors.New("HUSHIVOWG_DOMAIN_SETUP_FAILED")
		}
	}
	active = value
	if peer := dev.LookupPeer(value.peer); peer != nil {
		_ = peer.SendHandshakeInitiation(false)
	}
	return value, nil
}
func (t *Tunnel) Reconnect() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev == nil {
		return errors.New("HUSHIVOWG_CLOSED")
	}
	t.requiredHandshake = time.Now().UnixNano()
	if t.dev.BindUpdate() != nil {
		return errors.New("HUSHIVOWG_REBIND_FAILED")
	}
	peer := t.dev.LookupPeer(t.peer)
	if peer == nil {
		return errors.New("HUSHIVOWG_PEER_MISSING")
	}
	if peer.SendHandshakeInitiation(false) != nil {
		return errors.New("HUSHIVOWG_HANDSHAKE_SEND_FAILED")
	}
	return nil
}

// Status returns counters and connection state only, never UAPI private keys.
func (t *Tunnel) Status() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	inactive := `{"active":false,"connected":false}`
	if t.dev == nil {
		return inactive
	}
	select {
	case <-t.dev.Wait():
		return inactive
	default:
	}
	value, err := t.dev.IpcGet()
	if err != nil {
		return inactive
	}
	var seconds, nanos, rx, tx int64
	for _, line := range strings.Split(value, "\n") {
		key, text, _ := strings.Cut(line, "=")
		number, _ := strconv.ParseInt(text, 10, 64)
		switch key {
		case "last_handshake_time_sec":
			seconds = number
		case "last_handshake_time_nsec":
			nanos = number
		case "rx_bytes":
			rx = number
		case "tx_bytes":
			tx = number
		}
	}
	handshake := seconds*int64(time.Second) + nanos
	bytes, _ := json.Marshal(map[string]any{"active": true, "connected": handshake > 0 && handshake >= t.requiredHandshake, "handshakeMillis": handshake / int64(time.Millisecond), "rxBytes": rx, "txBytes": tx})
	return string(bytes)
}
func (t *Tunnel) Close() {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.frontend != nil {
		t.frontend.Close()
		t.frontend = nil
	}
	if t.dev != nil {
		t.dev.Close()
		t.dev = nil
	}
	if active == t {
		active = nil
		conn.SetAndroidSocketProtector(nil)
	}
}
