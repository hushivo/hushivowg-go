package domainroute

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestProxyTransfersTrafficOnSelectedPath(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			dns, err := NewDNS(netip.MustParsePrefix("198.18.0.0/29"), 4)
			if err != nil {
				t.Fatal(err)
			}
			virtual, err := dns.assign(dnsmessage.MustNewName("example.com."))
			if err != nil {
				t.Fatal(err)
			}
			client, incoming := net.Pipe()
			outgoing, remote := net.Pipe()
			defer client.Close()
			defer remote.Close()
			deadline := time.Now().Add(2 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = remote.SetDeadline(deadline)
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			target := netip.MustParseAddrPort("203.0.113.7:443")
			proxy := Proxy{
				DNS: dns, Policy: Policy{Mode: IncludeOnly, Domains: []string{"example.com"}},
				Lookup: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{target.Addr()}, nil },
				Direct: func(context.Context, string, netip.AddrPort) (net.Conn, error) {
					return nil, errors.New("unexpected direct path")
				},
				Tunnel: func(_ context.Context, transport string, dst netip.AddrPort) (net.Conn, error) {
					if transport != network || dst != target {
						return nil, errors.New("unexpected tunnel destination")
					}
					return outgoing, nil
				},
			}
			done := make(chan error, 1)
			go func() { done <- proxy.Forward(ctx, network, incoming, netip.AddrPortFrom(virtual, 443), false) }()
			exchange := func(from, to net.Conn, payload string) {
				t.Helper()
				written := make(chan error, 1)
				go func() { _, err := from.Write([]byte(payload)); written <- err }()
				buf := make([]byte, len(payload))
				if _, err := io.ReadFull(to, buf); err != nil || string(buf) != payload {
					t.Fatalf("received %q, %v, want %q", buf, err, payload)
				}
				if err := <-written; err != nil {
					t.Fatal(err)
				}
			}
			exchange(client, remote, "request")
			exchange(remote, client, "response")
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("proxy did not stop on cancellation: %v", err)
			}
		})
	}
}
