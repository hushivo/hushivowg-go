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
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestFrontendRoutesDNSAndTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const mtu = 1280
	client, network, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	wire := tuntest.NewChannelTUN()
	dns, err := NewDNS(VirtualPool, 10)
	if err != nil {
		t.Fatal(err)
	}
	upstream := netip.MustParseAddr("203.0.113.7")
	frontend, err := Attach(wire.TUN(), mtu, Proxy{
		DNS: dns, Policy: Policy{Mode: IncludeOnly, Domains: []string{"example.com"}},
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{upstream}, nil
		},
		Direct: func(context.Context, string, netip.AddrPort) (net.Conn, error) {
			t.Error("domain used direct egress")
			return nil, errors.New("unexpected direct dial")
		},
		Tunnel: func(_ context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
			if network != "tcp" || addr != netip.AddrPortFrom(upstream, 443) {
				t.Errorf("unexpected egress: %s %s", network, addr)
				return nil, errors.New("unexpected egress")
			}
			outbound, peer := net.Pipe()
			go func() {
				defer peer.Close()
				_, _ = peer.Write([]byte("tunneled"))
			}()
			return outbound, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer frontend.Close()
	go func() {
		packet, sizes := make([][]byte, 1), make([]int, 1)
		packet[0] = make([]byte, mtu)
		for {
			if _, err := client.Read(packet, sizes, 0); err != nil {
				return
			}
			select {
			case wire.Outbound <- packet[0][:sizes[0]]:
				packet[0] = make([]byte, mtu)
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case reply := <-wire.Inbound:
				_, _ = client.Write([][]byte{reply}, 0)
			case <-ctx.Done():
				return
			}
		}
	}()

	resolver, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(DNSAddress, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	deadline, _ := ctx.Deadline()
	_ = resolver.SetDeadline(deadline)
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	query, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Write(query); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, mtu)
	n, err := resolver.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	if err := message.Unpack(reply[:n]); err != nil || len(message.Answers) != 1 {
		t.Fatalf("unexpected DNS reply: %+v, %v", message, err)
	}
	answer := message.Answers[0].Body.(*dnsmessage.AResource)
	virtual := netip.AddrFrom4(answer.A)
	if !VirtualPool.Contains(virtual) {
		t.Fatalf("expected virtual address, got %s", virtual)
	}
	stream, err := network.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(virtual, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(deadline)
	payload := make([]byte, len("tunneled"))
	if _, err := io.ReadFull(stream, payload); err != nil || string(payload) != "tunneled" {
		t.Fatalf("unexpected tunnel response: %q, %v", payload, err)
	}
}
