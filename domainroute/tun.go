package domainroute

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var DNSAddress = netip.MustParseAddr("198.19.255.254")
var VirtualPool = netip.MustParsePrefix("198.18.0.0/16")

// Frontend terminates IPv4 TCP/UDP from the OS TUN. Android applies the
// application allow or deny list before delivering packets here.
type Frontend struct {
	cancel context.CancelFunc
	device tun.Device
	stack  *stack.Stack
	link   *channel.Endpoint
	once   sync.Once
}

func Attach(device tun.Device, mtu int, proxy Proxy) (*Frontend, error) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &Frontend{
		cancel: cancel, device: device, link: channel.New(256, uint32(mtu), ""),
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}),
	}
	fail := func(err tcpip.Error) (*Frontend, error) {
		cancel()
		f.stack.Close()
		f.link.Close()
		return nil, fmt.Errorf("initialize domain routing: %v", err)
	}
	const nic = 1
	if err := f.stack.CreateNIC(nic, f.link); err != nil {
		return fail(err)
	}
	if err := f.stack.SetPromiscuousMode(nic, true); err != nil {
		return fail(err)
	}
	if err := f.stack.SetSpoofing(nic, true); err != nil {
		return fail(err)
	}
	f.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})

	slots := make(chan struct{}, 256)
	serve := func(network string, conn net.Conn, id stack.TransportEndpointID) {
		defer func() { <-slots }()
		address, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			conn.Close()
			return
		}
		destination := netip.AddrPortFrom(address, id.LocalPort)
		if destination == netip.AddrPortFrom(DNSAddress, 53) {
			proxy.serveDNS(ctx, network, conn)
			return
		}
		_ = proxy.Forward(ctx, network, conn, destination, false)
	}
	tcpHandler := tcp.NewForwarder(f.stack, 0, 128, func(request *tcp.ForwarderRequest) {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			request.Complete(true)
			return
		default:
			request.Complete(true)
			return
		}
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		id := request.ID()
		request.Complete(err != nil)
		if err != nil {
			<-slots
			return
		}
		go serve("tcp", gonet.NewTCPConn(&queue, endpoint), id)
	})
	udpHandler := udp.NewForwarder(f.stack, func(request *udp.ForwarderRequest) {
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go serve("udp", gonet.NewUDPConn(&queue, endpoint), request.ID())
		default:
			endpoint.Close()
		}
	})
	f.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpHandler.HandlePacket)
	f.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udpHandler.HandlePacket)

	go func() {
		batch := make([][]byte, device.BatchSize())
		sizes := make([]int, len(batch))
		for i := range batch {
			batch[i] = make([]byte, 65535)
		}
		defer f.Close()
		for {
			count, err := device.Read(batch, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < count; i++ {
				if sizes[i] == 0 || batch[i][0]>>4 != 4 {
					continue
				}
				packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(batch[i][:sizes[i]])})
				f.link.InjectInbound(ipv4.ProtocolNumber, packet)
				packet.DecRef()
			}
		}
	}()
	go func() {
		defer f.Close()
		for {
			packet := f.link.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			packet.DecRef()
			_, err := device.Write([][]byte{view.AsSlice()}, 0)
			view.Release()
			if err != nil {
				return
			}
		}
	}()
	return f, nil
}

func (f *Frontend) Close() {
	f.once.Do(func() {
		f.cancel()
		_ = f.device.Close()
		f.stack.Close()
		f.link.Close()
	})
}

func (p Proxy) serveDNS(ctx context.Context, transport string, conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	packet := make([]byte, 65535)
	for {
		var n int
		var err error
		if transport == "tcp" {
			if _, err = io.ReadFull(conn, packet[:2]); err != nil {
				return
			}
			n = int(binary.BigEndian.Uint16(packet[:2]))
			_, err = io.ReadFull(conn, packet[:n])
		} else {
			n, err = conn.Read(packet)
		}
		if err != nil {
			return
		}
		reply, err := p.DNS.AnswerA(ctx, packet[:n], p.Lookup)
		if err != nil {
			var question dnsmessage.Message
			if question.Unpack(packet[:n]) != nil || question.Response || len(question.Questions) != 1 {
				return
			}
			question.Response = true
			question.RecursionAvailable = true
			question.RCode = dnsmessage.RCodeServerFailure
			switch question.Questions[0].Type {
			case dnsmessage.TypeAAAA, dnsmessage.Type(64), dnsmessage.Type(65):
				// No IPv6 or alternate service addresses on this IPv4 path.
				question.RCode = dnsmessage.RCodeSuccess
			}
			question.Answers, question.Authorities, question.Additionals = nil, nil, nil
			reply, err = question.Pack()
			if err != nil {
				return
			}
		}
		if transport == "tcp" {
			binary.BigEndian.PutUint16(packet[:2], uint16(len(reply)))
			if _, err = conn.Write(packet[:2]); err != nil {
				return
			}
		}
		if _, err = conn.Write(reply); err != nil {
			return
		}
	}
}
