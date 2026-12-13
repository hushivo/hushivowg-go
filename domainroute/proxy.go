package domainroute

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

const udpIdleTimeout = 90 * time.Second

// Proxy processes connections accepted by a client-side network stack. The
// caller owns the TUN, resolves names upstream and provides both egress paths.
type Proxy struct {
	DNS    *DNS
	Policy Policy
	Lookup LookupIPv4
	Direct DialIPv4
	Tunnel DialIPv4
}

// Forward owns the inbound connection and relays it to exactly one egress.
// A UDP inbound connection must preserve datagram boundaries.
func (p Proxy) Forward(ctx context.Context, network string, inbound net.Conn, destination netip.AddrPort, appSelected bool) error {
	defer inbound.Close()
	if network != "tcp" && network != "udp" {
		return errors.New("unsupported connection transport")
	}
	outbound, err := p.DNS.Dial(ctx, p.Policy, appSelected, network, destination, p.Lookup, p.Direct, p.Tunnel)
	if err != nil {
		return err
	}
	defer outbound.Close()

	shutdown := func() {
		inbound.Close()
		outbound.Close()
	}
	stop := context.AfterFunc(ctx, shutdown)
	defer stop()
	results := make(chan error, 2)
	transfer := func(dst, src net.Conn) {
		if network == "udp" {
			results <- copyDatagrams(dst, src)
			return
		}
		_, err := io.Copy(dst, src)
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				shutdown()
			}
		}
		results <- err
	}
	go transfer(outbound, inbound)
	go transfer(inbound, outbound)

	first := <-results
	if network == "udp" || first != nil {
		shutdown()
	}
	second := <-results
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.Join(closeError(first), closeError(second))
}

func copyDatagrams(dst, src net.Conn) error {
	buffer := make([]byte, 65535)
	for {
		if err := src.SetReadDeadline(time.Now().Add(udpIdleTimeout)); err != nil {
			return err
		}
		n, err := src.Read(buffer)
		if err != nil {
			return err
		}
		if err := dst.SetWriteDeadline(time.Now().Add(udpIdleTimeout)); err != nil {
			return err
		}
		written, err := dst.Write(buffer[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
	}
}

func closeError(err error) error {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
