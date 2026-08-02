package netstack

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type PacketEndpoint interface {
	WritePacket(context.Context, []byte) error
	ReadPacket(context.Context) ([]byte, error)
}

type PacketTransformer interface {
	TransformOutbound([]byte) ([]byte, bool, error)
	TransformInbound([]byte) ([]byte, bool, error)
}

type BridgeStats struct {
	OutboundPackets uint64
	InboundPackets  uint64
	OutboundErrors  uint64
	InboundErrors   uint64
}

type PacketBridge struct {
	ctx      context.Context
	cancel   context.CancelFunc
	link     *channel.Endpoint
	endpoint PacketEndpoint

	transformMu sync.RWMutex
	transform   PacketTransformer
	wg          sync.WaitGroup

	outboundPackets atomic.Uint64
	inboundPackets  atomic.Uint64
	outboundErrors  atomic.Uint64
	inboundErrors   atomic.Uint64
}

func NewPacketBridge(ctx context.Context, link *channel.Endpoint, endpoint PacketEndpoint, transform PacketTransformer) (*PacketBridge, error) {
	if link == nil {
		return nil, errors.New("netstack: channel endpoint unavailable")
	}
	if endpoint == nil {
		return nil, errors.New("netstack: packet endpoint unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	b := &PacketBridge{ctx: runCtx, cancel: cancel, link: link, endpoint: endpoint, transform: transform}
	b.wg.Add(2)
	go b.outboundLoop()
	go b.inboundLoop()
	return b, nil
}

func (b *PacketBridge) Close() error {
	if b == nil {
		return nil
	}
	b.cancel()
	b.wg.Wait()
	return nil
}

func (b *PacketBridge) InstallTransformer(transform PacketTransformer) error {
	if b == nil || transform == nil {
		return errors.New("netstack: packet transformer unavailable")
	}
	b.transformMu.Lock()
	defer b.transformMu.Unlock()
	if b.transform != nil {
		return errors.New("netstack: packet transformer already installed")
	}
	b.transform = transform
	return nil
}

func (b *PacketBridge) RemoveTransformer() {
	if b == nil {
		return
	}
	b.transformMu.Lock()
	b.transform = nil
	b.transformMu.Unlock()
}

func (b *PacketBridge) Stats() BridgeStats {
	if b == nil {
		return BridgeStats{}
	}
	return BridgeStats{
		OutboundPackets: b.outboundPackets.Load(),
		InboundPackets:  b.inboundPackets.Load(),
		OutboundErrors:  b.outboundErrors.Load(),
		InboundErrors:   b.inboundErrors.Load(),
	}
}

func (b *PacketBridge) outboundLoop() {
	defer b.wg.Done()
	for {
		pkt := b.link.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		packet := packetBufferBytes(pkt)
		pkt.DecRef()
		if len(packet) == 0 {
			b.outboundErrors.Add(1)
			continue
		}
		if transform := b.currentTransformer(); transform != nil {
			var err error
			packet, _, err = transform.TransformOutbound(packet)
			if err != nil {
				b.outboundErrors.Add(1)
				continue
			}
		}
		if err := b.endpoint.WritePacket(b.ctx, packet); err != nil {
			if b.ctx.Err() == nil {
				b.outboundErrors.Add(1)
			}
			continue
		}
		b.outboundPackets.Add(1)
	}
}

func (b *PacketBridge) inboundLoop() {
	defer b.wg.Done()
	for {
		packet, err := b.endpoint.ReadPacket(b.ctx)
		if err != nil {
			if b.ctx.Err() == nil {
				b.inboundErrors.Add(1)
			}
			return
		}
		if transform := b.currentTransformer(); transform != nil {
			packet, _, err = transform.TransformInbound(packet)
			if err != nil {
				b.inboundErrors.Add(1)
				continue
			}
		}
		protocol, ok := networkProtocol(packet)
		if !ok {
			b.inboundErrors.Add(1)
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		b.link.InjectInbound(protocol, pkt)
		pkt.DecRef()
		b.inboundPackets.Add(1)
	}
}

func (b *PacketBridge) currentTransformer() PacketTransformer {
	b.transformMu.RLock()
	defer b.transformMu.RUnlock()
	return b.transform
}

func packetBufferBytes(pkt *stack.PacketBuffer) []byte {
	if pkt == nil {
		return nil
	}
	buf := pkt.ToBuffer()
	defer buf.Release()
	return buf.Flatten()
}

func networkProtocol(packet []byte) (tcpip.NetworkProtocolNumber, bool) {
	if len(packet) == 0 {
		return 0, false
	}
	switch packet[0] >> 4 {
	case 4:
		return header.IPv4ProtocolNumber, true
	case 6:
		return header.IPv6ProtocolNumber, true
	default:
		return 0, false
	}
}
