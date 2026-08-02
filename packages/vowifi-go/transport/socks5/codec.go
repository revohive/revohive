package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	version5            = 0x05
	authNone            = 0x00
	authUserPassword    = 0x02
	authNoAcceptable    = 0xff
	userPassVersion     = 0x01
	commandUDPAssociate = 0x03
	addressIPv4         = 0x01
	addressDomain       = 0x03
	addressIPv6         = 0x04
	replySuccess        = 0x00
)

// Address is an address carried by the SOCKS5 wire protocol. Host may be an
// IPv4/IPv6 literal or a domain name; Port is always in host byte order.
type Address struct {
	Host string
	Port int
}

func (a Address) String() string {
	return net.JoinHostPort(strings.TrimSpace(a.Host), strconv.Itoa(a.Port))
}

func (a Address) Valid() bool {
	host := strings.TrimSpace(a.Host)
	return host != "" && a.Port > 0 && a.Port <= 65535
}

func (a Address) Equal(other Address) bool {
	if a.Port != other.Port {
		return false
	}
	left := strings.Trim(strings.TrimSpace(a.Host), "[]")
	right := strings.Trim(strings.TrimSpace(other.Host), "[]")
	leftIP := net.ParseIP(left)
	rightIP := net.ParseIP(right)
	if leftIP != nil && rightIP != nil {
		return leftIP.Equal(rightIP)
	}
	return strings.EqualFold(left, right)
}

func AddressFromUDP(addr *net.UDPAddr) Address {
	if addr == nil {
		return Address{}
	}
	return Address{Host: addr.IP.String(), Port: addr.Port}
}

func ParseAddress(raw string, defaultPort int) (Address, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Address{}, errors.New("empty address")
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		if defaultPort <= 0 || defaultPort > 65535 {
			return Address{}, fmt.Errorf("invalid address %q: %w", raw, err)
		}
		host = strings.Trim(raw, "[]")
		return Address{Host: host, Port: defaultPort}, nil
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return Address{}, fmt.Errorf("invalid port in %q", raw)
	}
	addr := Address{Host: strings.Trim(strings.TrimSpace(host), "[]"), Port: port}
	if !addr.Valid() {
		return Address{}, fmt.Errorf("invalid address %q", raw)
	}
	return addr, nil
}

func appendAddress(dst []byte, addr Address) ([]byte, error) {
	if !addr.Valid() {
		return nil, fmt.Errorf("invalid SOCKS5 address %q", addr.String())
	}
	host := strings.Trim(strings.TrimSpace(addr.Host), "[]")
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, addressIPv4)
			dst = append(dst, ip4...)
		} else {
			ip16 := ip.To16()
			if ip16 == nil {
				return nil, fmt.Errorf("invalid IP address %q", host)
			}
			dst = append(dst, addressIPv6)
			dst = append(dst, ip16...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid SOCKS5 domain length %d", len(host))
		}
		dst = append(dst, addressDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(addr.Port))
	dst = append(dst, port[:]...)
	return dst, nil
}

func readAddress(r io.Reader, atyp byte) (Address, error) {
	var host string
	switch atyp {
	case addressIPv4:
		buf := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Address{}, fmt.Errorf("read IPv4 address: %w", err)
		}
		host = net.IP(buf).String()
	case addressIPv6:
		buf := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Address{}, fmt.Errorf("read IPv6 address: %w", err)
		}
		host = net.IP(buf).String()
	case addressDomain:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return Address{}, fmt.Errorf("read domain length: %w", err)
		}
		if length[0] == 0 {
			return Address{}, errors.New("empty SOCKS5 domain")
		}
		buf := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return Address{}, fmt.Errorf("read domain: %w", err)
		}
		host = string(buf)
	default:
		return Address{}, fmt.Errorf("unsupported SOCKS5 address type 0x%02x", atyp)
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return Address{}, fmt.Errorf("read port: %w", err)
	}
	return Address{Host: host, Port: int(binary.BigEndian.Uint16(port[:]))}, nil
}

func EncodeUDPDatagram(destination Address, payload []byte) ([]byte, error) {
	out := make([]byte, 0, 4+net.IPv6len+2+len(payload))
	out = append(out, 0, 0, 0) // RSV(2), FRAG(1)
	var err error
	out, err = appendAddress(out, destination)
	if err != nil {
		return nil, err
	}
	out = append(out, payload...)
	return out, nil
}

func DecodeUDPDatagram(data []byte) (Address, []byte, error) {
	if len(data) < 4 {
		return Address{}, nil, errors.New("SOCKS5 UDP datagram too short")
	}
	if data[0] != 0 || data[1] != 0 {
		return Address{}, nil, errors.New("invalid SOCKS5 UDP reserved field")
	}
	if data[2] != 0 {
		return Address{}, nil, fmt.Errorf("SOCKS5 UDP fragmentation unsupported: FRAG=0x%02x", data[2])
	}
	r := &sliceReader{data: data[4:]}
	addr, err := readAddress(r, data[3])
	if err != nil {
		return Address{}, nil, err
	}
	payload := append([]byte(nil), r.data[r.off:]...)
	return addr, payload, nil
}

type sliceReader struct {
	data []byte
	off  int
}

func (r *sliceReader) Read(dst []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(dst, r.data[r.off:])
	r.off += n
	return n, nil
}
