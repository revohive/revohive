package swu

import (
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"sync"
)

type fragmentBuffer struct {
	mu   sync.Mutex
	sets map[uint32]*fragmentSet
}

// ikeFragmentCollector accumulates RAW (still-encrypted) SKF datagrams per IKE
// message ID until a fragmented response is complete, without decrypting. The
// resident dispatcher reads the fragment number/total from the clear SKF payload
// header (bytes [32:36]) and uses this so it can deliver one complete reply per
// message ID through the TaskManager — which otherwise delivers exactly once.
// Non-fragmented responses bypass it (delivered immediately).
type ikeFragmentCollector struct {
	mu   sync.Mutex
	sets map[uint32]*ikeFragmentSet
}

type ikeFragmentSet struct {
	total uint16
	parts map[uint16][]byte
}

func newIKEFragmentCollector() *ikeFragmentCollector {
	return &ikeFragmentCollector{sets: make(map[uint32]*ikeFragmentSet)}
}

// addRecord stores a raw datagram belonging to messageID with the given fragment
// number/total. When all fragments 1..total are present it returns the complete,
// ordered slice of raw datagrams and clears the entry; otherwise (nil, false).
func (c *ikeFragmentCollector) addRecord(messageID uint32, number, total uint16, data []byte) ([][]byte, bool) {
	if number == 0 || total <= 1 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	set := c.sets[messageID]
	if set == nil {
		set = &ikeFragmentSet{total: total, parts: make(map[uint16][]byte)}
		c.sets[messageID] = set
	}
	if total != set.total {
		// Peer changed the total mid-stream; restart with the latest view.
		set.total = total
		set.parts = map[uint16][]byte{number: clone(data)}
		return nil, false
	}
	if _, exists := set.parts[number]; !exists {
		set.parts[number] = clone(data)
	}
	if len(set.parts) != int(set.total) {
		return nil, false
	}
	out := make([][]byte, 0, set.total)
	for i := uint16(1); i <= set.total; i++ {
		out = append(out, set.parts[i])
	}
	delete(c.sets, messageID)
	return out, true
}

// drop removes any partial accumulation for messageID (e.g. on reauth reset).
func (c *ikeFragmentCollector) drop(messageID uint32) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.sets, messageID)
	c.mu.Unlock()
}

func (c *ikeFragmentCollector) reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sets = make(map[uint32]*ikeFragmentSet)
	c.mu.Unlock()
}

type fragmentSet struct {
	total    uint16
	parts    map[uint16][]byte
	size     int
	first    byte
	complete bool
}

func newFragmentBuffer() *fragmentBuffer {
	return &fragmentBuffer{sets: make(map[uint32]*fragmentSet)}
}

func (b *fragmentBuffer) addFragment(messageID uint32, number, total uint16, firstPayload byte, data []byte) (bool, error) {
	if b == nil {
		return false, errors.New("nil IKE fragment buffer")
	}
	if number == 0 || total == 0 || number > total {
		return false, errors.New("invalid IKE SKF fragment numbers")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sets == nil {
		b.sets = make(map[uint32]*fragmentSet)
	}
	set := b.sets[messageID]
	if set == nil {
		set = &fragmentSet{total: total, parts: make(map[uint16][]byte)}
		b.sets[messageID] = set
	}
	if total > set.total {
		set.total = total
		set.parts = make(map[uint16][]byte)
		set.size = 0
		set.complete = false
	} else if total != set.total {
		return false, fmt.Errorf("inconsistent IKE fragment total: have %d got %d", set.total, total)
	}
	if _, exists := set.parts[number]; exists {
		return false, nil
	}
	if number == 1 {
		set.first = firstPayload
	}
	nextSize := set.size + len(data)
	if nextSize > 64*1024 {
		delete(b.sets, messageID)
		return false, fmt.Errorf("IKE fragment payload too large: %d > %d", nextSize, 64*1024)
	}
	set.parts[number] = clone(data)
	set.size = nextSize
	set.complete = len(set.parts) == int(set.total)
	return set.complete, nil
}

func (b *fragmentBuffer) reassemble(messageID uint32) (byte, []byte, error) {
	if b == nil {
		return 0, nil, errors.New("nil IKE fragment buffer")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	set := b.sets[messageID]
	if set == nil {
		return 0, nil, errors.New("IKE fragment set missing")
	}
	if set.first == ikev2.PayloadNone {
		return 0, nil, errors.New("IKE first fragment payload type unavailable")
	}
	out := make([]byte, 0, set.size)
	for i := uint16(1); i <= set.total; i++ {
		part, ok := set.parts[i]
		if !ok {
			return 0, nil, fmt.Errorf("missing IKE fragment %d/%d", i, set.total)
		}
		out = append(out, part...)
	}
	delete(b.sets, messageID)
	return set.first, out, nil
}
