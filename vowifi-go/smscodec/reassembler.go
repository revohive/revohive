package smscodec

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

type Fragment struct {
	Ref     int
	Total   int
	Seq     int
	Content Content
	Time    time.Time
}

type Reassembler struct {
	mu    sync.Mutex
	cache map[string][]Fragment
}

func NewReassembler() *Reassembler {
	return &Reassembler{cache: make(map[string][]Fragment)}
}

func (r *Reassembler) Add(sender string, concat ConcatInfo, content Content) (complete bool, fullContent Content) {
	if !concat.IsConcat {
		return true, content
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	key := fmt.Sprintf("%s_%d_%d", sender, concat.Ref, concat.RefBits)
	fragments := r.cache[key]
	for _, f := range fragments {
		if f.Seq == concat.Seq {
			return false, Content{}
		}
	}
	fragments = append(fragments, Fragment{
		Ref:     concat.Ref,
		Total:   concat.Total,
		Seq:     concat.Seq,
		Content: content,
		Time:    time.Now(),
	})
	r.cache[key] = fragments

	if len(fragments) != concat.Total {
		return false, Content{}
	}

	sort.Slice(fragments, func(i, j int) bool { return fragments[i].Seq < fragments[j].Seq })
	parts := make([]Content, 0, len(fragments))
	for _, f := range fragments {
		parts = append(parts, f.Content)
	}
	delete(r.cache, key)
	return true, AssembleContents(parts)
}

func (r *Reassembler) Cleanup(ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()

	cutoff := time.Now().Add(-ttl)
	for key, fragments := range r.cache {
		var latest time.Time
		for _, f := range fragments {
			if f.Time.After(latest) {
				latest = f.Time
			}
		}
		if latest.IsZero() || !latest.After(cutoff) {
			delete(r.cache, key)
		}
	}
}
