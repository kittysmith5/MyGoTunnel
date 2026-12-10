package tunnel

// DatagramReadStats observes framing, not application delivery. One reader
// owns the fields; Stats may be read only after its worker has joined. Complete
// resource-discarded frames count in Frames/Bytes as well as ResourceDrops.
type DatagramReadStats struct {
	Frames, Bytes, ResourceDrops uint64
	MaxFrameBytes                int
	State                        string // boundary, prefix, body, discard, invalid
	PrefixBytes                  int
	DeclaredBytes                int
	BodyBytes                    int
}

func (r *DatagramReader) Stats() DatagramReadStats { return r.stats }

func (r *DatagramReader) complete(n int) {
	r.stats.Frames++
	r.stats.Bytes += uint64(n)
	r.stats.MaxFrameBytes = max(r.stats.MaxFrameBytes, n)
	r.stats.State = "boundary"
	r.stats.PrefixBytes, r.stats.DeclaredBytes, r.stats.BodyBytes = 0, 0, 0
}
