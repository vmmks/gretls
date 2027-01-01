// gretls - encrypted L3 transport (TLS 1.3 over TCP) used as the underlay for GRE tunnels.
//
// One process runs every tunnel found in a config directory (one *.conf per tunnel)
// and reloads them on SIGHUP: only added / changed / removed tunnels are touched.
//
// Wire format inside TLS: [2 bytes big-endian length][IP packet]   (length 0 = keepalive)
// Client auth after TLS handshake (v2): "GTL2" + session id (8 bytes), server
// replies a 32-byte nonce, client answers HMAC-SHA256(psk-key, nonce+sid).
// Legacy v1 hello sha256("gretls-auth:"+psk)+sid is still accepted unless
// AUTH=required, and new clients fall back to v1 against old servers.
// Server answers "OK" on success, otherwise it behaves like a plain nginx web server.
// Several server tunnels can share one TCP port: the PSK selects the tunnel.
//
// Packets are spread over N parallel TLS links by inner-flow hash (GRE is parsed),
// pinned per flow while active and rebalanced on flowlet idle gaps by link score
// (measured RTT via PING/PONG control frames + queue depth).
// Links that stop receiving (keepalive every 2s) or whose queue fills up are skipped,
// dead links are dropped after 10s, and client links are renewed periodically
// (make-before-break) because long-lived busy TLS flows get throttled on some networks.
package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	version     = "1.4.0"
	tunsetiff   = 0x400454ca
	iffTun      = 0x0001
	iffNoPi     = 0x1000
	pingEvery   = 2 * time.Second
	deadAfter   = 10 * time.Second
	staleAfter  = int64(7 * time.Second)
	queueLen    = 512
	ioBufSize   = 256 << 10
	maxLinks    = 64
	helloLen    = 40
	authPrefix  = "gretls-auth:"
	authV2Magic = "GTL2"
	drainDelay  = 3 * time.Second
	statusEvery = 2 * time.Second
	ctrlMarker  = 0xFFFF // frame length value that announces a control frame
	sidMagic0   = 0xC2   // session id bytes 6..7 = magic -> client understands control frames
	sidMagic1   = 0x12
	scanEvery   = 24 * time.Hour
)

// popular, normally unfiltered HTTPS hosts used as rotating SNI candidates
var sniCandidates = []string{
	"www.speedtest.net", "dl.google.com", "www.google.com", "www.microsoft.com", "learn.microsoft.com",
	"update.microsoft.com", "download.windowsupdate.com", "www.apple.com", "swcdn.apple.com",
	"cdn.jsdelivr.net", "s3.amazonaws.com", "aws.amazon.com", "www.cloudflare.com", "www.samsung.com",
	"www.mozilla.org", "download.mozilla.org", "www.digitalocean.com", "www.oracle.com", "www.intel.com",
	"www.nvidia.com", "www.amd.com", "www.adobe.com", "security.ubuntu.com", "www.ubuntu.com",
	"github.com", "objects.githubusercontent.com", "www.bing.com", "www.yahoo.com",
}

// replaced in tests
var (
	openDev      = openRealDev
	runHooks     = true
	lifetimeUnit = time.Minute
	slotUnit     = time.Hour
)

// ================================================================= config

type config struct {
	ID                                            string
	Mode, Listen, Server, SNI, Cert, Key, FP, PSK string
	Auth                                          string // "", auto, v1, v2, required
	Tun, Addr, Up, Down, Status                   string
	Servers                                       []string
	Conns, MTU, Lifetime                          int
	Enabled                                       bool
	SNIScan                                       bool
	SNIHours                                      int
	SNIFile, SNITZ                                string
}

func parseConfig(id string, data []byte) (*config, error) {
	c := &config{ID: id, Conns: 4, MTU: 9000, Tun: "gtls" + id, Lifetime: 10, Enabled: true, SNIHours: 4, SNITZ: "Asia/Tehran"}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "MODE":
			c.Mode = v
		case "LISTEN":
			c.Listen = v
		case "SERVER":
			c.Server = v
		case "SERVERS":
			for _, e := range strings.Split(v, ",") {
				if e = strings.TrimSpace(e); e != "" {
					c.Servers = append(c.Servers, e)
				}
			}
		case "SNI":
			c.SNI = v
		case "CERT":
			c.Cert = v
		case "KEY":
			c.Key = v
		case "FP":
			c.FP = strings.ToLower(strings.ReplaceAll(v, ":", ""))
		case "PSK":
			c.PSK = v
		case "AUTH":
			c.Auth = strings.ToLower(v)
		case "TUN":
			c.Tun = v
		case "ADDR":
			c.Addr = v
		case "UP":
			c.Up = v
		case "DOWN":
			c.Down = v
		case "STATUS":
			c.Status = v
		case "CONNS":
			c.Conns, _ = strconv.Atoi(v)
		case "MTU":
			c.MTU, _ = strconv.Atoi(v)
		case "LIFETIME":
			c.Lifetime, _ = strconv.Atoi(v)
		case "ENABLED":
			c.Enabled = !(v == "no" || v == "0" || v == "false")
		case "SNI_SCAN":
			c.SNIScan = v == "yes" || v == "1" || v == "true"
		case "SNI_HOURS":
			c.SNIHours, _ = strconv.Atoi(v)
		case "SNI_TZ":
			c.SNITZ = v
		}
	}
	if c.Mode != "server" && c.Mode != "client" {
		return nil, errors.New("MODE must be server or client")
	}
	if c.PSK == "" {
		return nil, errors.New("PSK is empty")
	}
	switch c.Auth {
	case "", "auto", "v1", "v2", "required":
	default:
		return nil, errors.New("AUTH must be auto, v1, v2 or required")
	}
	if c.MTU < 576 || c.MTU > 65000 {
		return nil, errors.New("MTU must be 576..65000")
	}
	if c.Conns < 1 {
		c.Conns = 1
	}
	if c.Conns > 32 {
		c.Conns = 32
	}
	if c.Lifetime < 0 {
		c.Lifetime = 0
	}
	if c.SNIHours < 1 {
		c.SNIHours = 1
	}
	if c.Mode == "server" && (c.Listen == "" || c.Cert == "" || c.Key == "") {
		return nil, errors.New("server needs LISTEN, CERT and KEY")
	}
	if c.Mode == "client" && c.Server == "" && len(c.Servers) > 0 {
		c.Server = c.Servers[0]
	}
	if c.Mode == "client" && (c.Server == "" || c.FP == "") {
		return nil, errors.New("client needs SERVER (or SERVERS) and FP")
	}
	return c, nil
}

// endpoints returns the dial targets: SERVERS list if set, else the single SERVER.
func (c *config) endpoints() []string {
	if len(c.Servers) > 0 {
		return c.Servers
	}
	if c.Server != "" {
		return []string{c.Server}
	}
	return nil
}

// ================================================================= packet device

type packetDev interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	Close() error
}

func openTun(name string) (*os.File, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var ifr [40]byte
	copy(ifr[:15], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTun | iffNoPi
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunsetiff, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %v", name, e)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

func run(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func openRealDev(c *config) (packetDev, error) {
	f, err := openTun(c.Tun)
	if err != nil {
		return nil, err
	}
	steps := [][]string{
		{"ip", "addr", "flush", "dev", c.Tun},
		{"ip", "link", "set", "dev", c.Tun, "mtu", strconv.Itoa(c.MTU), "txqueuelen", "10000"},
		{"ip", "addr", "add", c.Addr, "dev", c.Tun},
		{"ip", "link", "set", "dev", c.Tun, "up"},
	}
	for _, s := range steps {
		if err := run(s...); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}

// ================================================================= flow hash

func fnv(h uint32, b []byte) uint32 {
	for _, x := range b {
		h ^= uint32(x)
		h *= 16777619
	}
	return h
}

func hashIP(p []byte, depth int) uint32 {
	const seed = 2166136261
	if len(p) < 1 {
		return seed
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return seed
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return seed
		}
		proto := p[9]
		if proto == 47 && depth == 0 { // GRE: hash the inner packet
			q := p[ihl:]
			if len(q) >= 4 {
				off := 4
				if q[0]&0x80 != 0 {
					off += 4
				}
				if q[0]&0x20 != 0 {
					off += 4
				}
				if q[0]&0x10 != 0 {
					off += 4
				}
				et := binary.BigEndian.Uint16(q[2:4])
				if len(q) > off && (et == 0x0800 || et == 0x86DD) {
					return hashIP(q[off:], 1)
				}
			}
		}
		h := fnv(seed, p[12:20])
		h = fnv(h, []byte{proto})
		frag := binary.BigEndian.Uint16(p[6:8]) & 0x1fff
		if (proto == 6 || proto == 17 || proto == 132) && frag == 0 && len(p) >= ihl+4 {
			h = fnv(h, p[ihl:ihl+4])
		}
		return h
	case 6:
		if len(p) < 40 {
			return seed
		}
		h := fnv(seed, p[8:40])
		nh := p[6]
		h = fnv(h, []byte{nh})
		if (nh == 6 || nh == 17) && len(p) >= 44 {
			h = fnv(h, p[40:44])
		}
		return h
	}
	return seed
}

// ================================================================= tunnel

type pkt struct {
	b *[]byte
	n int
}

type tunnel struct {
	id     string
	cfg    *config
	hash   string
	auth   []byte
	dev    packetDev
	pool   *pool
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	bufSize int
	bufs    sync.Pool

	rx, tx, drops, reconnects atomic.Uint64
	started                   int64

	tlsCert *tls.Certificate // server mode

	sni     atomic.Pointer[sniState] // rotation list (own scan, file, or pushed by the server)
	curSNI  atomic.Value             // string: SNI currently used for new client links
	seenSNI atomic.Value             // string: SNI the client used (server side)
	renewMu sync.Mutex
	renewCh chan struct{}

	flows map[uint32]*flowEntry // only touched by devReader

	endpointIdx atomic.Uint64
	curEndpoint atomic.Value // string
	sniOverride atomic.Pointer[sniOverride]

	peerV2       atomic.Int32 // 0 unknown, 1 yes, -1 no (old server)
	failMu       sync.Mutex
	dialFails    int
	lastDialFail time.Time
	lastFailover time.Time
}

type sniOverride struct {
	sni   string
	until time.Time
}

type flowEntry struct {
	link *link
	last int64 // unix nano of last packet
}

func (t *tunnel) logf(f string, a ...any) { log.Printf("[t%s] "+f, append([]any{t.id}, a...)...) }

func (t *tunnel) getBuf() *[]byte  { return t.bufs.Get().(*[]byte) }
func (t *tunnel) putBuf(b *[]byte) { t.bufs.Put(b) }

func newTunnel(c *config, hash string) *tunnel {
	t := &tunnel{id: c.ID, cfg: c, hash: hash, auth: authToken(c.PSK), bufSize: c.MTU + 256, started: time.Now().Unix()}
	t.bufs.New = func() any { b := make([]byte, t.bufSize); return &b }
	t.ctx, t.cancel = context.WithCancel(context.Background())
	t.pool = newPool(t)
	t.renewCh = make(chan struct{})
	t.curSNI.Store(c.SNI)
	t.seenSNI.Store("")
	t.flows = map[uint32]*flowEntry{}
	t.curEndpoint.Store(c.Server)
	return t
}

// ----------------------------------------------------------------- links

type link struct {
	t        *tunnel
	conn     net.Conn
	out      chan pkt
	done     chan struct{}
	once     sync.Once
	peer     string
	lastRecv atomic.Int64
	rttEWMA  atomic.Int64 // nanoseconds, 0 = unknown
	draining atomic.Bool
	ctrl     chan []byte // control frames to send (nil if peer does not support them)
}

func newLink(t *tunnel, c net.Conn) *link {
	l := &link{t: t, conn: c, out: make(chan pkt, queueLen), done: make(chan struct{}), peer: c.RemoteAddr().String()}
	l.lastRecv.Store(time.Now().UnixNano())
	return l
}

func (l *link) close() {
	l.once.Do(func() {
		close(l.done)
		l.conn.Close()
	})
}

// score ranks links for new/flowlet traffic: lower is better. Unknown RTT is
// treated as 100ms so measured fast links win but unmeasured links still work.
func (l *link) score() float64 {
	rttMs := float64(100)
	if r := l.rttEWMA.Load(); r > 0 {
		rttMs = float64(r) / float64(time.Millisecond)
		if rttMs < 1 {
			rttMs = 1
		}
	}
	q := float64(len(l.out))
	return rttMs*(1+q/64) + q*2
}

func (l *link) noteRTT(d time.Duration) {
	if d <= 0 {
		return
	}
	for {
		old := l.rttEWMA.Load()
		next := int64(d)
		if old > 0 {
			next = old + (int64(d)-old)/4 // EWMA alpha 1/4
		}
		if l.rttEWMA.CompareAndSwap(old, next) {
			return
		}
	}
}

func (l *link) healthy(now int64) bool {
	return !l.draining.Load() && now-l.lastRecv.Load() < staleAfter && len(l.out) < queueLen*3/4
}

func (l *link) writer() {
	defer l.close()
	t := l.t
	bw := bufio.NewWriterSize(l.conn, ioBufSize)
	tick := time.NewTicker(pingEvery)
	defer tick.Stop()
	var hdr [2]byte
	put := func(pk pkt) error {
		binary.BigEndian.PutUint16(hdr[:], uint16(pk.n))
		bw.Write(hdr[:])
		_, err := bw.Write((*pk.b)[:pk.n])
		t.tx.Add(uint64(pk.n))
		t.putBuf(pk.b)
		return err
	}
	flush := func() error {
		l.conn.SetWriteDeadline(time.Now().Add(deadAfter))
		return bw.Flush()
	}
	for {
		select {
		case <-l.done:
			return
		case pk := <-l.out:
			if put(pk) != nil {
				return
			}
		drain:
			for i := 0; i < 512; i++ {
				select {
				case pk = <-l.out:
					if put(pk) != nil {
						return
					}
				default:
					break drain
				}
			}
			if flush() != nil {
				return
			}
		case msg := <-l.ctrl:
			var h [4]byte
			binary.BigEndian.PutUint16(h[0:2], ctrlMarker)
			binary.BigEndian.PutUint16(h[2:4], uint16(len(msg)))
			bw.Write(h[:])
			bw.Write(msg)
			if flush() != nil {
				return
			}
		case <-tick.C:
			if l.ctrl != nil {
				msg := []byte("PING " + strconv.FormatInt(time.Now().UnixNano(), 10))
				var h [4]byte
				binary.BigEndian.PutUint16(h[0:2], ctrlMarker)
				binary.BigEndian.PutUint16(h[2:4], uint16(len(msg)))
				bw.Write(h[:])
				bw.Write(msg)
			} else {
				hdr[0], hdr[1] = 0, 0
				bw.Write(hdr[:])
			}
			if flush() != nil {
				return
			}
		}
	}
}

func (l *link) reader() error {
	defer l.close()
	t := l.t
	br := bufio.NewReaderSize(l.conn, ioBufSize)
	var hdr [2]byte
	var last time.Time
	var wrErrs int
	l.conn.SetReadDeadline(time.Now().Add(deadAfter))
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return err
		}
		now := time.Now()
		if now.Sub(last) > 250*time.Millisecond {
			l.conn.SetReadDeadline(now.Add(deadAfter))
			l.lastRecv.Store(now.UnixNano())
			last = now
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 {
			continue
		}
		if n == ctrlMarker {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return err
			}
			msg := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
			if _, err := io.ReadFull(br, msg); err != nil {
				return err
			}
			t.handleControl(l, string(msg))
			continue
		}
		if n > t.bufSize {
			return fmt.Errorf("frame too large (%d > %d) - MTU mismatch between servers?", n, t.bufSize)
		}
		bp := t.getBuf()
		if _, err := io.ReadFull(br, (*bp)[:n]); err != nil {
			t.putBuf(bp)
			return err
		}
		if _, err := t.dev.Write((*bp)[:n]); err != nil {
			wrErrs++
			if wrErrs < 5 {
				t.logf("tun write: %v", err)
			}
		}
		t.rx.Add(uint64(n))
		t.putBuf(bp)
	}
}

// ----------------------------------------------------------------- pool

type pool struct {
	t     *tunnel
	mu    sync.Mutex
	links []*link
	snap  atomic.Pointer[[]*link]
	sid   [8]byte
}

func newPool(t *tunnel) *pool {
	p := &pool{t: t}
	p.publish()
	return p
}

func (p *pool) publish() {
	cp := append([]*link(nil), p.links...)
	p.snap.Store(&cp)
}

func (p *pool) add(l *link) {
	p.mu.Lock()
	p.links = append(p.links, l)
	p.publish()
	p.mu.Unlock()
}

// attach is used by the server: a new session id replaces all old links.
func (p *pool) attach(sid [8]byte, l *link) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if sid != p.sid {
		for _, o := range p.links {
			go o.close()
		}
		if p.sid != ([8]byte{}) {
			p.t.logf("new client session %x replaces old session %x", sid, p.sid)
		}
		p.links = nil
		p.sid = sid
	}
	if len(p.links) >= maxLinks {
		return false
	}
	p.links = append(p.links, l)
	p.publish()
	return true
}

func (p *pool) remove(l *link) {
	p.mu.Lock()
	for i, x := range p.links {
		if x == l {
			p.links = append(p.links[:i], p.links[i+1:]...)
			break
		}
	}
	p.publish()
	p.mu.Unlock()
}

func (p *pool) closeAll() {
	p.mu.Lock()
	ls := p.links
	p.links = nil
	p.publish()
	p.mu.Unlock()
	for _, l := range ls {
		l.close()
	}
}

func (p *pool) count() int { return len(*p.snap.Load()) }

func (p *pool) healthyCount() int {
	now := time.Now().UnixNano()
	n := 0
	for _, l := range *p.snap.Load() {
		if l.healthy(now) {
			n++
		}
	}
	return n
}

// pick chooses the link for a flow: the hashed link if healthy, else the next healthy one.
func (p *pool) pick(h uint32) *link {
	ls := *p.snap.Load()
	n := len(ls)
	if n == 0 {
		return nil
	}
	idx := int(h % uint32(n))
	now := time.Now().UnixNano()
	for k := 0; k < n; k++ {
		l := ls[(idx+k)%n]
		if l.healthy(now) {
			return l
		}
	}
	return ls[idx] // nothing healthy: keep trying the hashed one
}

// pickBest chooses the healthy link with the lowest score (RTT + queue),
// starting the scan at the hashed position so equal links spread by hash.
func (p *pool) pickBest(h uint32) *link {
	ls := *p.snap.Load()
	n := len(ls)
	if n == 0 {
		return nil
	}
	idx := int(h % uint32(n))
	now := time.Now().UnixNano()
	var best *link
	bestScore := 0.0
	for k := 0; k < n; k++ {
		l := ls[(idx+k)%n]
		if !l.healthy(now) {
			continue
		}
		if sc := l.score(); best == nil || sc < bestScore {
			best, bestScore = l, sc
		}
	}
	if best != nil {
		return best
	}
	return ls[idx] // nothing healthy: keep trying the hashed one
}

const flowletIdle = 2 * time.Second

// pickFlow pins an active flow to its link (no reordering); after an idle gap
// or when the link is gone/unhealthy the flow is rebalanced to the best link.
func (t *tunnel) pickFlow(h uint32, now int64) *link {
	if e, ok := t.flows[h]; ok && now-e.last < int64(flowletIdle) && e.link.healthy(now) {
		for _, l := range *t.pool.snap.Load() {
			if l == e.link {
				e.last = now
				return l
			}
		}
	}
	l := t.pool.pickBest(h)
	if l == nil {
		delete(t.flows, h)
		return nil
	}
	t.flows[h] = &flowEntry{link: l, last: now}
	if len(t.flows) > 8192 { // opportunistic cleanup of idle flows
		for k, e := range t.flows {
			if now-e.last > int64(30*time.Second) {
				delete(t.flows, k)
			}
		}
	}
	return l
}

// rttStats returns avg/min RTT in ms over links that have a measurement.
func (p *pool) rttStats() (avgMs, minMs int, perLink []int) {
	sum, n := int64(0), 0
	minMs = -1
	for _, l := range *p.snap.Load() {
		r := l.rttEWMA.Load()
		if r <= 0 {
			perLink = append(perLink, -1)
			continue
		}
		ms := int(r / int64(time.Millisecond))
		perLink = append(perLink, ms)
		sum += int64(ms)
		n++
		if minMs < 0 || ms < minMs {
			minMs = ms
		}
	}
	if n == 0 {
		return -1, -1, perLink
	}
	return int(sum / int64(n)), minMs, perLink
}

func (t *tunnel) devReader() {
	defer t.wg.Done()
	for {
		bp := t.getBuf()
		n, err := t.dev.Read(*bp)
		if err != nil {
			t.putBuf(bp)
			if t.ctx.Err() == nil {
				t.logf("device read: %v", err)
			}
			return
		}
		if n == 0 {
			t.putBuf(bp)
			continue
		}
		l := t.pickFlow(hashIP((*bp)[:n], 0), time.Now().UnixNano())
		if l == nil {
			t.putBuf(bp)
			t.drops.Add(1)
			continue
		}
		select {
		case l.out <- pkt{bp, n}:
		default:
			t.putBuf(bp)
			t.drops.Add(1)
		}
	}
}

// ================================================================= auth helpers

func authToken(psk string) []byte {
	s := sha256.Sum256([]byte(authPrefix + psk))
	return s[:]
}

// authV2Response is the client's answer to the server nonce (one-time, so a
// captured response cannot be replayed).
func authV2Response(key, nonce, sid []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("gretls-auth-v2:"))
	m.Write(nonce)
	m.Write(sid)
	return m.Sum(nil)
}

// handshakeLimiter bounds TLS+auth handshakes: concurrent cap plus per-IP and
// global fixed-window rates. Sized well above legitimate reconnect bursts
// (32 links/tunnel) while blunting scanner floods.
type handshakeLimiter struct {
	mu          sync.Mutex
	windowStart time.Time
	global      int
	perIP       map[string]int
	sem         chan struct{}
}

func newHandshakeLimiter() *handshakeLimiter {
	return &handshakeLimiter{perIP: map[string]int{}, sem: make(chan struct{}, 128)}
}

func (h *handshakeLimiter) allow(ip string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(h.windowStart) >= time.Minute {
		h.windowStart = now
		h.global = 0
		h.perIP = map[string]int{}
	}
	if h.global >= 1200 || h.perIP[ip] >= 240 {
		return false
	}
	h.global++
	h.perIP[ip]++
	return true
}

func tuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

func fakeHTTP(c net.Conn, got []byte) {
	status := "400 Bad Request"
	for _, m := range []string{"GET ", "HEAD ", "POST ", "PUT ", "OPTIONS "} {
		if strings.HasPrefix(string(got), m) {
			status = "404 Not Found"
		}
	}
	body := "<html>\r\n<head><title>" + status + "</title></head>\r\n<body>\r\n<center><h1>" + status +
		"</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	resp := "HTTP/1.1 " + status + "\r\nServer: nginx\r\nDate: " + time.Now().UTC().Format(time.RFC1123) +
		"\r\nContent-Type: text/html\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte(resp))
	c.Close()
}

func cleanErr(err error) string {
	if err == nil {
		return "closed"
	}
	if errors.Is(err, io.EOF) {
		return "closed by peer"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "no data for 10s (link stalled)"
	}
	return err.Error()
}

// ================================================================= shared listeners (server)

type listener struct {
	addr    string
	ln      net.Listener
	mu      sync.RWMutex
	tunnels map[string]*tunnel
	tlsCfg  *tls.Config
	limiter *handshakeLimiter
}

func (s *listener) snapshot() []*tunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ts := make([]*tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].id < ts[j].id })
	return ts
}

func (s *listener) getCert(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ts := s.snapshot()
	if len(ts) == 0 {
		return nil, errors.New("no tunnel")
	}
	for _, t := range ts {
		if t.cfg.SNI != "" && strings.EqualFold(t.cfg.SNI, hi.ServerName) {
			return t.tlsCert, nil
		}
	}
	return ts[0].tlsCert, nil
}

func (s *listener) serve() {
	for {
		raw, err := s.ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		go s.handle(raw)
	}
}

func (s *listener) handle(raw net.Conn) {
	if s.limiter != nil {
		ip, _, _ := net.SplitHostPort(raw.RemoteAddr().String())
		if !s.limiter.allow(ip, time.Now()) {
			raw.Close()
			return
		}
		select {
		case s.limiter.sem <- struct{}{}:
		default:
			raw.Close()
			return
		}
	}
	released := false
	release := func() {
		if !released && s.limiter != nil {
			released = true
			<-s.limiter.sem
		}
	}
	defer release()
	tuneTCP(raw)
	c := tls.Server(raw, s.tlsCfg)
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if err := c.Handshake(); err != nil {
		raw.Close()
		return
	}
	cands := s.snapshot()
	var first [4]byte
	if _, err := io.ReadFull(c, first[:]); err != nil {
		c.Close()
		return
	}
	var t *tunnel
	var sid [8]byte
	if string(first[:]) == authV2Magic {
		if _, err := io.ReadFull(c, sid[:]); err != nil {
			c.Close()
			return
		}
		nonce := make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			c.Close()
			return
		}
		if _, err := c.Write(nonce); err != nil {
			c.Close()
			return
		}
		resp := make([]byte, 32)
		if _, err := io.ReadFull(c, resp); err != nil {
			c.Close()
			return
		}
		for _, cand := range cands {
			want := authV2Response(cand.auth, nonce, sid[:])
			if subtle.ConstantTimeCompare(resp, want) == 1 {
				t = cand
				break
			}
		}
		if t == nil {
			fakeHTTP(c, first[:])
			return
		}
	} else {
		// legacy v1 hello (or an active probe): filter candidates by prefix
		var hello [helloLen]byte
		copy(hello[:], first[:])
		got := 4
		for {
			k := got
			if k > 32 {
				k = 32
			}
			keep := cands[:0]
			for _, cand := range cands {
				if cand.cfg.Auth == "required" {
					continue
				}
				if subtle.ConstantTimeCompare(hello[:k], cand.auth[:k]) == 1 {
					keep = append(keep, cand)
				}
			}
			cands = keep
			if len(cands) == 0 {
				fakeHTTP(c, hello[:got])
				return
			}
			if got >= helloLen {
				break
			}
			m, err := c.Read(hello[got:])
			got += m
			if err != nil {
				c.Close()
				return
			}
		}
		t = cands[0]
		copy(sid[:], hello[32:])
	}
	if t.ctx.Err() != nil {
		c.Close()
		return
	}
	ctrl := sid[6] == sidMagic0 && sid[7] == sidMagic1
	reply := "OK"
	if ctrl {
		reply = "O2"
	}
	if _, err := c.Write([]byte(reply)); err != nil {
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	release() // handshake done; established links do not hold the semaphore
	l := newLink(t, c)
	if ctrl {
		l.ctrl = make(chan []byte, 4)
		if msg := t.sniControlMsg(); msg != "" {
			l.ctrl <- []byte(msg)
		}
	}
	t.seenSNI.Store(c.ConnectionState().ServerName)
	if !t.pool.attach(sid, l) {
		c.Close()
		return
	}
	t.logf("link up from %s (links=%d)", l.peer, t.pool.count())
	go l.writer()
	err := l.reader()
	t.pool.remove(l)
	if t.ctx.Err() == nil {
		t.logf("link from %s ended: %s (links=%d)", l.peer, cleanErr(err), t.pool.count())
	}
}

// ================================================================= client

func clientTLS(c *config) *tls.Config {
	fp := c.FP
	return &tls.Config{
		ServerName:         c.SNI,
		InsecureSkipVerify: true, // replaced by certificate pinning below
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"http/1.1"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no server certificate")
			}
			s := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(s[:])), []byte(fp)) != 1 {
				return errors.New("server certificate fingerprint mismatch (wrong server or MITM)")
			}
			return nil
		},
	}
}

func (t *tunnel) runClient() {
	var sid [8]byte
	rand.Read(sid[:])
	sid[6], sid[7] = sidMagic0, sidMagic1
	hello := append(append([]byte{}, t.auth...), sid[:]...)
	tcfg := clientTLS(t.cfg)
	renew := "off"
	if t.cfg.Lifetime > 0 {
		renew = fmt.Sprintf("~%d min", t.cfg.Lifetime)
	}
	t.logf("client: %d parallel TLS links to %s (sni=%s, link renew %s)", t.cfg.Conns, strings.Join(t.cfg.endpoints(), ","), t.activeSNI(time.Now()), renew)
	t.wg.Add(1)
	go t.rotationWatcher()
	for i := 0; i < t.cfg.Conns; i++ {
		t.wg.Add(1)
		go t.clientLoop(i+1, tcfg, hello, sid)
		select {
		case <-t.ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (t *tunnel) lifetime() time.Duration {
	if t.cfg.Lifetime <= 0 {
		return 0
	}
	base := float64(t.cfg.Lifetime) * float64(lifetimeUnit)
	return time.Duration(base * (0.75 + mrand.Float64()*0.5))
}

func (t *tunnel) clientLoop(id int, tcfg *tls.Config, hello []byte, sid [8]byte) {
	defer t.wg.Done()
	backoff := 500 * time.Millisecond
	var prev *link
	defer func() {
		if prev != nil {
			prev.close()
		}
	}()
	for t.ctx.Err() == nil {
		l, err := t.dial(tcfg, hello, sid)
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			t.noteDialFailure(time.Now())
			if len(t.cfg.endpoints()) > 1 {
				t.endpointIdx.Add(1) // try the next endpoint on the next attempt
			}
			t.logf("link #%d connect failed: %s", id, cleanErr(err))
			select {
			case <-t.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 8*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 500 * time.Millisecond
		t.noteDialSuccess()
		t.pool.add(l)
		go l.writer()
		readerDone := make(chan error, 1)
		go func() { readerDone <- l.reader() }()
		if prev != nil { // make-before-break: retire the old link after the new one is up
			old := prev
			old.draining.Store(true)
			time.AfterFunc(drainDelay, func() { old.close() })
			prev = nil
		} else {
			t.logf("link #%d up (links=%d)", id, t.pool.count())
		}

		var renewC <-chan time.Time
		var tm *time.Timer
		if lt := t.lifetime(); lt > 0 {
			tm = time.NewTimer(lt)
			renewC = tm.C
		}
		rotC := t.renewSignal()
		select {
		case <-rotC: // SNI switched: renew this link with the new SNI, links staggered
			prev = l
			go func(l *link, ch chan error) { <-ch; t.pool.remove(l) }(l, readerDone)
			select {
			case <-t.ctx.Done():
			case <-time.After(time.Duration(id-1) * 700 * time.Millisecond):
			}
		case <-t.ctx.Done():
			l.close()
			<-readerDone
			t.pool.remove(l)
		case err := <-readerDone:
			t.pool.remove(l)
			if t.ctx.Err() == nil {
				t.reconnects.Add(1)
				t.logf("link #%d down: %s (links=%d)", id, cleanErr(err), t.pool.count())
			}
		case <-renewC:
			prev = l
			go func(l *link, ch chan error) { <-ch; t.pool.remove(l) }(l, readerDone)
		}
		if tm != nil {
			tm.Stop()
		}
	}
}

func (t *tunnel) nextEndpoint() string {
	eps := t.cfg.endpoints()
	if len(eps) == 0 {
		return t.cfg.Server
	}
	ep := eps[int(t.endpointIdx.Load()%uint64(len(eps)))]
	t.curEndpoint.Store(ep)
	return ep
}

// noteDialFailure advances to the next SNI early when dials keep failing and
// no healthy link remains (e.g. the current SNI got filtered mid-slot).
// The override lasts until the end of the current slot. Returns true on failover.
func (t *tunnel) noteDialFailure(now time.Time) bool {
	t.failMu.Lock()
	defer t.failMu.Unlock()
	if now.Sub(t.lastDialFail) > 60*time.Second {
		t.dialFails = 0
	}
	t.lastDialFail = now
	t.dialFails++
	if t.dialFails < 3 || t.pool.healthyCount() > 0 {
		return false
	}
	st, ok := t.rotating()
	if !ok || len(st.list) < 2 || now.Sub(t.lastFailover) < 60*time.Second {
		return false
	}
	cur := t.activeSNI(now)
	idx := 0
	for i, h := range st.list {
		if h == cur {
			idx = i
			break
		}
	}
	next := st.list[(idx+1)%len(st.list)]
	until := t.nextSwitch(now)
	if until.IsZero() || !until.After(now) {
		until = now.Add(time.Hour)
	}
	t.sniOverride.Store(&sniOverride{sni: next, until: until})
	t.lastFailover = now
	t.dialFails = 0
	t.logf("SNI failover: %s unreachable, switching early to %s until %s", cur, next, until.Format("15:04"))
	return true
}

func (t *tunnel) noteDialSuccess() {
	t.failMu.Lock()
	t.dialFails = 0
	t.failMu.Unlock()
}

var errAuthRejected = errors.New("authentication rejected - token/PSK does not match the other server")

func (t *tunnel) dial(tcfg *tls.Config, hello []byte, sid [8]byte) (*link, error) {
	switch t.cfg.Auth {
	case "v1":
		return t.dialOnce(tcfg, hello, sid, false)
	case "v2", "required":
		return t.dialOnce(tcfg, hello, sid, true)
	}
	// auto: v2 first, fall back to v1 against an old server (cached per tunnel)
	if t.peerV2.Load() < 0 {
		return t.dialOnce(tcfg, hello, sid, false)
	}
	l, err := t.dialOnce(tcfg, hello, sid, true)
	if err == nil {
		t.peerV2.Store(1)
		return l, nil
	}
	if t.peerV2.Load() > 0 {
		return nil, err // peer spoke v2 before; do not downgrade on errors
	}
	if !errors.Is(err, errAuthRejected) && !errors.Is(err, errNoNonce) {
		return nil, err // TCP/TLS/SNI failure: v1 would fail the same way
	}
	t.peerV2.Store(-1)
	t.logf("peer does not support auth v2, falling back to v1 (update the other server)")
	return t.dialOnce(tcfg, hello, sid, false)
}

var errNoNonce = errors.New("no auth v2 nonce from peer")

func (t *tunnel) dialOnce(tcfg *tls.Config, hello []byte, sid [8]byte, useV2 bool) (*link, error) {
	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	ctx, cancel := context.WithTimeout(t.ctx, 15*time.Second)
	defer cancel()
	endpoint := t.nextEndpoint()
	raw, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	tuneTCP(raw)
	cfg := tcfg.Clone()
	cfg.ServerName = t.activeSNI(time.Now())
	tc := tls.Client(raw, cfg)
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	if useV2 {
		msg := append([]byte(authV2Magic), sid[:]...)
		if _, err := tc.Write(msg); err != nil {
			tc.Close()
			return nil, err
		}
		nonce := make([]byte, 32)
		tc.SetReadDeadline(time.Now().Add(3 * time.Second)) // old servers never send a nonce
		if _, err := io.ReadFull(tc, nonce); err != nil {
			tc.Close()
			return nil, errNoNonce
		}
		tc.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := tc.Write(authV2Response(t.auth, nonce, sid[:])); err != nil {
			tc.Close()
			return nil, err
		}
	} else {
		if _, err := tc.Write(hello); err != nil {
			tc.Close()
			return nil, err
		}
	}
	var ok [2]byte
	if _, err := io.ReadFull(tc, ok[:]); err != nil || (string(ok[:]) != "OK" && string(ok[:]) != "O2") {
		tc.Close()
		return nil, errAuthRejected
	}
	tc.SetDeadline(time.Time{})
	l := newLink(t, tc)
	if string(ok[:]) == "O2" {
		l.ctrl = make(chan []byte, 4)
	}
	return l, nil
}

// ================================================================= status

func (t *tunnel) statusLoop() {
	defer t.wg.Done()
	path := t.cfg.Status
	if path == "" {
		return
	}
	os.MkdirAll(filepath.Dir(path), 0755)
	for {
		now := time.Now()
		avgRTT, minRTT, perLink := t.pool.rttStats()
		rttList := make([]string, len(perLink))
		for i, ms := range perLink {
			rttList[i] = strconv.Itoa(ms)
		}
		s := fmt.Sprintf("mode=%s\nversion=%s\nlinks=%d\nhealthy=%d\nrtt_ms=%d\nrtt_min_ms=%d\nlinks_rtt_ms=%s\nrx=%d\ntx=%d\ndrops=%d\nreconnects=%d\nstarted=%d\nupdated=%d\n",
			t.cfg.Mode, version, t.pool.count(), t.pool.healthyCount(), avgRTT, minRTT, strings.Join(rttList, ","),
			t.rx.Load(), t.tx.Load(), t.drops.Load(), t.reconnects.Load(), t.started, now.Unix())
		if st := t.sni.Load(); st != nil && st.hours > 0 && len(st.list) > 0 {
			_, a, b := slotOf(st, now)
			s += fmt.Sprintf("sni_rotate=%d\nsni_mode=%s\nsni_tz=%s\nsni_list=%s\nsni_slot=%s-%s\nsni_next=%d\n", st.hours, st.modeOrAuto(), st.loc(),
				strings.Join(st.list, ","), a.In(st.loc()).Format("15:04"), b.In(st.loc()).Format("15:04"), t.nextSwitch(now).Unix())
		} else {
			s += "sni_rotate=0\n"
		}
		if t.cfg.Mode == "client" {
			s += "sni=" + t.activeSNI(now) + "\n"
			s += "endpoint=" + t.curEndpoint.Load().(string) + "\n"
			if ov := t.sniOverride.Load(); ov != nil && now.Before(ov.until) {
				s += "sni_override=" + ov.sni + "\n"
			}
		} else {
			s += "sni_seen=" + t.seenSNI.Load().(string) + "\n"
		}
		tmp := path + ".tmp"
		if os.WriteFile(tmp, []byte(s), 0644) == nil {
			os.Rename(tmp, path)
		}
		select {
		case <-t.ctx.Done():
			os.Remove(path)
			return
		case <-time.After(statusEvery):
		}
	}
}

// ================================================================= manager

type manager struct {
	mu        sync.Mutex
	dir       string
	files     []string
	tunnels   map[string]*tunnel
	listeners map[string]*listener
}

func newManager() *manager {
	return &manager{tunnels: map[string]*tunnel{}, listeners: map[string]*listener{}}
}

func hook(t *tunnel, path, name string) {
	if path == "" || !runHooks {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	if err := run("/bin/sh", path); err != nil {
		t.logf("%s hook failed: %v", name, err)
	}
}

func (m *manager) attachListener(t *tunnel) error {
	cert, err := tls.LoadX509KeyPair(t.cfg.Cert, t.cfg.Key)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	t.tlsCert = &cert
	s := m.listeners[t.cfg.Listen]
	if s == nil {
		lc := net.ListenConfig{KeepAlive: 15 * time.Second}
		ln, err := lc.Listen(context.Background(), "tcp", t.cfg.Listen)
		if err != nil {
			return fmt.Errorf("listen %s: %w", t.cfg.Listen, err)
		}
		s = &listener{addr: t.cfg.Listen, ln: ln, tunnels: map[string]*tunnel{}, limiter: newHandshakeLimiter()}
		s.tlsCfg = &tls.Config{GetCertificate: s.getCert, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
		m.listeners[t.cfg.Listen] = s
		go s.serve()
		log.Printf("listening on %s", ln.Addr())
	}
	s.mu.Lock()
	s.tunnels[t.id] = t
	s.mu.Unlock()
	return nil
}

func (m *manager) detachListener(t *tunnel) {
	s := m.listeners[t.cfg.Listen]
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.tunnels, t.id)
	empty := len(s.tunnels) == 0
	s.mu.Unlock()
	if empty {
		s.ln.Close()
		delete(m.listeners, t.cfg.Listen)
		log.Printf("listener %s closed", t.cfg.Listen)
	}
}

func (m *manager) start(c *config, hash string) error {
	t := newTunnel(c, hash)
	dev, err := openDev(c)
	if err != nil {
		return err
	}
	t.dev = dev
	if c.Mode == "server" {
		if err := m.attachListener(t); err != nil {
			dev.Close()
			return err
		}
	}
	hook(t, c.Up, "up")
	m.tunnels[c.ID] = t
	t.loadSNIFile()
	t.wg.Add(2)
	go t.devReader()
	go t.statusLoop()
	if c.SNIScan {
		t.wg.Add(1)
		go t.scanLoop()
	}
	if c.Mode == "client" {
		go t.runClient()
	}
	t.logf("started: mode=%s tun=%s addr=%s mtu=%d", c.Mode, c.Tun, c.Addr, c.MTU)
	return nil
}

func (m *manager) stop(t *tunnel) {
	t.cancel()
	if t.cfg.Mode == "server" {
		m.detachListener(t)
	}
	t.pool.closeAll()
	t.dev.Close()
	done := make(chan struct{})
	go func() { t.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.logf("stop: timeout waiting for goroutines")
	}
	hook(t, t.cfg.Down, "down")
	delete(m.tunnels, t.id)
	t.logf("stopped")
}

type confFile struct {
	cfg  *config
	hash string
}

func (m *manager) scan() map[string]confFile {
	paths := append([]string{}, m.files...)
	if m.dir != "" {
		g, _ := filepath.Glob(filepath.Join(m.dir, "*.conf"))
		paths = append(paths, g...)
	}
	out := map[string]confFile{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			log.Printf("read %s: %v", p, err)
			continue
		}
		id := strings.TrimSuffix(filepath.Base(p), ".conf")
		c, err := parseConfig(id, data)
		if err != nil {
			log.Printf("[t%s] config error: %v", id, err)
			continue
		}
		if !c.Enabled {
			continue
		}
		c.SNIFile = filepath.Join(filepath.Dir(p), id+".sni")
		h := sha256.Sum256(data)
		out[id] = confFile{c, hex.EncodeToString(h[:])}
	}
	return out
}

func (m *manager) reload() {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := m.scan()
	for id, t := range m.tunnels {
		if cf, ok := want[id]; !ok || cf.hash != t.hash {
			m.stop(t)
		}
	}
	ids := make([]string, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if t, running := m.tunnels[id]; running {
			t.loadSNIFile()
			continue
		}
		if err := m.start(want[id].cfg, want[id].hash); err != nil {
			log.Printf("[t%s] start failed: %v", id, err)
		}
	}
	log.Printf("running tunnels: %d", len(m.tunnels))
}

func (m *manager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tunnels {
		m.stop(t)
	}
}

// ================================================================= main

// checkCLI validates configs without starting anything (used by Doctor).
func checkCLI(files []string, dir string) int {
	paths := append([]string{}, files...)
	if dir != "" {
		g, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
		paths = append(paths, g...)
	}
	if len(paths) == 0 {
		fmt.Println("check: no tunnel configs found")
		return 1
	}
	sort.Strings(paths)
	bad := 0
	for _, p := range paths {
		id := strings.TrimSuffix(filepath.Base(p), ".conf")
		data, err := os.ReadFile(p)
		if err != nil {
			fmt.Printf("tunnel %s: ERROR read: %v\n", id, err)
			bad++
			continue
		}
		c, err := parseConfig(id, data)
		if err != nil {
			fmt.Printf("tunnel %s: ERROR config: %v\n", id, err)
			bad++
			continue
		}
		problems := []string{}
		if c.Mode == "server" {
			if _, err := tls.LoadX509KeyPair(c.Cert, c.Key); err != nil {
				problems = append(problems, "certificate: "+err.Error())
			}
		}
		if c.Addr == "" {
			problems = append(problems, "ADDR is empty")
		}
		sniPath := filepath.Join(filepath.Dir(p), id+".sni")
		if data, err := os.ReadFile(sniPath); err == nil && len(data) > 0 {
			st := parseSNIData(string(data))
			if st.hours > 0 && len(st.list) == 0 {
				problems = append(problems, "SNI rotation on but domain list empty")
			}
			if st.hours > 0 && len(st.list) == 1 {
				problems = append(problems, "SNI rotation list has only one domain ("+st.modeOrAuto()+" list; choose at least two by code)")
			}
		}
		state := "enabled"
		if !c.Enabled {
			state = "disabled"
		}
		if len(problems) > 0 {
			fmt.Printf("tunnel %s: %s %s, PROBLEMS: %s\n", id, c.Mode, state, strings.Join(problems, "; "))
			bad++
		} else {
			fmt.Printf("tunnel %s: %s %s, config OK (mtu=%d conns=%d auth=%s)\n", id, c.Mode, state, c.MTU, c.Conns, authOrAuto(c.Auth))
		}
	}
	if bad > 0 {
		fmt.Printf("check: %d problem tunnel(s)\n", bad)
		return 1
	}
	fmt.Println("check: all tunnel configs OK")
	return 0
}

func authOrAuto(a string) string {
	if a == "" {
		return "auto"
	}
	return a
}

type multiFlag []string

func (f *multiFlag) String() string     { return strings.Join(*f, ",") }
func (f *multiFlag) Set(v string) error { *f = append(*f, v); return nil }

func main() {
	var files multiFlag
	flag.Var(&files, "config", "tunnel config file (repeatable)")
	dir := flag.String("dir", "", "directory with tunnel *.conf files (reloaded on SIGHUP)")
	showVer := flag.Bool("version", false, "print version")
	doScan := flag.Bool("scan", false, "scan popular SNI domains from this server and print them with codes")
	scanPick := flag.Bool("pick", false, "with -scan: choose several SNIs yourself by code (manual list)")
	scanReplaceOne := flag.Bool("replace-one", false, "with -scan: replace exactly one SNI in the current list by code (manual list)")
	scanN := flag.Int("n", 6, "with -scan: how many domains auto mode keeps (and what 'auto' means when picking)")
	scanOut := flag.String("o", "", "with -scan: write rotation file (hours + domains)")
	scanHours := flag.Int("hours", 4, "with -scan -o: switch interval in hours (0 = rotation off)")
	scanTZ := flag.String("tz", "Asia/Tehran", "with -scan -o: timezone whose midnight starts the slots")
	slotInfo := flag.String("slots", "", "print the SNI schedule of a rotation file")
	doCheck := flag.Bool("check", false, "validate tunnel configs (with -dir or -config) and exit")
	flag.Parse()
	if *showVer {
		fmt.Println("gretls", version)
		return
	}
	if *doScan {
		mode := "auto"
		if *scanPick && *scanReplaceOne {
			fmt.Fprintln(os.Stderr, "-pick and -replace-one cannot be used together")
			os.Exit(2)
		}
		if *scanPick {
			mode = "pick"
		}
		if *scanReplaceOne {
			mode = "replace-one"
		}
		os.Exit(scanCLIMode(*scanN, *scanOut, *scanHours, *scanTZ, mode, os.Stdin, os.Stdout))
	}
	if *slotInfo != "" {
		os.Exit(slotsCLI(*slotInfo))
	}
	if *doCheck {
		os.Exit(checkCLI(files, *dir))
	}
	log.SetFlags(0)
	if len(files) == 0 && *dir == "" {
		fmt.Fprintln(os.Stderr, "usage: gretls -dir /etc/gretls/tunnels   |   gretls -config /etc/gretls/tunnels/1.conf")
		os.Exit(2)
	}
	debug.SetGCPercent(200)
	m := newManager()
	m.dir = *dir
	m.files = files
	log.Printf("gretls %s starting", version)
	m.reload()

	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s == syscall.SIGHUP {
			log.Printf("reload requested")
			m.reload()
			continue
		}
		log.Printf("signal %v, shutting down", s)
		m.stopAll()
		return
	}
}
