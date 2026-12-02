// gretls - encrypted L3 transport (TLS 1.3 over TCP) used as the underlay for a GRE tunnel.
//
// Wire format inside TLS: [2 bytes big-endian length][IP packet]   (length 0 = keepalive)
// Client hello after TLS handshake: sha256("gretls-auth:"+psk) (32 bytes) + session id (8 bytes)
// Server answers "OK" on success, otherwise it behaves like a plain nginx web server.
//
// Packets are spread over N parallel TLS connections by inner-flow hash (GRE is parsed),
// so a single flow keeps its order while many flows use all links and CPU cores.
package main

import (
	"bufio"
	"context"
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
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	version    = "1.0.0"
	tunsetiff  = 0x400454ca
	iffTun     = 0x0001
	iffNoPi    = 0x1000
	pingEvery  = 10 * time.Second
	deadAfter  = 45 * time.Second
	queueLen   = 1024
	ioBufSize  = 256 << 10
	maxLinks   = 64
	helloLen   = 40
	authPrefix = "gretls-auth:"
)

// ---------------------------------------------------------------- config

type config struct {
	Mode, Listen, Server, SNI, Cert, Key, FP, PSK string
	Tun, Addr, Up, Down, Status                   string
	Conns, MTU                                    int
}

func loadConfig(path string) (*config, error) {
	c := &config{Conns: 4, MTU: 9000, Tun: "gtls0"}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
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
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if c.Mode != "server" && c.Mode != "client" {
		return nil, errors.New("MODE must be server or client")
	}
	if c.PSK == "" {
		return nil, errors.New("PSK is empty")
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
	if c.Mode == "server" && (c.Listen == "" || c.Cert == "" || c.Key == "") {
		return nil, errors.New("server needs LISTEN, CERT and KEY")
	}
	if c.Mode == "client" && (c.Server == "" || c.FP == "") {
		return nil, errors.New("client needs SERVER and FP")
	}
	return c, nil
}

// ---------------------------------------------------------------- packet device

type packetDev interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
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

func configureTun(c *config) error {
	steps := [][]string{
		{"ip", "addr", "flush", "dev", c.Tun},
		{"ip", "link", "set", "dev", c.Tun, "mtu", strconv.Itoa(c.MTU), "txqueuelen", "10000"},
		{"ip", "addr", "add", c.Addr, "dev", c.Tun},
		{"ip", "link", "set", "dev", c.Tun, "up"},
	}
	for _, s := range steps {
		if err := run(s...); err != nil {
			return err
		}
	}
	return nil
}

func hook(path, name string) {
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	if err := run("/bin/sh", path); err != nil {
		log.Printf("%s hook failed: %v", name, err)
	} else {
		log.Printf("%s hook done", name)
	}
}

// ---------------------------------------------------------------- buffers & stats

var (
	bufSize int
	bufPool = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

	statRx, statTx, statDrop atomic.Uint64
)

type pkt struct {
	b *[]byte
	n int
}

// ---------------------------------------------------------------- flow hash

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

// ---------------------------------------------------------------- links

type link struct {
	conn net.Conn
	out  chan pkt
	done chan struct{}
	once sync.Once
	peer string
}

func newLink(c net.Conn) *link {
	return &link{conn: c, out: make(chan pkt, queueLen), done: make(chan struct{}), peer: c.RemoteAddr().String()}
}

func (l *link) close() {
	l.once.Do(func() {
		close(l.done)
		l.conn.Close()
	})
}

func (l *link) writer() {
	defer l.close()
	bw := bufio.NewWriterSize(l.conn, ioBufSize)
	tick := time.NewTicker(pingEvery)
	defer tick.Stop()
	var hdr [2]byte
	put := func(pk pkt) error {
		binary.BigEndian.PutUint16(hdr[:], uint16(pk.n))
		bw.Write(hdr[:])
		_, err := bw.Write((*pk.b)[:pk.n])
		statTx.Add(uint64(pk.n))
		bufPool.Put(pk.b)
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
		case <-tick.C:
			hdr[0], hdr[1] = 0, 0
			bw.Write(hdr[:])
			if flush() != nil {
				return
			}
		}
	}
}

func (l *link) reader(dev packetDev) error {
	defer l.close()
	br := bufio.NewReaderSize(l.conn, ioBufSize)
	var hdr [2]byte
	var last time.Time
	var wrErrs int
	for {
		now := time.Now()
		if now.Sub(last) > time.Second {
			l.conn.SetReadDeadline(now.Add(deadAfter))
			last = now
		}
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 {
			continue
		}
		if n > bufSize {
			return fmt.Errorf("frame too large (%d > %d) - MTU mismatch between servers?", n, bufSize)
		}
		bp := bufPool.Get().(*[]byte)
		if _, err := io.ReadFull(br, (*bp)[:n]); err != nil {
			bufPool.Put(bp)
			return err
		}
		if _, err := dev.Write((*bp)[:n]); err != nil {
			wrErrs++
			if wrErrs < 5 {
				log.Printf("tun write: %v", err)
			}
		}
		statRx.Add(uint64(n))
		bufPool.Put(bp)
	}
}

// ---------------------------------------------------------------- pool

type pool struct {
	mu    sync.Mutex
	links []*link
	snap  atomic.Pointer[[]*link]
	sid   [8]byte
}

func newPool() *pool {
	p := &pool{}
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
			log.Printf("new client session %x replaces old session %x", sid, p.sid)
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

func (p *pool) count() int { return len(*p.snap.Load()) }

func devReader(dev packetDev, p *pool) error {
	for {
		bp := bufPool.Get().(*[]byte)
		n, err := dev.Read(*bp)
		if err != nil {
			bufPool.Put(bp)
			return err
		}
		ls := *p.snap.Load()
		if n == 0 || len(ls) == 0 {
			bufPool.Put(bp)
			if n > 0 {
				statDrop.Add(1)
			}
			continue
		}
		l := ls[hashIP((*bp)[:n], 0)%uint32(len(ls))]
		select {
		case l.out <- pkt{bp, n}:
		default:
			bufPool.Put(bp)
			statDrop.Add(1)
		}
	}
}

// ---------------------------------------------------------------- auth helpers

func authToken(psk string) []byte {
	s := sha256.Sum256([]byte(authPrefix + psk))
	return s[:]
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

// ---------------------------------------------------------------- server

func serverTLS(c *config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func runServer(c *config, tcfg *tls.Config, dev packetDev, p *pool, ln net.Listener) error {
	auth := authToken(c.PSK)
	log.Printf("server listening on %s", ln.Addr())
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		go serveConn(raw, tcfg, auth, dev, p)
	}
}

func serveConn(raw net.Conn, tcfg *tls.Config, auth []byte, dev packetDev, p *pool) {
	tuneTCP(raw)
	c := tls.Server(raw, tcfg)
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if err := c.Handshake(); err != nil {
		raw.Close()
		return
	}
	var hello [helloLen]byte
	got := 0
	for got < helloLen {
		m, err := c.Read(hello[got:])
		got += m
		k := got
		if k > 32 {
			k = 32
		}
		if k > 0 && subtle.ConstantTimeCompare(hello[:k], auth[:k]) != 1 {
			fakeHTTP(c, hello[:got])
			return
		}
		if err != nil {
			c.Close()
			return
		}
	}
	if _, err := c.Write([]byte("OK")); err != nil {
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	var sid [8]byte
	copy(sid[:], hello[32:])
	l := newLink(c)
	if !p.attach(sid, l) {
		c.Close()
		return
	}
	log.Printf("link up from %s (session %x, links=%d)", l.peer, sid, p.count())
	go l.writer()
	err := l.reader(dev)
	p.remove(l)
	log.Printf("link down from %s: %v (links=%d)", l.peer, cleanErr(err), p.count())
}

// ---------------------------------------------------------------- client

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

func runClient(c *config, tcfg *tls.Config, dev packetDev, p *pool) {
	var sid [8]byte
	rand.Read(sid[:])
	auth := authToken(c.PSK)
	hello := append(append([]byte{}, auth...), sid[:]...)
	log.Printf("client session %x, %d parallel TLS links to %s (sni=%s)", sid, c.Conns, c.Server, c.SNI)
	for i := 0; i < c.Conns; i++ {
		go clientLoop(i+1, c, tcfg, hello, dev, p)
		time.Sleep(150 * time.Millisecond)
	}
}

func clientLoop(id int, c *config, tcfg *tls.Config, hello []byte, dev packetDev, p *pool) {
	backoff := time.Second
	for {
		start := time.Now()
		err := clientOnce(id, c, tcfg, hello, dev, p)
		log.Printf("link #%d down: %v (links=%d)", id, cleanErr(err), p.count())
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		time.Sleep(backoff)
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func clientOnce(id int, c *config, tcfg *tls.Config, hello []byte, dev packetDev, p *pool) error {
	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	raw, err := d.Dial("tcp", c.Server)
	if err != nil {
		return err
	}
	tuneTCP(raw)
	tc := tls.Client(raw, tcfg)
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return fmt.Errorf("tls handshake: %w", err)
	}
	if _, err := tc.Write(hello); err != nil {
		tc.Close()
		return err
	}
	var ok [2]byte
	if _, err := io.ReadFull(tc, ok[:]); err != nil || string(ok[:]) != "OK" {
		tc.Close()
		return errors.New("authentication rejected - token/PSK does not match the foreign server")
	}
	tc.SetDeadline(time.Time{})
	l := newLink(tc)
	p.add(l)
	log.Printf("link #%d up (links=%d)", id, p.count())
	go l.writer()
	err = l.reader(dev)
	p.remove(l)
	return err
}

func cleanErr(err error) string {
	if err == nil {
		return "closed"
	}
	if errors.Is(err, io.EOF) {
		return "closed by peer"
	}
	return err.Error()
}

// ---------------------------------------------------------------- status

func statusLoop(path, mode string, p *pool) {
	if path == "" {
		return
	}
	os.MkdirAll(filepath.Dir(path), 0755)
	started := time.Now().Unix()
	for {
		s := fmt.Sprintf("mode=%s\nlinks=%d\nrx=%d\ntx=%d\ndrops=%d\nstarted=%d\nupdated=%d\n",
			mode, p.count(), statRx.Load(), statTx.Load(), statDrop.Load(), started, time.Now().Unix())
		tmp := path + ".tmp"
		if os.WriteFile(tmp, []byte(s), 0644) == nil {
			os.Rename(tmp, path)
		}
		time.Sleep(2 * time.Second)
	}
}

// ---------------------------------------------------------------- main

func main() {
	cfgPath := flag.String("config", "", "config file")
	showVer := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVer {
		fmt.Println("gretls", version)
		return
	}
	log.SetFlags(0)
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "usage: gretls -config /etc/gretls/1.conf")
		os.Exit(2)
	}
	c, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	debug.SetGCPercent(200)
	bufSize = c.MTU + 256

	var tcfgS *tls.Config
	var ln net.Listener
	if c.Mode == "server" {
		if tcfgS, err = serverTLS(c); err != nil {
			log.Fatalf("tls: %v", err)
		}
		lc := net.ListenConfig{KeepAlive: 15 * time.Second}
		if ln, err = lc.Listen(context.Background(), "tcp", c.Listen); err != nil {
			log.Fatalf("listen %s: %v", c.Listen, err)
		}
	}

	tun, err := openTun(c.Tun)
	if err != nil {
		log.Fatalf("tun: %v", err)
	}
	if err := configureTun(c); err != nil {
		log.Fatalf("tun config: %v", err)
	}
	log.Printf("gretls %s mode=%s tun=%s addr=%s mtu=%d", version, c.Mode, c.Tun, c.Addr, c.MTU)
	hook(c.Up, "up")

	p := newPool()
	go statusLoop(c.Status, c.Mode, p)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	errc := make(chan error, 2)
	go func() { errc <- devReader(tun, p) }()
	if c.Mode == "server" {
		go func() { errc <- runServer(c, tcfgS, tun, p, ln) }()
	} else {
		runClient(c, clientTLS(c), tun, p)
	}
	select {
	case s := <-sig:
		log.Printf("signal %v, shutting down", s)
	case err := <-errc:
		log.Printf("fatal: %v", err)
	}
	hook(c.Down, "down")
	if c.Status != "" {
		os.Remove(c.Status)
	}
	tun.Close()
}
