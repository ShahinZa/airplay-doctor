package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const (
	service     = "_airplay._tcp.local"
	defaultPort = 7000
	typeA       = 1
	typePTR     = 12
	typeTXT     = 16
	typeSRV     = 33
)

var mdnsGroup = [4]byte{224, 0, 0, 251}

type question struct {
	name  string
	qtype uint16
}

func buildQuery(id uint16, qs []question) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	for _, v := range []uint16{0, uint16(len(qs)), 0, 0, 0} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	for _, q := range qs {
		for _, l := range strings.Split(q.name, ".") {
			if len(l) > 63 {
				l = l[:63]
			}
			b = append(append(b, byte(len(l))), l...)
		}
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, q.qtype)
		b = binary.BigEndian.AppendUint16(b, 1)
	}
	return b
}

// clean removes control characters, so a device name can't send codes to the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) && r != '\u00a0' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

func readLabels(b []byte, pos int) (labels []string, next int) {
	next = -1
	for hops := 0; ; {
		n := int(b[pos])
		switch {
		case n&0xC0 == 0xC0:
			if hops++; hops > 32 {
				panic("compression loop")
			}
			if next < 0 {
				next = pos + 2
			}
			pos = (n&0x3F)<<8 | int(b[pos+1])
		case n == 0:
			if next < 0 {
				next = pos + 1
			}
			return labels, next
		default:
			labels = append(labels, string(b[pos+1:pos+1+n]))
			pos += 1 + n
		}
	}
}

type srvRec struct {
	port int
	host string
}

// records collects mDNS answers and turns them into devices.
type records struct {
	names map[string]string
	srv   map[string]srvRec
	txt   map[string]map[string]string
	addr  map[string][]string
}

func newRecords() *records {
	return &records{map[string]string{}, map[string]srvRec{}, map[string]map[string]string{}, map[string][]string{}}
}

// add parses one packet. Malformed packets are ignored.
func (r *records) add(b []byte) {
	defer func() { _ = recover() }()
	if len(b) < 12 || b[2]&0x80 == 0 {
		return
	}
	u16 := func(i int) int { return int(binary.BigEndian.Uint16(b[i:])) }
	pos := 12
	for i := 0; i < u16(4); i++ {
		_, pos = readLabels(b, pos)
		pos += 4
	}
	const suffix = "." + service
	for i := 0; i < u16(6)+u16(8)+u16(10); i++ {
		var labels []string
		labels, pos = readLabels(b, pos)
		rtype, ttl, size := u16(pos), binary.BigEndian.Uint32(b[pos+4:]), u16(pos+8)
		pos += 10
		data := b[pos : pos+size]
		key := strings.ToLower(strings.Join(labels, "."))
		switch {
		case rtype == typePTR && key == service:
			target, _ := readLabels(b, pos)
			full := strings.ToLower(strings.Join(target, "."))
			if len(target) > 3 && strings.HasSuffix(full, suffix) {
				if ttl == 0 {
					delete(r.names, full) // goodbye packet
				} else {
					r.names[full] = clean(strings.Join(target[:len(target)-3], "."))
				}
			}
		case rtype == typeSRV && strings.HasSuffix(key, suffix):
			host, _ := readLabels(b, pos+6)
			r.srv[key] = srvRec{int(binary.BigEndian.Uint16(data[4:])), strings.Join(host, ".")}
		case rtype == typeTXT && strings.HasSuffix(key, suffix):
			kv := map[string]string{}
			for j := 0; j < len(data); j += 1 + int(data[j]) {
				k, v, _ := strings.Cut(string(data[j+1:j+1+int(data[j])]), "=")
				kv[strings.ToLower(k)] = clean(v)
			}
			r.txt[key] = kv
		case rtype == typeA && size == 4:
			r.addr[key] = append(r.addr[key], net.IP(data).String())
		}
		pos += size
	}
}

func (r *records) missingHosts() (out []question) {
	for k := range r.names {
		if s, ok := r.srv[k]; ok && s.host != "" && r.addr[strings.ToLower(s.host)] == nil {
			out = append(out, question{s.host, typeA})
		}
	}
	return out
}

func (r *records) devices(n Net, askedIP string) (out []Device) {
	for k, name := range r.names {
		s, ok := r.srv[k]
		if !ok || s.port == 0 {
			s.port = defaultPort
		}
		ip := askedIP
		if ip == "" {
			for _, a := range r.addr[strings.ToLower(s.host)] {
				if ip == "" || n.subnet().Contains(netip.MustParseAddr(a)) {
					ip = a
				}
			}
		}
		if ip == n.IP {
			continue // this computer
		}
		out = append(out, Device{Name: name, IP: ip, Port: s.port,
			ID: strings.ToLower(r.txt[k]["deviceid"]), Model: r.txt[k]["model"]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// discover sends live multicast queries. It bypasses the system's mDNS cache, which
// can list devices that no longer answer.
func discover(n Net, d time.Duration) ([]Device, error) {
	addr, err := netip.ParseAddr(n.IP)
	if err != nil {
		return nil, err
	}
	me := addr.As4()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			e = errors.Join(
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1),
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1),
				syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP,
					&syscall.IPMreq{Multiaddr: mdnsGroup, Interface: me}),
				syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, me),
				syscall.SetsockoptByte(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255))
		}); err != nil {
			return err
		}
		return e
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil { // port taken: replies then come back by unicast
		if pc, err = lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0"); err != nil {
			return nil, err
		}
	}
	defer pc.Close()
	rec, buf, start := newRecords(), make([]byte, 9000), time.Now()
	dst := &net.UDPAddr{IP: net.IP(mdnsGroup[:]), Port: 5353}
	sends := []time.Duration{0, 1200 * time.Millisecond, 2800 * time.Millisecond}
	for time.Since(start) < d {
		if len(sends) > 0 && time.Since(start) >= sends[0] {
			sends = sends[1:]
			q := append([]question{{service, typePTR}}, rec.missingHosts()...)
			if _, err := pc.WriteTo(buildQuery(0, q), dst); err != nil {
				return nil, err
			}
		}
		until := start.Add(d)
		if len(sends) > 0 && sends[0] < d {
			until = start.Add(sends[0])
		}
		_ = pc.SetReadDeadline(until)
		if k, _, err := pc.ReadFrom(buf); err == nil {
			rec.add(buf[:k])
		}
	}
	return rec.devices(n, ""), nil
}

// askDirectly sends the AirPlay query straight to one device, avoiding multicast.
func askDirectly(ip string) *records {
	c, err := net.Dial("udp4", net.JoinHostPort(ip, "5353"))
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write(buildQuery(0x4150, []question{{service, typePTR}})); err != nil {
		return nil
	}
	buf := make([]byte, 9000)
	k, err := c.Read(buf)
	if err != nil {
		return nil
	}
	rec := newRecords()
	if rec.add(buf[:k]); len(rec.names) == 0 {
		return nil
	}
	return rec
}

// scan tries the AirPlay port on every local address. It finds devices whose
// multicast is being lost. Skipped on networks larger than /22.
func scan(n Net) (out []Device) {
	sub := n.subnet()
	if sub.Bits() < 22 {
		return nil
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 96)
	for a := sub.Masked().Addr().Next(); sub.Contains(a.Next()); a = a.Next() {
		ip := a.String()
		if ip == n.IP {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, "7000"), 1500*time.Millisecond)
			if err != nil {
				return
			}
			alive := serviceReplies(c)
			c.Close()
			found := Device{IP: ip, Port: defaultPort}
			if rec := askDirectly(ip); rec != nil {
				if ds := rec.devices(n, ip); len(ds) > 0 {
					found = ds[0]
				}
			} else if !alive {
				return // some other program uses this port
			}
			mu.Lock()
			out = append(out, found)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}
