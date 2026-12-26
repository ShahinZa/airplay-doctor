package main

import (
	"encoding/binary"
	"math/rand"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func name(s string) (b []byte) {
	for _, l := range strings.Split(s, ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

func rr(n []byte, t uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(append([]byte{}, n...), t)
	b = append(b, 0, 1, 0, 0, 0, 120)
	return append(binary.BigEndian.AppendUint16(b, uint16(len(data))), data...)
}

func answer(ip, dev, model string) []byte {
	last := ip[strings.LastIndex(ip, ".")+1:]
	host := name("h" + last + ".local")
	inst := append(append([]byte{byte(len(dev))}, dev...), 0xc0, 12)
	id, mo := "deviceid=AA:"+last, "model="+model
	txt := append(append([]byte{byte(len(id))}, id...), append([]byte{byte(len(mo))}, mo...)...)
	b := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 3}
	b = append(b, rr(name(service), typePTR, inst)...)
	b = append(b, rr(inst, typeSRV, append([]byte{0, 0, 0, 0, 0x1b, 0x58}, host...))...)
	b = append(b, rr(inst, typeTXT, txt)...)
	return append(b, rr(host, typeA, net.ParseIP(ip).To4())...)
}

// fake runs a simulated AirPlay device on a loopback address.
func fake(t *testing.T, ip, dev, model string, multicast bool) (stop func()) {
	l, err := net.Listen("tcp4", ip+":7000")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 200)
			c.Read(b)
			c.Write([]byte("RTSP/1.0 200 OK\r\n\r\n"))
			c.Close()
		}
	}()
	sock := func(bind [4]byte) int {
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePort, 1)
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 5353, Addr: bind}); err != nil {
			t.Fatal(err)
		}
		return fd
	}
	me := [4]byte(net.ParseIP(ip).To4())
	serve := func(fd int, to syscall.Sockaddr) {
		b := make([]byte, 2000)
		for {
			_, from, err := syscall.Recvfrom(fd, b, 0)
			if err != nil {
				return
			}
			if b[2]&0x80 != 0 {
				continue
			}
			if to != nil {
				from = to
			}
			syscall.Sendto(fd, answer(ip, dev, model), 0, from)
		}
	}
	go serve(sock(me), nil)
	if multicast {
		fd := sock(mdnsGroup)
		syscall.SetsockoptIPMreq(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreq{Multiaddr: mdnsGroup, Interface: me})
		syscall.SetsockoptInet4Addr(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, me)
		go serve(fd, &syscall.SockaddrInet4{Port: 5353, Addr: mdnsGroup})
	}
	return func() { l.Close() }
}

func TestEndToEnd(t *testing.T) {
	t.Setenv("AIRPLAY_DOCTOR_HOME", t.TempDir())
	getNet = func(string) Net { return Net{"lo", "127.0.0.1", 24, "127.0.0.1", ""} }
	ping = func(ip string, _ int) (int, float64) { return 0, 2 }
	arpLookup = func(ip string) string { return "aa:bb:cc:dd:ee:0" + ip[len(ip)-1:] }
	fake(t, "127.0.0.2", "Apple TV 4K", "AppleTV14,1", true)
	stop := fake(t, "127.0.0.3", "Küche \x1b[31mmini", "AudioAccessory5,1", true)
	fake(t, "127.0.0.4", "HomePod", "AudioAccessory6,1", false) // multicast lost
	other, _ := net.Listen("tcp4", "127.0.0.7:7000")            // unrelated program
	go func() {
		for {
			c, err := other.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	if err := addDevice("HomePod 2", "127.0.0.4"); err != nil {
		t.Fatal(err)
	}
	tr, by := tracker{}, func() map[string]Result {
		rep, err := check("", 2*time.Second, true)
		if err != nil {
			t.Fatal(err)
		}
		show(rep)
		m := map[string]Result{}
		for _, r := range rep.Results {
			m[r.Device.Name] = r
		}
		return m
	}
	for range 2 { // names must survive a second run
		m := by()
		if len(m) != 3 || m["Apple TV 4K"].state() != "OK" || m["Küche [31mmini"].state() != "OK" ||
			m["HomePod 2"].state() != "HIDDEN" || !m["HomePod 2"].UnicastMDNS || m["HomePod 2"].Device.Model != "AudioAccessory6,1" {
			t.Fatalf("%+v", m)
		}
	}
	_ = tr
	stop()
	if m := by(); m["Küche [31mmini"].TCP != "refused" {
		t.Fatalf("%+v", m)
	}
	os.WriteFile(dataDir()+"/devices.json", []byte("{bad"), 0o600)
	if _, err := check("", time.Second, false); err == nil {
		t.Fatal("bad file accepted")
	}
}

func TestParsers(t *testing.T) {
	eq := func(got, want any) {
		t.Helper()
		if got != want {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	eq(parseARP("? (192.168.1.20) at (incomplete) on en0 ifscope [ethernet]"), "")
	eq(parseARP("? (1.1.1.1) at 0:7:b5:9:c9:a5 on en0"), "00:07:b5:09:c9:a5")
	gw, i := parseRoute("   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n")
	eq(gw+i, "192.168.1.1en0")
	gw, i = parseRoute("    gateway: link#20\n  interface: utun4\n")
	eq(gw+i, "utun4")
	l, ms := parsePing("5 packets transmitted, 4 packets received, 20.0% packet loss\nround-trip min/avg/max/stddev = 3.1/5.2/9.0/2.1 ms")
	eq(l, 20)
	eq(ms, 5.2)
	gw, i = parseProcRoute("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\n" +
		"eth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\n")
	eq(gw+i, "192.168.1.254eth0")
	arp := "IP address  HW type  Flags  HW address  Mask  Device\n" +
		"192.168.1.20  0x1  0x2  B0:00:00:00:00:01  *  eth0\n192.168.1.2  0x1  0x0  00:00:00:00:00:00  *  eth0\n"
	eq(parseProcARP(arp, "192.168.1.20"), "b0:00:00:00:00:01")
	eq(parseProcARP(arp, "192.168.1.2"), "")
	good := answer("127.0.0.2", "TV", "x")
	for range 200000 { // malformed packets must never crash or hang
		b := append([]byte{}, good...)
		for range 1 + rand.Intn(6) {
			b[rand.Intn(len(b))] = byte(rand.Intn(256))
		}
		newRecords().add(b[:rand.Intn(len(b)+1)])
	}
}

func TestDiagnose(t *testing.T) {
	n := Net{"en0", "192.168.1.50", 24, "192.168.1.1", ""}
	tv := Result{Device: Device{Name: "TV"}, Discovered: true, TCP: "ok", Service: true, ARP: "a"}
	bad := Result{Device: Device{Name: "Pod"}, TCP: "unreachable", Loss: 100}
	for want, rep := range map[string]Report{
		"looks healthy":        {n, []Result{tv}, true, ""},
		"Not reachable on":     {n, []Result{tv, bad}, true, ""},
		"but the router can":   {n, []Result{bad, bad}, true, ""},
		"can't reach the":      {n, []Result{bad}, false, ""},
		"No AirPlay speakers":  {n, nil, true, ""},
		"search was blocked":   {n, nil, true, "no route to host"},
		"isn't on a local net": {},
	} {
		if f := diagnose(rep); len(f) != 1 || !strings.Contains(f[0].Title, want) {
			t.Errorf("want %q, got %+v", want, f)
		}
	}
}

func TestTracker(t *testing.T) {
	tr, now, got := tracker{}, time.Now(), ""
	r := func(tcp string, found bool) Report {
		return Report{Net{IP: "1"}, []Result{{Device: Device{Name: "H"}, TCP: tcp, Discovered: found}}, true, ""}
	}
	for i, rep := range []Report{r("ok", true), r("ok", false), r("ok", true), r("ok", false), r("ok", false), r("ok", true), r("timeout", false), r("ok", true)} {
		for _, e := range tr.update(rep, now.Add(time.Duration(i)*time.Minute)) {
			got += e.From + ">" + e.To + " "
		}
	}
	if got != "OK>HIDDEN HIDDEN>OK OK>DOWN DOWN>OK " || tr["H"].drops != 2 {
		t.Error(got, tr["H"])
	}
}

// A real report from a Mac: the ARP table was unreadable and a laptop was asleep.
func TestRealMacReport(t *testing.T) {
	mk := func(name, model string, found bool, loss int) Result {
		return Result{Device: Device{Name: name, Model: model}, Discovered: found, TCP: "ok", Service: true, Loss: loss}
	}
	rep := Report{Net{"en0", "192.168.1.5", 24, "192.168.1.1", ""}, []Result{
		mk("TV", "AppleTV14,1", true, 0), mk("HomePod 2", "AudioAccessory6,1", true, 0),
		mk("Living room", "AudioAccessory11,1", true, 0), mk("Laptop", "Mac16,1", false, 20)}, true, ""}
	f := diagnose(rep)
	if len(f) != 2 || f[0].Level != "ok" || f[1].Level != "info" || failed(f) {
		t.Fatalf("%+v", f)
	}
	show(rep)
	if out := table(rep); strings.Count(out, "NO") != 1 || !strings.Contains(out, "HomePod mini 2") {
		t.Fatal(out)
	}
	tr := tracker{}
	if e := tr.update(rep, time.Now()); len(e) != 0 || len(tr) != 3 {
		t.Fatal(e, tr)
	}
	rep.Results[1].Discovered = false // one speaker missing: blame it, not the network
	if f = diagnose(rep); !strings.Contains(f[0].Why, "Other devices were found") {
		t.Fatalf("%+v", f)
	}
}
