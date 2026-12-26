package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Net struct {
	Iface   string `json:"iface"`
	IP      string `json:"ip"`
	Prefix  int    `json:"prefix"`
	Gateway string `json:"gateway"`
	VPN     string `json:"vpn"` // tunnel that owns the default route, if any
}

func (n Net) subnet() netip.Prefix {
	a, err := netip.ParseAddr(n.IP)
	if err != nil {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(a, n.Prefix)
}

type Device struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	ID     string `json:"id"`
	Model  string `json:"model"`
	MAC    string `json:"mac"`    // seen on the last good check
	Custom bool   `json:"custom"` // name typed in with "add", so keep it
}

type Result struct {
	Device      Device  `json:"device"`
	Discovered  bool    `json:"discovered"`
	UnicastMDNS bool    `json:"unicast_mdns"`
	TCP         string  `json:"tcp"` // ok, refused, timeout, unreachable, no-ip
	TCPms       float64 `json:"tcp_ms"`
	Service     bool    `json:"service"`
	ARP         string  `json:"arp"`
	Loss        int     `json:"loss"`
	RTTms       float64 `json:"rtt_ms"`
	MACChanged  bool    `json:"mac_changed"`
}

// resolved: a completed connection proves the address lookup worked, even if the
// system's ARP table couldn't be read.
func (r Result) resolved() bool { return r.ARP != "" || r.TCP == "ok" || r.TCP == "refused" }

// isMac: computers sleep and leave home, so their absence isn't a fault.
func (d Device) isMac() bool {
	for _, p := range []string{"Mac", "iMac"} {
		if strings.HasPrefix(d.Model, p) {
			return true
		}
	}
	return false
}

func (r Result) state() string {
	switch {
	case r.TCP != "ok":
		return "DOWN"
	case r.Discovered:
		return "OK"
	}
	return "HIDDEN"
}

type Report struct {
	Net       Net      `json:"network"`
	Results   []Result `json:"devices"`
	GatewayOK bool     `json:"router_ok"`
	MDNSError string   `json:"mdns_error"`
}

// Replaced in tests.
var (
	getNet    = realNet
	ping      = realPing
	arpLookup = realARP
)

func run(limit time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	out, _ := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out)
}

func first(re, s string) string {
	if m := regexp.MustCompile(re).FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func parseRoute(s string) (gw, iface string) {
	return first(`gateway:\s*(\d+\.\d+\.\d+\.\d+)`, s), first(`interface:\s*(\S+)`, s)
}

// parseProcRoute finds the default route with the lowest metric in Linux's /proc/net/route.
func parseProcRoute(s string) (gw, iface string) {
	best := -1
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		metric, _ := strconv.Atoi(f[6])
		if best >= 0 && metric >= best {
			continue
		}
		best, iface, gw = metric, f[0], ""
		// The address is in host byte order, which is little-endian on every Linux we build for.
		if v, err := strconv.ParseUint(f[2], 16, 32); err == nil && v != 0 {
			gw = netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}).String()
		}
	}
	return
}

// parseProcARP looks up one address in Linux's /proc/net/arp.
func parseProcARP(s, ip string) string {
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) >= 4 && f[0] == ip && f[3] != "00:00:00:00:00:00" {
			return strings.ToLower(f[3])
		}
	}
	return ""
}

var (
	tunnel = regexp.MustCompile(`^(utun|ppp|ipsec|tun|tap|wg|tailscale)`)
	lan    = regexp.MustCompile(`^(en|eth|wl)`)
)

func realNet(want string) Net {
	var gw, def string
	if runtime.GOOS == "darwin" {
		gw, def = parseRoute(run(8*time.Second, "route", "-n", "get", "default"))
	} else {
		b, _ := os.ReadFile("/proc/net/route")
		gw, def = parseProcRoute(string(b))
	}
	n := Net{Prefix: 24}
	if tunnel.MatchString(def) {
		n.VPN = def
	}
	addrs, order := map[string]netip.Prefix{}, []string{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() && !addrs[i.Name].IsValid() {
				addrs[i.Name] = p
				order = append(order, i.Name)
			}
		}
	}
	sort.Strings(order)
	switch {
	case want != "":
		n.Iface = want
	case n.VPN == "" && addrs[def].IsValid():
		n.Iface = def
	default:
		for _, name := range order {
			if lan.MatchString(name) {
				n.Iface = name
				break
			}
		}
	}
	if p := addrs[n.Iface]; p.IsValid() {
		n.IP, n.Prefix = p.Addr().String(), p.Bits()
	}
	if n.Iface != def && n.Iface != "" && runtime.GOOS == "darwin" {
		gw, _ = parseRoute(run(8*time.Second, "route", "-n", "get", "-ifscope", n.Iface, "default"))
	}
	n.Gateway = gw
	return n
}

// parseARP pads octets, because macOS prints 00:07 as 0:7.
func parseARP(s string) string {
	m := first(`at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})`, s)
	if m == "" {
		return ""
	}
	p := strings.Split(strings.ToLower(m), ":")
	for i := range p {
		if len(p[i]) == 1 {
			p[i] = "0" + p[i]
		}
	}
	return strings.Join(p, ":")
}

func realARP(ip string) string {
	if runtime.GOOS == "darwin" {
		return parseARP(run(5*time.Second, "/usr/sbin/arp", "-n", ip))
	}
	b, _ := os.ReadFile("/proc/net/arp")
	return parseProcARP(string(b), ip)
}

func parsePing(s string) (loss int, ms float64) {
	loss = 100
	if f, err := strconv.ParseFloat(first(`([\d.]+)% packet loss`, s), 64); err == nil {
		loss = int(f + 0.5)
	}
	ms, _ = strconv.ParseFloat(first(`= [\d.]+/([\d.]+)/`, s), 64)
	return
}

func realPing(ip string, count int) (int, float64) {
	return parsePing(run(15*time.Second, "ping", "-n", "-c", strconv.Itoa(count), "-i", "0.2", ip))
}

func tryConnect(ip string, port int) (status string, ms float64, svc bool) {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		t := time.Now()
		c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)), 3*time.Second)
		if err == nil {
			ms = float64(time.Since(t).Microseconds()) / 1000
			svc = serviceReplies(c)
			c.Close()
			return "ok", ms, svc
		}
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			status = "refused"
		case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EHOSTDOWN), errors.Is(err, syscall.ENETUNREACH):
			status = "unreachable"
		default:
			status = "timeout"
		}
	}
	return
}

// serviceReplies: any status line proves that AirPlay itself is alive, not just the port.
func serviceReplies(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("GET /info RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: airplay-doctor\r\n\r\n")); err != nil {
		return false
	}
	b := make([]byte, 16)
	n, _ := c.Read(b)
	return bytes.HasPrefix(b[:n], []byte("RTSP/")) || bytes.HasPrefix(b[:n], []byte("HTTP/"))
}

type seen struct {
	d  Device
	ok bool // answered the multicast search
}

func testDevice(s seen) Result {
	r := Result{Device: s.d, Discovered: s.ok, TCP: "no-ip", Loss: 100}
	d := s.d
	if d.IP == "" {
		return r
	}
	r.TCP, r.TCPms, r.Service = tryConnect(d.IP, d.Port)
	r.ARP = arpLookup(d.IP)
	r.Loss, r.RTTms = ping(d.IP, 5)
	r.MACChanged = d.MAC != "" && r.ARP != "" && d.MAC != r.ARP
	if !s.ok && r.TCP == "ok" {
		r.UnicastMDNS = askDirectly(d.IP) != nil
	}
	return r
}

// ---- remembered devices

func dataDir() string {
	if d := os.Getenv("AIRPLAY_DOCTOR_HOME"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".airplay-doctor")
}

func loadDevices() ([]Device, error) {
	path := filepath.Join(dataDir(), "devices.json")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var ds []Device
	if err == nil {
		err = json.Unmarshal(b, &ds)
	}
	if err != nil {
		return nil, fmt.Errorf("can't read %s: %w\nFix or delete that file, then try again", path, err)
	}
	for i := range ds {
		if ds[i].Port == 0 {
			ds[i].Port = defaultPort
		}
	}
	return ds, nil
}

func saveDevices(ds []Device) error {
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	if ds == nil {
		ds = []Device{}
	}
	b, _ := json.MarshalIndent(ds, "", "  ")
	path := filepath.Join(dataDir(), "devices.json")
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// merge combines remembered and found devices. It matches by AirPlay ID, then by IP,
// then by name. The last two apply only when one side has no ID.
func merge(known, found []Device) (out []seen) {
	used := make([]bool, len(known))
	for _, f := range found {
		match := -1
		for _, same := range []func(k Device) bool{
			func(k Device) bool { return k.ID != "" && k.ID == f.ID },
			func(k Device) bool { return (k.ID == "" || f.ID == "") && f.IP != "" && k.IP == f.IP },
			func(k Device) bool { return (k.ID == "" || f.ID == "") && f.Name != "" && k.Name == f.Name },
		} {
			for i, k := range known {
				if match < 0 && !used[i] && same(k) {
					match = i
				}
			}
		}
		if match >= 0 {
			k := known[match]
			used[match] = true
			f.Name = or(f.Name, k.Name)
			if k.Custom {
				f.Name, f.Custom = k.Name, true
			}
			f.IP, f.ID, f.Model = or(f.IP, k.IP), or(f.ID, k.ID), or(f.Model, k.Model)
			if f.IP == k.IP {
				f.MAC = k.MAC
			}
		}
		out = append(out, seen{f, true})
	}
	for i, k := range known {
		if !used[i] {
			out = append(out, seen{k, false})
		}
	}
	return out
}

// addScanned adds devices that only the direct search found.
func addScanned(pairs []seen, scanned []Device) (out []seen) {
	ips, ids := map[string]bool{}, map[string]bool{"": false}
	var missing, extra []Device
	for _, p := range pairs {
		if p.ok {
			out = append(out, p)
			ips[p.d.IP] = true
			if p.d.ID != "" {
				ids[p.d.ID] = true
			}
		} else {
			missing = append(missing, p.d)
		}
	}
	for _, d := range scanned {
		if !ips[d.IP] && !ids[d.ID] {
			extra = append(extra, d)
		}
	}
	for _, p := range merge(missing, extra) {
		p.d.Name = or(p.d.Name, "AirPlay at "+p.d.IP)
		out = append(out, seen{p.d, false})
	}
	return out
}

func check(iface string, search time.Duration, full bool) (Report, error) {
	rep := Report{Net: getNet(iface)}
	known, err := loadDevices()
	if err != nil || rep.Net.IP == "" {
		return rep, err
	}
	var wg sync.WaitGroup
	var scanned []Device
	gwLoss := 100
	if rep.Net.Gateway != "" {
		wg.Go(func() { gwLoss, _ = ping(rep.Net.Gateway, 3) })
	}
	if full {
		wg.Go(func() { scanned = scan(rep.Net) })
	}
	found, derr := discover(rep.Net, search)
	if derr != nil {
		rep.MDNSError = derr.Error()
	}
	wg.Wait()
	pairs := addScanned(merge(known, found), scanned)
	rep.Results = make([]Result, len(pairs))
	for i, p := range pairs {
		wg.Go(func() { rep.Results[i] = testDevice(p) })
	}
	wg.Wait()
	rep.GatewayOK = gwLoss < 100
	var save []Device
	for i := range rep.Results {
		r := &rep.Results[i]
		if r.TCP == "ok" {
			rep.GatewayOK = true // any reachable device proves this computer is online
			if r.ARP != "" && !r.MACChanged {
				r.Device.MAC = r.ARP
			}
		}
		save = append(save, r.Device)
	}
	sort.SliceStable(rep.Results, func(i, j int) bool {
		return strings.ToLower(rep.Results[i].Device.Name) < strings.ToLower(rep.Results[j].Device.Name)
	})
	return rep, saveDevices(save)
}
