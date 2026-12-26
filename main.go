// AirPlay Doctor finds out why a HomePod, Apple TV or other AirPlay device can't be reached.
// It only sends lookups, pings and connection tests. It never changes a device or a network.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const version = "1.0.2"

const usage = `AirPlay Doctor ` + version + `
Finds out why a HomePod, Apple TV or other AirPlay device can't be reached.

  airplay-doctor                    open the menu
  airplay-doctor check [--json]     check everything once
  airplay-doctor watch              keep checking and log every drop
  airplay-doctor list               show remembered devices
  airplay-doctor add "Name" IP      remember a device by hand
  airplay-doctor forget "Name"      stop expecting a device

Options for check and watch:
  --interface en0    network interface to use
  --search 5s        how long to search for devices
  --interval 60s     time between checks (watch only)
`

const guide = `
How to read the table

  FOUND     The device answered the normal AirPlay search.
            NO means its announcements are being lost.
  ADDRESS   Your computer could look up the device on the local network.
  AIRPLAY   The AirPlay service on the device answered.
  PING      Delay, or how many test packets were lost.

Run a check while everything works, so the app learns your devices.
It can then tell you when one goes missing.
`

var models = map[string]string{
	"AudioAccessory1,1":  "HomePod (1st gen)",
	"AudioAccessory1,2":  "HomePod (1st gen)",
	"AudioAccessory5,1":  "HomePod mini",
	"AudioAccessory6,1":  "HomePod (2nd gen)",
	"AudioAccessory11,1": "HomePod mini 2",
}

func modelName(d Device) string {
	if m, ok := models[d.Model]; ok {
		return m
	}
	if strings.HasPrefix(d.Model, "AppleTV") {
		return "Apple TV"
	}
	if strings.HasPrefix(d.Model, "AudioAccessory") {
		return "HomePod"
	}
	if d.isMac() {
		return "Mac"
	}
	return or(d.Model, "-")
}

func isTTY(f *os.File) bool {
	i, err := f.Stat()
	return err == nil && i.Mode()&os.ModeCharDevice != 0
}

var color = isTTY(os.Stdout) && os.Getenv("NO_COLOR") == ""

func paint(s, style string) string {
	code := map[string]string{"ok": "32", "warn": "33", "fail": "31", "dim": "2", "bold": "1"}[style]
	if !color || code == "" {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func cell(s string, w int, style string) string {
	if r := []rune(s); len(r) > w {
		s = string(r[:w-1]) + "…"
	}
	return paint(s+strings.Repeat(" ", w-utf8.RuneCountInString(s)), style) + " "
}

func table(rep Report) string {
	var b strings.Builder
	for _, h := range []struct {
		s string
		w int
	}{{"DEVICE", 22}, {"MODEL", 17}, {"IP", 15}, {"FOUND", 5}, {"ADDRESS", 7}, {"AIRPLAY", 11}, {"PING", 9}} {
		b.WriteString(cell(h.s, h.w, "bold"))
	}
	yes := func(ok bool, w int) string {
		if ok {
			return cell("yes", w, "ok")
		}
		return cell("NO", w, "fail")
	}
	for _, r := range rep.Results {
		b.WriteString("\n" + cell(r.Device.Name, 22, "") + cell(modelName(r.Device), 17, "dim") +
			cell(or(r.Device.IP, "-"), 15, "") + yes(r.Discovered, 5) + yes(r.resolved(), 7))
		switch {
		case r.TCP != "ok":
			b.WriteString(cell(r.TCP, 11, "fail"))
		case r.Service:
			b.WriteString(cell(fmt.Sprintf("ok %.0f ms", r.TCPms), 11, "ok"))
		default:
			b.WriteString(cell("no reply", 11, "warn"))
		}
		switch r.Loss {
		case 0:
			b.WriteString(cell(fmt.Sprintf("%.0f ms", r.RTTms), 9, "ok"))
		case 100:
			b.WriteString(cell("none", 9, "warn"))
		default:
			b.WriteString(cell(fmt.Sprintf("%d%% lost", r.Loss), 9, "warn"))
		}
	}
	return b.String()
}

func show(rep Report) {
	if n := rep.Net; n.IP != "" {
		state := "ok"
		if !rep.GatewayOK {
			state = "NOT ANSWERING"
		}
		fmt.Printf("This computer: %s on %s, router %s %s\n\n", n.IP, n.Iface, or(n.Gateway, "?"), state)
	}
	if len(rep.Results) > 0 {
		fmt.Println(table(rep) + "\n")
	}
	for _, f := range diagnose(rep) {
		mark := map[string]string{"ok": "✓", "warn": "!", "fail": "✗", "info": "i"}[f.Level]
		fmt.Printf("%s\n  %s\n", paint(mark+" "+f.Title, f.Level), f.Why)
		for i, s := range f.Steps {
			fmt.Printf("    %d. %s\n", i+1, s)
		}
		fmt.Println()
	}
}

type options struct {
	iface            string
	search, interval time.Duration
	json             bool
}

var defaults = options{search: 5 * time.Second, interval: time.Minute}

func runCheck(o options) (int, error) {
	if !o.json {
		fmt.Print("Checking your AirPlay devices. This takes about 10 seconds...\n\n")
	}
	rep, err := check(o.iface, o.search, true)
	if err != nil {
		return 2, err
	}
	fs := diagnose(rep)
	if o.json {
		b, _ := json.MarshalIndent(struct {
			Time string `json:"time"`
			Report
			Findings []Finding `json:"findings"`
		}{time.Now().Format(time.RFC3339), rep, fs}, "", "  ")
		fmt.Println(string(b))
	} else {
		show(rep)
	}
	if failed(fs) {
		return 1, nil
	}
	return 0, nil
}

// ---- watch

type event struct {
	Time       string `json:"time"`
	Device     string `json:"device"`
	IP         string `json:"ip"`
	From       string `json:"from"`
	To         string `json:"to"`
	AfterS     int    `json:"after_s"`
	ARP        string `json:"arp"`
	TCP        string `json:"tcp"`
	Discovered bool   `json:"discovered"`
}

type track struct {
	name, state               string
	since                     time.Time
	hidden, checks, ok, drops int
}

type tracker map[string]*track

// update turns repeated checks into drop and recovery events.
func (t tracker) update(rep Report, now time.Time) (out []event) {
	if rep.Net.IP == "" || !rep.GatewayOK {
		return nil // this computer is offline; don't blame the devices
	}
	for _, r := range rep.Results {
		if r.Device.isMac() {
			continue
		}
		key := or(r.Device.ID, r.Device.Name)
		if t[key] == nil {
			t[key] = &track{}
		}
		d, state := t[key], r.state()
		d.name = r.Device.Name
		// One missed search reply is common, so wait for a second one in a row.
		if state == "HIDDEN" {
			if d.hidden++; d.hidden == 1 && (d.state == "OK" || d.state == "") {
				state = "OK"
			}
		} else {
			d.hidden = 0
		}
		d.checks++
		if state == "OK" {
			d.ok++
		}
		if state == d.state {
			continue
		}
		if d.state != "" || state != "OK" {
			e := event{now.Format(time.RFC3339), d.name, r.Device.IP, or(d.state, "START"), state, 0, r.ARP, r.TCP, r.Discovered}
			if d.state != "" {
				e.AfterS = int(now.Sub(d.since).Seconds())
			}
			out = append(out, e)
			if state != "OK" && (d.state == "" || d.state == "OK") {
				d.drops++
			}
		}
		d.state, d.since = state, now
	}
	return out
}

func human(s int) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm", s/60)
	}
	return fmt.Sprintf("%dh %dm", s/3600, s%3600/60)
}

func watch(o options) (int, error) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	live, t := isTTY(os.Stdout), tracker{}
	log := filepath.Join(dataDir(), "events.jsonl")
	var recent []string
	if live {
		fmt.Println("Starting. The first check takes about 10 seconds...")
	}
	type answer struct {
		rep Report
		err error
	}
	for round := 0; ; round++ {
		began, done := time.Now(), make(chan answer, 1)
		go func() {
			rep, err := check(o.iface, o.search, round == 0)
			done <- answer{rep, err}
		}()
		var a answer
		select {
		case <-stop:
			return summary(t), nil
		case a = <-done:
		}
		if a.err != nil {
			return 2, a.err
		}
		now := time.Now()
		for _, e := range t.update(a.rep, now) {
			line := fmt.Sprintf("%s  %s: %s -> %s", now.Format("Mon 15:04:05"), e.Device, e.From, e.To)
			if e.AfterS > 0 {
				line += " after " + human(e.AfterS)
			}
			if err := appendLine(log, e); err != nil {
				return 2, err
			}
			if !live {
				fmt.Println(line)
			}
			style := "fail"
			if e.To == "OK" {
				style = "ok"
			}
			recent = append(recent, paint(line, style))
		}
		if live {
			fmt.Printf("\033[2J\033[H%s  last check %s, every %s, Ctrl+C to stop\n\n",
				paint("AirPlay Doctor", "bold"), now.Format("15:04:05"), human(int(o.interval.Seconds())))
			switch {
			case a.rep.Net.IP == "" || !a.rep.GatewayOK:
				fmt.Println(paint("This computer is offline, so device checks are paused.", "warn"))
			case len(a.rep.Results) == 0:
				fmt.Println("No AirPlay devices found.")
			default:
				fmt.Println(table(a.rep))
			}
			fmt.Println("\n" + paint("Drops and recoveries", "bold"))
			if len(recent) == 0 {
				fmt.Println(paint("none so far", "dim"))
			}
			for _, l := range recent[max(0, len(recent)-12):] {
				fmt.Println(l)
			}
			fmt.Println(paint("\nLog: "+log, "dim"))
		}
		select {
		case <-stop:
			return summary(t), nil
		case <-time.After(max(time.Second, o.interval-time.Since(began))):
		}
	}
}

func appendLine(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(v)
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

func summary(t tracker) int {
	fmt.Println("\n\n" + paint("Summary", "bold"))
	var lines []string
	for _, d := range t {
		lines = append(lines, fmt.Sprintf("  %s: ok in %d of %d checks, drops: %d", d.name, d.ok, d.checks, d.drops))
	}
	slices.Sort(lines)
	fmt.Println(strings.Join(lines, "\n"))
	return 0
}

// ---- device list

func addDevice(name, ip string) error {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return fmt.Errorf("%q isn't an IP address like 192.168.1.20", ip)
	}
	if name = clean(strings.TrimSpace(name)); name == "" {
		return errors.New("the device needs a name")
	}
	ds, err := loadDevices()
	if err != nil {
		return err
	}
	ds = slices.DeleteFunc(ds, func(d Device) bool { return d.Name == name || d.IP == ip })
	if err = saveDevices(append(ds, Device{Name: name, IP: ip, Port: defaultPort, Custom: true})); err == nil {
		fmt.Printf("Added %s at %s.\n", name, ip)
	}
	return err
}

func forgetDevice(name string) error {
	ds, err := loadDevices()
	if err != nil {
		return err
	}
	n := len(ds)
	ds = slices.DeleteFunc(ds, func(d Device) bool { return strings.EqualFold(d.Name, name) })
	if len(ds) == n {
		return fmt.Errorf("no remembered device is called %q", name)
	}
	if err = saveDevices(ds); err == nil {
		fmt.Printf("Forgot %s.\n", name)
	}
	return err
}

func listDevices() error {
	ds, err := loadDevices()
	if err != nil {
		return err
	}
	if len(ds) == 0 {
		fmt.Println("No devices remembered yet. Run a check first.")
	}
	for _, d := range ds {
		fmt.Println("  " + cell(d.Name, 24, "") + cell(modelName(d), 18, "dim") + or(d.IP, "-"))
	}
	return nil
}

// ---- menu

func menu() (int, error) {
	in := bufio.NewReader(os.Stdin)
	eof := false
	ask := func(q string) string {
		fmt.Print(q)
		s, err := in.ReadString('\n')
		eof = err != nil
		return strings.TrimSpace(s)
	}
	for !eof {
		fmt.Printf("\n%s %s\nFinds out why AirPlay devices can't be reached.\n\n", paint("AirPlay Doctor", "bold"), paint(version, "dim"))
		fmt.Print("  1  Check my devices\n  2  Watch for drops (Ctrl+C to stop)\n  3  Show remembered devices\n" +
			"  4  Add a device by IP\n  5  Forget a device\n  6  How to read the results\n  q  Quit\n\n")
		var err error
		choice := strings.ToLower(ask("Choose: "))
		fmt.Println()
		switch choice {
		case "1":
			_, err = runCheck(defaults)
		case "2":
			_, err = watch(defaults)
		case "3":
			err = listDevices()
		case "4":
			name := ask("Name: ")
			err = addDevice(name, ask("IP address: "))
		case "5":
			if err = listDevices(); err == nil {
				if name := ask("Name to forget (Enter to cancel): "); name != "" {
					err = forgetDevice(name)
				}
			}
		case "6":
			fmt.Print(guide)
		case "q", "quit", "exit":
			return 0, nil
		default:
			if !eof {
				fmt.Println("Type a number from 1 to 6, or q.")
			}
			continue
		}
		if err != nil {
			fmt.Println(paint("Problem: "+err.Error(), "fail"))
		}
		if !eof {
			ask(paint("\nPress Enter for the menu ", "dim"))
		}
	}
	fmt.Println()
	return 0, nil
}

func dispatch(args []string) (int, error) {
	if len(args) == 0 {
		if isTTY(os.Stdin) && isTTY(os.Stdout) {
			return menu()
		}
		return runCheck(defaults)
	}
	cmd, rest := args[0], args[1:]
	need := func(n int, how string) error {
		if len(rest) != n {
			return errors.New("usage: airplay-doctor " + how)
		}
		return nil
	}
	var err error
	switch cmd {
	case "check", "watch":
		o := defaults
		fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fl.StringVar(&o.iface, "interface", "", "network interface, such as en0")
		fl.DurationVar(&o.search, "search", o.search, "how long to search for devices")
		if cmd == "check" {
			fl.BoolVar(&o.json, "json", false, "print JSON")
		} else {
			fl.DurationVar(&o.interval, "interval", o.interval, "time between checks")
		}
		if err := fl.Parse(rest); errors.Is(err, flag.ErrHelp) {
			return 0, nil
		} else if err != nil {
			return 2, nil // flag already printed the problem
		}
		if cmd == "check" {
			return runCheck(o)
		}
		return watch(o)
	case "list":
		err = listDevices()
	case "add":
		if err = need(2, `add "Name" 192.168.1.20`); err == nil {
			err = addDevice(rest[0], rest[1])
		}
	case "forget":
		if err = need(1, `forget "Name"`); err == nil {
			err = forgetDevice(rest[0])
		}
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q. Try: airplay-doctor help", cmd)
	}
	if err != nil {
		return 2, err
	}
	return 0, nil
}

func main() {
	code, err := dispatch(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "airplay-doctor: "+err.Error())
	}
	os.Exit(code)
}
