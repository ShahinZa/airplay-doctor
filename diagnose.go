package main

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
)

type Finding struct {
	Level string   `json:"level"` // ok, warn, fail
	Title string   `json:"title"`
	Why   string   `json:"why"`
	Steps []string `json:"steps"`
}

// Setting names are UniFi's. Other routers have similar settings under other names.
var (
	isolationFix = []string{
		"In your router's Wi-Fi settings, turn off Client Device Isolation (also called AP isolation).",
		"UniFi only: check that Device Isolation (ACL) isn't on for this network (Settings > Networks).",
	}
	multicastFix = []string{
		"Turn on Multicast to Unicast for this Wi-Fi network (leave it off if you use Sonos).",
		"Turn off Multicast Suppression or multicast filtering.",
		"If nothing changes, flip IGMP Snooping from its current setting and check again.",
	}
	rekeyFix = []string{
		"Turn off Group Rekey Interval and turn on Proxy ARP, if your router has them.",
		"Restart the access point or router the device connects to, then check again.",
		"If it still fails, try WPA2/WPA3 security instead of WPA3 only.",
		"Last resort: reset the device.",
	}
)

func pick(rs []Result, f func(Result) bool) (out []Result) {
	for _, r := range rs {
		if f(r) {
			out = append(out, r)
		}
	}
	return
}

func names(rs []Result) string {
	var s []string
	for _, r := range rs {
		s = append(s, r.Device.Name)
	}
	return strings.Join(s, ", ")
}

func diagnose(rep Report) (out []Finding) {
	add := func(level, title, why string, steps ...[]string) {
		out = append(out, Finding{level, title, why, slices.Concat(steps...)})
	}
	one := func(s ...string) []string { return s }
	permission := "Allow your terminal app in System Settings > Privacy & Security > Local Network, then reopen it."
	if runtime.GOOS != "darwin" {
		permission = "Check that this computer's firewall allows mDNS (UDP port 5353)."
	}
	rs := rep.Results
	if rep.Net.IP == "" {
		add("fail", "This computer isn't on a local network", "No active network connection was found.",
			one("Join the same Wi-Fi as your AirPlay devices, then check again."))
		return
	}
	if rep.Net.VPN != "" {
		add("warn", "A VPN is active ("+rep.Net.VPN+")", "VPNs often block local devices, so these results may be misleading.",
			one("Turn the VPN off and check again."))
	}
	if rep.MDNSError != "" {
		add("fail", "The device search was blocked on this computer", "The system refused it: "+rep.MDNSError, one(permission))
	}
	// Macs are reported on their own line and never drive the network advice.
	macs := pick(rs, func(r Result) bool { return r.Device.isMac() && r.state() != "OK" })
	rs = pick(rs, func(r Result) bool { return !r.Device.isMac() })
	if len(macs) > 0 {
		defer func() {
			out = append(out, Finding{"info", "Not fully available: " + names(macs),
				"This is a computer. It may be asleep, away, or have AirPlay Receiver turned off, so it isn't counted as a fault.", nil})
		}()
	}
	if len(rs) == 0 {
		if rep.MDNSError == "" {
			add("fail", "No AirPlay speakers or TVs found", "Nothing answered, and none are remembered yet.",
				one("Check that this computer is on the same Wi-Fi as your devices.", permission), isolationFix, multicastFix)
		}
		return
	}
	found := pick(rs, func(r Result) bool { return r.Discovered })
	up := pick(rs, func(r Result) bool { return r.TCP == "ok" })
	down := pick(rs, func(r Result) bool { return r.TCP == "timeout" || r.TCP == "unreachable" })
	if len(down) > 0 && len(up) == 0 && !rep.GatewayOK {
		add("fail", "This computer can't reach the network", "Neither the router nor any AirPlay device answered.",
			one("Check this computer's Wi-Fi connection first."))
		return
	}
	if len(down) > 1 && len(up) == 0 {
		add("fail", "No AirPlay device can be reached, but the router can", "Something is blocking traffic between local devices.",
			isolationFix, one("Restart the access points or router, wait 5 minutes, then check again.", permission))
	} else {
		silent := pick(down, func(r Result) bool { return r.ARP == "" })
		mute := pick(down, func(r Result) bool { return r.ARP != "" })
		if len(silent) > 0 {
			steps := one("Check in your router that it's online and that its IP is the one shown here.")
			if len(silent) > 1 {
				steps = append(steps, isolationFix...)
			}
			add("fail", "Not reachable on the local network: "+names(silent),
				"No reply to \"who has this IP?\". The device is off, has a new IP, or isn't receiving Wi-Fi broadcasts. If Siri still works on it, it's the last one.",
				steps, rekeyFix)
		}
		if len(mute) > 0 {
			add("fail", "Has an address but doesn't answer: "+names(mute),
				"The address may come from a cache or Proxy ARP, so this doesn't prove the device is online.",
				one("Check in your router that it's online."), rekeyFix)
		}
	}
	if x := pick(rs, func(r Result) bool { return r.TCP == "refused" }); len(x) > 0 {
		add("fail", "Online, but AirPlay isn't running: "+names(x), "The device refused the AirPlay connection.",
			one("Restart the device; reset it if this keeps happening.", "Confirm this IP really belongs to that device."))
	}
	if x := pick(rs, func(r Result) bool { return r.TCP == "no-ip" }); len(x) > 0 {
		add("warn", "Found, but without an IP address: "+names(x), "Its announcement arrived incomplete.", one("Check again."))
	}
	if x := pick(rs, func(r Result) bool { return r.MACChanged }); len(x) > 0 {
		add("warn", "Different hardware is using the saved IP: "+names(x),
			"Either two devices share one IP, or the router gave the address to another device.",
			one("Compare the device's IP and MAC address in your router.", "Give it a fixed IP there."))
	}
	if x := pick(up, func(r Result) bool { return !r.Discovered }); len(x) > 0 && rep.MDNSError == "" {
		if len(found) > 0 {
			add("fail", "Reachable but not discoverable: "+names(x),
				"Other devices were found normally, so this is probably about this device or its access point, not the whole network.",
				one("Check again, in case one reply was lost.", "Restart the device or the access point it's on."), multicastFix)
		} else if len(pick(x, func(r Result) bool { return r.UnicastMDNS })) > 0 {
			add("fail", "Reachable but not discoverable: "+names(x),
				"It answers when asked directly, so its multicast traffic is being lost on the network.", multicastFix)
		} else {
			add("fail", "Reachable but not discoverable: "+names(x),
				"It can be reached, but it didn't answer the multicast search.",
				multicastFix, one("If that doesn't help, restart the device."))
		}
	}
	if x := pick(up, func(r Result) bool { return !r.Service }); len(x) > 0 {
		add("warn", "Port open, but AirPlay gave no reply: "+names(x), "The AirPlay service may be stuck.",
			one("Restart the device if AirPlay fails."))
	}
	if x := pick(up, func(r Result) bool { return r.Loss > 0 && r.Loss < 100 }); len(x) > 0 {
		var s []string
		for _, r := range x {
			s = append(s, fmt.Sprintf("%s (%d%%)", r.Device.Name, r.Loss))
		}
		add("warn", "Some pings were lost: "+strings.Join(s, ", "), "This can cause dropouts. One lost ping on its own is normal.",
			one("Check again. If it repeats, check the signal strength and access point."))
	}
	if !failed(out) {
		add("ok", "The local network path looks healthy", "Every AirPlay speaker and TV listed can be found and reached from this computer.",
			one("If AirPlay still fails on your phone, restart the phone and turn off its VPN.",
				"If it fails from every device, reset the speaker."))
	}
	return
}

func failed(fs []Finding) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Level == "fail" })
}
