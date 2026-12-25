# AirPlay Doctor

Finds out why a HomePod, Apple TV or other AirPlay device can't be reached, and suggests what to change.
It runs in the terminal on macOS 13 or later (Apple silicon and Intel).

## Install

```
brew install ShahinZa/tap/airplay-doctor
airplay-doctor
```

## Use

Run `airplay-doctor` for a menu, or use a command:

| Command | What it does |
|---|---|
| `airplay-doctor check` | Finds and tests every AirPlay device once |
| `airplay-doctor watch` | Keeps checking and logs every drop |
| `airplay-doctor list` | Shows remembered devices |
| `airplay-doctor add "Name" IP` | Remembers a device by hand |
| `airplay-doctor forget "Name"` | Stops expecting a device |

Run a check while everything works. It learns your devices, so it can tell you when one goes missing.

## What it checks

- Whether each device answers the normal AirPlay search (multicast DNS)
- Whether its address resolves on the local network (ARP)
- Whether its AirPlay service answers
- Lost packets, VPNs, address conflicts and the router connection

Setting names in the advice are UniFi's. Other routers have similar settings under other names.

## Privacy

It only sends lookups, pings and connection tests on your own network. It never changes a device or a
setting, and it sends nothing to the internet. Device names and addresses are kept in `~/.airplay-doctor/`.

## Build

`./build.sh` needs Go 1.25 or later. `go test .` runs the tests on Linux, where simulated devices are possible.
