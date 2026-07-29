# cancheck — passive CAN bus checker for Moxa ioPAC 8600

A read-only SocketCAN sniffer that keeps working **even when the slcan
interfaces are already occupied** by another application.

## Why it works while the port is in use

SocketCAN is a multi-listener architecture. Every `PF_CAN`/`SOCK_RAW` socket
bound to an interface receives a *copy* of every frame on the bus — binding is
not exclusive. The only exclusive resource in an slcan setup is the serial tty
that `slcand` holds open.

`cancheck` therefore:

- **never runs `slcand`** and never touches the serial tty,
- **never changes interface state** (no up/down, no bitrate),
- **never transmits** a single frame.

It just attaches a read-only listener to whatever `slcanX` netdevs already exist
and are up. It cannot disturb the owning process, and the owning process cannot
lock it out.

> The Moxa CAN API (`MX_RTU_CanOpen`, ...) opens the port as a CANopen master and
> takes ownership — that is exactly what fails when the port is occupied. This
> tool avoids that path entirely.

## Build

```sh
make            # cross-compiles ARM release + debug (arm-linux-gnueabihf-)
make host       # optional x86 build for local logic checks
```

## Deploy

```sh
scp cancheck moxa@192.168.127.254:/home/moxa/
```

## Usage (run as root on the ioPAC)

```sh
sudo ./cancheck -l                 # list CAN interfaces + up/down state
sudo ./cancheck slcan0             # sniff one interface (candump-style)
sudo ./cancheck -a                 # sniff ALL CAN interfaces at once
sudo ./cancheck -e slcan0          # include error frames (bus-off, no-ack, ...)
sudo ./cancheck -f 18FF00FF:1FFFFFFF slcan0   # acceptance filter (hex ID:MASK)
sudo ./cancheck -q -i 5 -b 250000 slcan0      # quiet, stats every 5s + bus load
sudo ./cancheck -r -n 1000 slcan0             # relative timestamps, stop at 1000
```

Ctrl-C prints a summary: frame/error/RTR counts, unique IDs, average rate,
bus-load estimate (with `-b`), and top talker IDs.

## Output format

```
(1699999999.123456) slcan0 18FF00FF [8] DE AD BE EF 00 11 22 33
(1699999999.124001) slcan0 123      [2] 0A 0B
(1699999999.130500) slcan0 ERR  no-ack,tx-error-passive
```

## Notes

- If an interface is DOWN, `cancheck` warns but does **not** bring it up (that
  could disturb the owner). Bring it up separately if needed:
  `ip link set slcan0 up`.
- Classic CAN only (slcan is not CAN-FD).
- If `-l` finds nothing, no slcan interface is attached yet, e.g.:
  `slcand -o -s6 /dev/ttyM0 slcan0 && ip link set slcan0 up`.
