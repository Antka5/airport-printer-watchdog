# airport-printer-watchdog

Reboots an AirPort base station when its USB print server freezes, so nobody has to unplug it.

The freeze looks like this: the printer still shows up on the network, but jobs never print and
port 9100 (or 9101) times out. Restarting the printer helps for a few minutes. Restarting the
AirPort fixes it.

## Setup

Needs Python 3.11 or later on an always-on Linux or macOS machine. No other dependencies.

```sh
pipx install git+https://github.com/Antka5/airport-printer-watchdog
curl -O https://raw.githubusercontent.com/Antka5/airport-printer-watchdog/main/config.example.toml
mv config.example.toml config.toml      # set the AirPort's address and printer port
touch airport.pw && chmod 600 airport.pw # put the AirPort's admin password in it
airport-printer-watchdog status
```

Then run it every minute from cron:

```
* * * * * airport-printer-watchdog -c /path/to/config.toml >> /path/to/watchdog.log 2>&1
```

`airport-printer-watchdog reboot` restarts the AirPort right away.

## When it reboots

Only if the printer port times out twice, 20 seconds apart, while the AirPort itself is up and
hasn't lost the printer. At most 4 times a day.

With a CUPS queue configured, it checks as soon as a job is waiting. Otherwise every 6 hours.

## Don't poll the printer port

With an uptime monitor opening the port about once a minute, my AirPort Express froze 30 h 44 min after
each of 7 reboots in a row, give or take a minute. It looks like every connection uses up something
that only a reboot frees. If you have a monitor on that port, remove it first: you may not need this
tool.

## Tested on

AirPort Express A1392, firmware 7.8.1, HP LaserJet P2035. Reports for other models are welcome.

The reboot code comes from the script I run at home. It cleared all 7 freezes so far, with the port
back in under a minute. I haven't rebooted a real AirPort with this packaged version yet, only run
`status`.

## Credits

The AirPort protocol client comes from
[airport-utility](https://github.com/jackhumphries/airport-utility) by Jack Humphries (MIT).
