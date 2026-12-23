"""Command line and reboot logic."""

from __future__ import annotations

import argparse
import fcntl
import json
import subprocess
import sys
import time
import tomllib
from pathlib import Path

from . import __doc__ as package_doc
from . import airport, net

ACP_PORT = 5009
RECOVERY_SECONDS = 180


class Watchdog:
    def __init__(self, config_path: Path):
        config = tomllib.loads(config_path.read_text())
        base = config_path.resolve().parent
        self.host = config["airport"]["host"]
        self.port = config["airport"].get("printer_port", 9100)
        self.password_file = base / config["airport"].get("password_file", "airport.pw")
        self.cups = config.get("cups")
        limits = config.get("limits", {})
        self.idle_check = limits.get("idle_check_hours", 6) * 3600
        self.cooldown = limits.get("minutes_between_reboots", 10) * 60
        self.max_reboots = limits.get("max_reboots_per_day", 4)
        self.notify_command = config.get("notify", {}).get("command")
        self.state_file = base / "state.json"
        self.state = json.loads(self.state_file.read_text()) if self.state_file.exists() else {}

    def save(self) -> None:
        temp = self.state_file.with_suffix(".tmp")
        temp.write_text(json.dumps(self.state))
        temp.replace(self.state_file)

    def password(self) -> str:
        return self.password_file.read_text().rstrip("\n")

    def jobs(self) -> int | None:
        return net.pending_jobs(self.cups["url"], self.cups["queue"]) if self.cups else None

    def notify(self, message: str) -> None:
        """Report a problem once, until the printer works again."""
        log(message)
        if self.notify_command and self.state.get("notified") != message:
            try:
                subprocess.run([*self.notify_command, message], timeout=30, check=True)
                self.state["notified"] = message
            except (OSError, subprocess.SubprocessError) as exc:
                log(f"notification failed: {exc}")

    def check(self) -> bool:
        """Run one check. Return False if the printer needs attention."""
        now = time.time()
        jobs = self.jobs()
        if not jobs and now - self.state.get("last_check", 0) < self.idle_check:
            return True
        self.state["last_check"] = now

        result = net.probe(self.host, self.port)
        if result == "timeout":
            time.sleep(20)
            result = net.probe(self.host, self.port)
        if result == "open":
            self.state.pop("notified", None)
            return True

        # A freeze has one signature: the printer port times out while the AirPort is alive
        # and still sees the printer. A reboot would not fix anything else.
        if result != "timeout" or net.probe(self.host, ACP_PORT) != "open":
            self.notify(f"Printer port {self.port}: {result}. Is the AirPort on?")
            return False
        if net.advertises_printer(self.host) is False:
            self.notify("The AirPort does not see the printer. Is it on and plugged in?")
            return False

        reboots = [t for t in self.state.get("reboots", []) if now - t < 86400]
        self.state["reboots"] = reboots
        if len(reboots) >= self.max_reboots:
            self.notify(f"Print server still freezing after {len(reboots)} reboots in 24 hours.")
            return False
        if reboots and now - reboots[-1] < self.cooldown:
            return False
        log(f"print server frozen, {jobs or 0} jobs waiting")
        return self.reboot()

    def reboot(self) -> bool:
        start = time.time()
        self.state.setdefault("reboots", []).append(start)
        self.save()
        log("rebooting the AirPort")
        try:
            airport.reboot(self.host, self.password())
        except (OSError, EOFError, RuntimeError, ValueError) as exc:
            self.notify(f"Reboot failed: {exc}")
            return False
        time.sleep(20)
        while time.time() - start < RECOVERY_SECONDS:
            if net.probe(self.host, self.port, 3) == "open":
                log(f"printer port open again after {time.time() - start:.0f} s")
                self.state.pop("notified", None)
                return True
            time.sleep(5)
        self.notify("The AirPort was rebooted but the printer did not come back.")
        return False

    def status(self) -> bool:
        result = net.probe(self.host, self.port)
        print(f"printer port {self.port}: {result}")
        print(f"printer seen by the AirPort: {net.advertises_printer(self.host)}")
        if self.cups:
            print(f"jobs waiting: {self.jobs()}")
        print(f"AirPort: {airport.name(self.host, self.password())}")
        return result == "open"


def log(message: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), message, flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(prog="airport-printer-watchdog", description=package_doc)
    parser.add_argument(
        "command", nargs="?", default="check", choices=["check", "status", "reboot"]
    )
    parser.add_argument("-c", "--config", type=Path, default=Path("config.toml"))
    args = parser.parse_args()
    watchdog = Watchdog(args.config)
    if args.command == "status":
        return 0 if watchdog.status() else 1
    with open(watchdog.state_file.with_suffix(".lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0  # the previous run is still waiting for the AirPort
        watchdog = Watchdog(args.config)
        ok = watchdog.reboot() if args.command == "reboot" else watchdog.check()
        watchdog.save()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
