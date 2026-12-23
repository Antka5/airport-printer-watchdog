import struct
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer

import pytest

from airport_printer_watchdog import airport, cli, net
from airport_printer_watchdog._acp import acp


@pytest.fixture
def watchdog(tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text('[airport]\nhost = "airport"\n[cups]\nurl = "http://cups"\nqueue = "q"\n')
    (tmp_path / "airport.pw").write_text("secret\n")
    dog = cli.Watchdog(config)
    dog.reboots, dog.ports, dog.waiting = [], {9100: ["open"], 5009: ["open"]}, 0

    def probe(host, port, timeout=5):
        answers = dog.ports[port]
        return answers.pop(0) if len(answers) > 1 else answers[0]

    def reboot(host, password):
        dog.reboots.append(password)
        dog.ports[9100] = ["open"]

    monkeypatch.setattr(net, "probe", probe)
    monkeypatch.setattr(net, "advertises_printer", lambda host: True)
    monkeypatch.setattr(net, "pending_jobs", lambda url, queue: dog.waiting)
    monkeypatch.setattr(airport, "reboot", reboot)
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: None)
    return dog


def test_frozen_port_reboots_the_airport(watchdog):
    watchdog.ports[9100] = ["timeout"]
    assert watchdog.check()
    assert watchdog.reboots == ["secret"]


def test_open_port_is_left_alone(watchdog):
    assert watchdog.check()
    assert not watchdog.reboots


def test_one_slow_answer_is_not_a_freeze(watchdog):
    watchdog.ports[9100] = ["timeout", "open"]
    assert watchdog.check()
    assert not watchdog.reboots


@pytest.mark.parametrize("printer, control", [("refused", "open"), ("timeout", "timeout")])
def test_other_failures_do_not_reboot(watchdog, printer, control):
    watchdog.ports = {9100: [printer], 5009: [control]}
    assert not watchdog.check()
    assert not watchdog.reboots


def test_missing_printer_does_not_reboot(watchdog, monkeypatch):
    monkeypatch.setattr(net, "advertises_printer", lambda host: False)
    watchdog.ports[9100] = ["timeout"]
    assert not watchdog.check()
    assert not watchdog.reboots


def test_idle_checks_are_rare_but_a_waiting_job_is_checked_now(watchdog):
    watchdog.check()
    watchdog.ports[9100] = ["timeout"]
    assert watchdog.check()
    assert not watchdog.reboots
    watchdog.waiting = 1
    watchdog.check()
    assert len(watchdog.reboots) == 1


def test_reboot_limits(watchdog, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr(cli.time, "time", lambda: clock[0])
    watchdog.waiting = 1
    for minutes in (0, 5, 15, 30, 45, 60):
        clock[0] = 1_000_000.0 + minutes * 60
        watchdog.ports[9100] = ["timeout"]
        watchdog.check()
    assert len(watchdog.reboots) == 4  # not at 5 (too soon), not at 60 (daily limit)


def test_state_survives_a_restart(watchdog, tmp_path):
    watchdog.ports[9100] = ["timeout"]
    watchdog.check()
    watchdog.save()
    assert len(cli.Watchdog(tmp_path / "config.toml").state["reboots"]) == 1


def test_aes_matches_fips_197():
    key, block = bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert acp.CommonCryptoAES().encrypt_block(key, block).hex() == expected
    assert airport.OpenSSLAES().encrypt_block(key, block).hex() == expected


class FakeTransport:
    def __init__(self, status=0):
        end = struct.pack(">4s2Ii", bytes(4), 0, 4, status)
        self.sent, self.reply = b"", end

    def send_stream_header(self, flags, command):
        self.command = command

    def recv(self):
        return acp.ACPHeader(acp.ACP_STREAM_SIZE, 0, 0x15, 0), b""

    def send_encrypted_stream(self, data):
        self.sent += data

    def recv_decrypted(self, count):
        data, self.reply = self.reply[:count], self.reply[count:]
        return data


def test_reboot_message():
    transport = FakeTransport()
    airport.send_reboot(transport)
    assert transport.command == 0x15
    assert transport.sent == b"acRB" + bytes(8) + bytes(8) + b"\0\0\0\4" + bytes(4)


def test_refused_reboot_is_an_error():
    with pytest.raises(RuntimeError, match="-6754"):
        airport.send_reboot(FakeTransport(status=-6754))


@pytest.mark.parametrize("jobs", [0, 2])
def test_counts_cups_jobs(jobs):
    job = b"\x02\x21" + struct.pack(">H", 6) + b"job-id" + struct.pack(">Hi", 4, 7)
    answer = struct.pack(">BBHI", 2, 0, 0, 1) + b"\x01" + job * jobs + b"\x03"

    class Cups(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):
            pass

    server = TCPServer(("127.0.0.1", 0), Cups)
    threading.Thread(target=server.handle_request, daemon=True).start()
    assert net.pending_jobs(f"http://127.0.0.1:{server.server_address[1]}", "q") == jobs
    server.server_close()
