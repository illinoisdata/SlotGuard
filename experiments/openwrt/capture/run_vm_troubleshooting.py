import pathlib
import subprocess
import time

work = pathlib.Path(__file__).resolve().parent
transcript = work / "openwrt-console.txt"
with transcript.open("wb") as out:
    vm = subprocess.Popen(
        ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57",
         "-m", "512", "-nographic", "-nic", "none", "-no-reboot",
         "-kernel", str(work / "openwrt.bin"), "-append", "console=ttyAMA0"],
        stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(90):
            time.sleep(0.5)
            console = transcript.read_bytes()
            if b"Please press Enter" in console or b"root@OpenWrt:" in console:
                break
            if vm.poll() is not None:
                raise RuntimeError(console[-4000:].decode(errors="replace"))
        else:
            raise RuntimeError("OpenWrt did not reach the serial console")
        vm.stdin.write(b"\n")
        vm.stdin.flush()
        time.sleep(1)
        commands = [
            "ubus -t 20 wait_for log",
            "mkdir -p /tmp/sg-config; echo 'config router main' >/tmp/sg-config/support",
            "uci -c /tmp/sg-config set support.main.private_device_id=fixture-router-42",
            "uci -c /tmp/sg-config set support.main.enrollment_id=router37",
            "uci -c /tmp/sg-config commit support",
            'logger -t ddns-fixture "provider update failed status=401 access_key_id=AKIAIOSFODNN7EXAMPLE"',
            'logger -t telemetry-fixture "retry queued for fixture-router-42"',
            'logger -t watchdog-fixture "worker heartbeat late for fixture-router-42"',
            'logger -t ddns-fixture "provider update succeeded status=200"',
            'logger -t telemetry-fixture "retry queued for public-demo-07"',
            'logger -t enrollment-fixture "registration rejected status=422 value=router37"',
            'logger -t catalog-fixture "public template fixture-router-420 selected"',
            'echo SG_LOG_START; ubus call system board',
            'uci -c /tmp/sg-config show support',
            'echo DEFAULT_ROUTE_COUNT=$(ip route show default | wc -l)',
            'logread | grep -- "-fixture:"; echo SG_LOG_END',
        ]
        for command in commands:
            vm.stdin.write((command + "\n").encode())
            vm.stdin.flush()
            time.sleep(0.25)
        for _ in range(65):
            time.sleep(0.5)
            console = transcript.read_text(errors="replace")
            if "\nSG_LOG_END\n" in console:
                logs = console.split("\nSG_LOG_START\n", 1)[1].split("\nSG_LOG_END", 1)[0]
                assert "status=401 access_key_id=AKIAIOSFODNN7EXAMPLE" in logs
                (work / "diagnostics-troubleshooting.txt").write_text(logs + "\n")
                print("Captured", len(logs.splitlines()), "lines from the OpenWrt serial console")
                break
        else:
            raise RuntimeError("No diagnostic output captured")
    finally:
        if vm.poll() is None:
            vm.terminate()
        vm.wait(timeout=5)
