"""Behavior-level verification fixtures for odin-fuzz."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = [os.environ["ODIN_FUZZ_BIN"]] if os.environ.get("ODIN_FUZZ_BIN") else [sys.executable, str(ROOT / "odin-fuzz")]


def run_cli(*args, cwd=ROOT):
    return subprocess.run(
        [*CLI, *(str(a) for a in args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=180,
    )


def write_files(base, mapping):
    for rel, content in mapping.items():
        path = Path(base) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def latest_report(work_dir):
    latest = json.loads((Path(work_dir) / "latest.json").read_text(encoding="utf-8"))
    run_dir = Path(latest["run_directory"])
    return run_dir, json.loads((run_dir / "report.json").read_text(encoding="utf-8"))


class OdinFuzzBehaviorTests(unittest.TestCase):
    def test_doctor_and_scan_inventory_with_build_tags(self):
        doc = run_cli("doctor")
        self.assertEqual(doc.returncode, 0, doc.stderr)
        info = json.loads(doc.stdout)
        self.assertTrue(Path(info["odin"]).is_file())

        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
import "core:time"
main :: proc() {
	_ = os.args
	_, _ = os.lookup_env("APP_MODE", context.allocator)
	_ = time.now()
}
''',
                "src/main_web.odin": '''#+build js
package app
import rl "vendor:raylib"
main :: proc() {
	_ = rl.WindowShouldClose()
}
''',
            })
            scan = run_cli("scan", proj, "--work-dir", work)
            self.assertEqual(scan.returncode, 0, scan.stderr)
            data = json.loads(scan.stdout)
            by_path = {s["path"]: s for s in data["sources"]}
            self.assertTrue(by_path["src/main.odin"]["darwin_active"])
            self.assertFalse(by_path["src/main_web.odin"]["darwin_active"])
            self.assertEqual(len(data["applications"]), 1)
            inv = {i["kind"]: i["status"] for i in data["applications"][0]["inventory"]}
            self.assertEqual(inv["argv"], "driven")
            self.assertEqual(inv["environment"], "driven")
            self.assertEqual(inv["clock"], "nondeterministic_gap")
            self.assertNotIn("ui", inv)

    def test_confirmed_assertion_replay_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
main :: proc() {
	if len(os.args) < 2 {
		os.exit(1)
	}
	if os.args[1] == "--boom" {
		assert(false, "triggered via cli")
	}
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "80", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual(finding["kind"], "runtime assertion")
            self.assertIn("src/main.odin(", finding["site"])

            fdir = Path(finding["directory"])
            rep = run_cli("reproduce", fdir)
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)
            self.assertIn("Confirmed failure reproduced.", rep.stdout)

            # Tampering with case.json must cause replay to refuse.
            case_path = fdir / "case.json"
            case_path.write_text(case_path.read_text() + " ", encoding="utf-8")
            tampered = run_cli("reproduce", fdir)
            self.assertEqual(tampered.returncode, 2, tampered.stdout + tampered.stderr)
            self.assertIn("refusing replay", tampered.stderr)

    def test_confirmed_asan_uaf_and_bounds_check(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:fmt"
import "core:os"
main :: proc() {
	if len(os.args) < 2 { return }
	data, err := os.read_entire_file(os.args[1], context.allocator)
	if err != nil { os.exit(1) }
	defer delete(data)
	text := string(data)
	if text == "trigger_uaf" {
		p := new(int)
		free(p)
		p^ = 123
		fmt.println(p^)
	} else if text == "trigger_bounds" {
		arr := [2]int{1, 2}
		idx := len(data)
		fmt.println(arr[idx])
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{"path": "src", "args": ["{file}"], "files": ["input.txt"]}]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "20", "--max-cases", "120", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            kinds = {f["kind"] for f in findings}
            self.assertIn("address_sanitizer", kinds, findings)
            self.assertIn("bounds check failed", kinds, findings)
            for finding in findings:
                rep = run_cli("reproduce", finding["directory"])
                self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_counterexample_unreachable_internal_and_ordinary_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:fmt"
import "core:os"

// Unreachable from main: direct-call fuzzing would falsely report this,
// while interface-reachable application fuzzing must NOT report it.
internal_only_crash :: proc(x: int) {
	if x != 0 {
		assert(false, "unreachable internal failure")
	}
}

main :: proc() {
	_ = internal_only_crash
	if len(os.args) > 1 && os.args[1] == "--ok" {
		fmt.println("ok")
		return
	}
	fmt.eprintln("usage: app --ok")
	os.exit(1)
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "8", "--max-cases", "25", "--seed", "1")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            _, report = latest_report(work)
            app_res = report["applications"][0]
            self.assertEqual(app_res["status"], "explored")
            self.assertEqual(app_res["findings"], [])
            self.assertGreater(app_res["ordinary_or_unclassified_exits"], 0)

    def test_multi_step_stateful_restart_sequence(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
main :: proc() {
	if len(os.args) < 2 {
		_ = os.write_entire_file("session.state", transmute([]u8)string("ready"))
		return
	}
	if os.args[1] == "--init" {
		_ = os.write_entire_file("session.state", transmute([]u8)string("ready"))
		return
	}
	if os.args[1] == "--commit" {
		data, err := os.read_entire_file("session.state", context.allocator)
		if err != nil { os.exit(1) }
		defer delete(data)
		if string(data) == "ready" {
			assert(false, "stateful two-step bug")
		}
	}
	os.exit(1)
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "20", "--max-cases", "120", "--seed", "2")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertGreaterEqual(finding["step_count"], 2)
            self.assertGreaterEqual(finding["failing_step"], 1)
            rep = run_cli("reproduce", finding["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_ui_events_adapter_and_unsupported_ui_gap(self):
        # 1. App with a replayable ui_events boundary adapter
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:encoding/json"
import "core:os"

Frame_Event :: struct {
	frame:        int,
	keys_pressed: []string,
	close:        bool,
}

main :: proc() {
	if len(os.args) < 2 { os.exit(1) }
	data, err := os.read_entire_file(os.args[1], context.allocator)
	if err != nil { os.exit(1) }
	defer delete(data)
	events: []Frame_Event
	if json.unmarshal(data, &events) != nil { os.exit(1) }
	armed := false
	for ev in events {
		for k in ev.keys_pressed {
			if k == "SPACE" {
				if armed {
					assert(false, "double-space frame transition bug")
				}
				armed = true
			}
		}
		if ev.close { break }
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{
                        "path": "src",
                        "name": "frame-ui",
                        "args": ["{events}"],
                        "ui_events": {"mode": "file", "path": "events.json", "keys": ["SPACE", "ESCAPE"], "max_frames": 8},
                    }]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "60", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            inv = {i["kind"]: i["status"] for i in report["applications"][0]["inventory"]}
            self.assertEqual(inv["ui"], "adapter_driven")
            rep = run_cli("reproduce", findings[0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

        # 2. Raylib UI app WITHOUT ui_events adapter must NOT launch and must report unsupported gap
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import rl "vendor:raylib"
main :: proc() {
	_ = rl.WindowShouldClose()
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "5", "--max-cases", "5")
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            _, report = latest_report(work)
            self.assertEqual(report["applications"][0]["status"], "unsupported")
            self.assertTrue(any("ui input is inventoried" in g for g in report["gaps"]))

    def test_local_network_and_local_ipc_disposable_drivers(self):
        # 1. Local loopback TCP network driver
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:net"
import "core:os"
import "core:strconv"
main :: proc() {
	port_str, ok := os.lookup_env("APP_PORT", context.allocator)
	if !ok { os.exit(1) }
	port, parsed := strconv.parse_int(port_str)
	if !parsed { os.exit(1) }
	sock, err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = port})
	if err != nil { os.exit(1) }
	defer net.close(sock)
	buf: [256]u8
	n, rerr := net.recv_tcp(sock, buf[:])
	if rerr != nil { os.exit(1) }
	if string(buf[:n]) == "NET_CRASH" {
		assert(false, "network payload bug")
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{
                        "path": "src",
                        "name": "net-client",
                        "local_network": {"role": "server", "port_env": "APP_PORT"},
                    }]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "80", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            rep = run_cli("reproduce", findings[0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

        # 2. Local Unix domain socket IPC driver
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
import "core:sys/posix"
main :: proc() {
	sock_path, ok := os.lookup_env("APP_SOCK", context.allocator)
	if !ok { os.exit(1) }
	fd := posix.socket(.UNIX, .STREAM, nil)
	if fd < 0 { os.exit(1) }
	defer posix.close(fd)
	addr: posix.sockaddr_un
	addr.sun_family = .UNIX
	for i := 0; i < len(sock_path) && i < len(addr.sun_path) - 1; i += 1 {
		addr.sun_path[i] = sock_path[i]
	}
	if posix.connect(fd, cast(^posix.sockaddr)&addr, size_of(posix.sockaddr_un)) != .OK {
		os.exit(1)
	}
	buf: [256]u8
	n := posix.read(fd, raw_data(buf[:]), len(buf))
	if n > 0 && string(buf[:n]) == "IPC_CRASH" {
		assert(false, "ipc payload bug")
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{
                        "path": "src",
                        "name": "ipc-client",
                        "local_ipc": {"role": "server", "socket_env": "APP_SOCK"},
                    }]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "80", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            rep = run_cli("reproduce", findings[0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_deterministic_seed_and_clock_and_sandbox_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            outside_secret = Path(td) / "outside_secret.txt"
            outside_secret.write_text("TOP_SECRET", encoding="utf-8")
            outside_write = Path(td) / "outside_write.txt"
            write_files(proj, {
                "src/main.odin": f'''package app
import "core:os"
import "core:strconv"
main :: proc() {{
	// Verify sandbox blocks external reads and writes.
	if data, err := os.read_entire_file({json.dumps(str(outside_secret))}, context.allocator); err == nil {{
		delete(data)
		panic("sandbox read escape")
	}}
	if os.write_entire_file({json.dumps(str(outside_write))}, transmute([]u8)string("escaped")) == nil {{
		panic("sandbox write escape")
	}}
	seed_str, ok := os.lookup_env("APP_SEED", context.allocator)
	if !ok {{ os.exit(1) }}
	seed, parsed := strconv.parse_int(seed_str)
	if !parsed {{ os.exit(1) }}
	if seed == 42 {{
		assert(false, "seed 42 bug")
	}}
}}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{
                        "path": "src",
                        "seed_env": "APP_SEED",
                        "clock_env": "APP_TIME",
                    }]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "20", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertFalse(outside_write.exists())
            _, report = latest_report(work)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["kind"], "runtime assertion")
            rep = run_cli("reproduce", findings[0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_config_validation_rejects_invalid_settings(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": "package app\nmain :: proc() {}\n",
                "odin-fuzz.json": json.dumps({"unknown_key": 1}),
            })
            res = run_cli("scan", proj, "--work-dir", work)
            self.assertEqual(res.returncode, 2)

            write_files(proj, {
                "odin-fuzz.json": json.dumps({"applications": [{"path": "src", "seed_env": "ASAN_OPTIONS"}]}),
            })
            res2 = run_cli("scan", proj, "--work-dir", work)
            self.assertEqual(res2.returncode, 2)

            # Orphan placeholders without corresponding adapter blocks must be rejected (Finding 11).
            for args_list in (["{events}"], ["{port}"], ["{socket}"]):
                write_files(proj, {
                    "odin-fuzz.json": json.dumps({"applications": [{"path": "src", "args": args_list}]}),
                })
                bad = run_cli("scan", proj, "--work-dir", work)
                self.assertEqual(bad.returncode, 2, f"expected rejection for {args_list}")

            # Non-object ols.json must fail cleanly with exit 2.
            write_files(proj, {"odin-fuzz.json": "{}", "ols.json": "[]"})
            bad_ols = run_cli("scan", proj, "--work-dir", work)
            self.assertEqual(bad_ols.returncode, 2)

    def test_step_symlink_escape_and_hostile_workspace_nodes(self):
        sys.path.insert(0, str(ROOT / "tool"))
        import odin_fuzz

        with tempfile.TemporaryDirectory() as td:
            td = Path(td).resolve()
            outside_dir = td / "outside_dir"
            outside_dir.mkdir()
            outside_keep = outside_dir / "keep.txt"
            outside_keep.write_text("KEEP", encoding="utf-8")
            outside_target = td / "outside_target.txt"
            outside_target.write_text("ORIG_TARGET", encoding="utf-8")
            outside_events = td / "outside_events.txt"
            outside_events.write_text("ORIG_EVENTS", encoding="utf-8")

            proj = td / "proj"
            work = td / "work"
            write_files(proj, {
                "src/main.odin": f'''package app
import "core:os"
import "core:sys/posix"
main :: proc() {{
	if len(os.args) > 1 && os.args[1] == "step0" {{
		_ = posix.symlink({json.dumps(str(outside_target))}, "input.json")
		_ = posix.symlink({json.dumps(str(outside_dir))}, "sub")
		_ = posix.symlink({json.dumps(str(outside_events))}, "events.json")
		_ = posix.mkdir("collide.txt", {{.IRUSR, .IWUSR, .IXUSR}})
		_ = posix.mkfifo("fifo_node", {{.IRUSR, .IWUSR}})
		_ = posix.mkdir("ro_dir", {{.IRUSR, .IWUSR, .IXUSR}})
		_ = os.write_entire_file("ro_dir/inner", transmute([]u8)string("x"))
		_ = posix.chmod("ro_dir/inner", {{}})
		_ = posix.chmod("ro_dir", {{}})
	}}
}}
''',
            })
            # Build once through odin_fuzz helpers and run a 2-step sequence directly.
            chain = odin_fuzz.toolchain()
            initial = work / "initial"
            odin_fuzz.snapshot_tree(proj, initial)
            odin_fuzz.build_application({"path": "src"}, initial, chain, odin_fuzz.project_settings(proj), work)
            env = {**odin_fuzz.BASE_ENV, "ASAN_OPTIONS": odin_fuzz.ASAN_OPTIONS}
            case = {
                "steps": [
                    {"argv": ["step0"], "stdin": "", "files": {}, "environment": {}},
                    {
                        "argv": ["step1"],
                        "stdin": "",
                        "files": {
                            "input.json": odin_fuzz.encode(b"STEP1_INPUT"),
                            "sub/pwn.txt": odin_fuzz.encode(b"STEP1_SUB"),
                            "collide.txt": odin_fuzz.encode(b"STEP1_COLLIDE"),
                            "fifo_node": odin_fuzz.encode(b"STEP1_FIFO"),
                        },
                        "delete_files": ["sub/keep.txt"],
                        "environment": {},
                        "ui_events": [{"frame": 0, "close": True}],
                    },
                ]
            }
            app_cfg = {"ui_events": {"mode": "file", "path": "events.json"}}
            res = odin_fuzz.execute_case(initial, case, work / "scratch", env, 5.0, app_cfg)
            self.assertEqual(res["returncode"], 0)
            self.assertEqual(outside_target.read_text(encoding="utf-8"), "ORIG_TARGET")
            self.assertEqual(outside_events.read_text(encoding="utf-8"), "ORIG_EVENTS")
            self.assertEqual(outside_keep.read_text(encoding="utf-8"), "KEEP")
            self.assertFalse((outside_dir / "pwn.txt").exists())
            self.assertEqual((work / "scratch" / "workspace" / "fifo_node").read_bytes(), b"STEP1_FIFO")
            # safe_rmtree must clean read-only ro_dir cleanly without raising.
            odin_fuzz.safe_rmtree(work / "scratch")
            self.assertFalse((work / "scratch").exists())

            # Hostile coverage symlink/FIFO, absolute workspace paths, and max_frames=1 UI edge cases.
            cov_link = td / "cov_link.bin"
            os.symlink(outside_target, cov_link)
            self.assertEqual(odin_fuzz.read_coverage(cov_link, [], [])["edges"], set())
            with self.assertRaises(odin_fuzz.WorkspaceError):
                odin_fuzz.safe_workspace_write(td, "/etc/hosts", b"nope")
            with self.assertRaises(odin_fuzz.WorkspaceError):
                odin_fuzz.safe_workspace_write(td, "sub/.hidden", b"nope")
            rng = __import__("random").Random(1)
            ev1 = odin_fuzz.generate_ui_events(rng, {"max_frames": 1, "keys": ["A"]}, 5)
            self.assertEqual(len(ev1), 1)
            ev2 = odin_fuzz._append_ui_frame(ev1, "A", 1)
            self.assertEqual(len(ev2), 1)

    def test_short_path_ipc_and_unicode_sandbox(self):
        # 1. Short path (<96 UTF-8 bytes) local_ipc server + client roles (Finding 2).
        short_base = Path(tempfile.mkdtemp(prefix="ofz_ipc_", dir="/tmp"))
        try:
            proj = short_base / "p"
            work = short_base / "w"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
import "core:sys/posix"
main :: proc() {
	sock_path, ok := os.lookup_env("S", context.allocator)
	if !ok { os.exit(1) }
	fd := posix.socket(.UNIX, .STREAM, nil)
	if fd < 0 { os.exit(1) }
	defer posix.close(fd)
	addr: posix.sockaddr_un
	addr.sun_family = .UNIX
	for i := 0; i < len(sock_path) && i < len(addr.sun_path) - 1; i += 1 {
		addr.sun_path[i] = sock_path[i]
	}
	if posix.connect(fd, cast(^posix.sockaddr)&addr, size_of(posix.sockaddr_un)) != .OK {
		os.exit(1)
	}
	buf: [64]u8
	n := posix.read(fd, raw_data(buf[:]), len(buf))
	if n > 0 && string(buf[:n]) == "SHORT_IPC_BOOM" {
		assert(false, "short path ipc boom")
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{"path": "src", "local_ipc": {"role": "server", "socket_env": "S"}}]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "60", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            finding = report["applications"][0]["findings"][0]
            rep = run_cli("reproduce", finding["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

            # 1b. Short path local_ipc role="client" (app binds/listens on short socket, odin-fuzz connects).
            proj_c = short_base / "pc"
            work_c = short_base / "wc"
            write_files(proj_c, {
                "src/main.odin": '''package app
import "core:os"
import "core:sys/posix"
main :: proc() {
	sock_path, ok := os.lookup_env("S", context.allocator)
	if !ok { os.exit(1) }
	fd := posix.socket(.UNIX, .STREAM, nil)
	if fd < 0 { os.exit(1) }
	defer posix.close(fd)
	addr: posix.sockaddr_un
	addr.sun_family = .UNIX
	for i := 0; i < len(sock_path) && i < len(addr.sun_path) - 1; i += 1 {
		addr.sun_path[i] = sock_path[i]
	}
	if posix.bind(fd, cast(^posix.sockaddr)&addr, size_of(posix.sockaddr_un)) != .OK { os.exit(1) }
	if posix.listen(fd, 1) != .OK { os.exit(1) }
	client := posix.accept(fd, nil, nil)
	if client < 0 { os.exit(1) }
	defer posix.close(client)
	buf: [64]u8
	n := posix.read(client, raw_data(buf[:]), len(buf))
	if n > 0 && string(buf[:n]) == "CLIENT_IPC_BOOM" {
		assert(false, "short path ipc client-role boom")
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{"path": "src", "local_ipc": {"role": "client", "socket_env": "S"}}]
                }),
            })
            res_c = run_cli("explore", proj_c, "--work-dir", work_c, "--budget", "15", "--max-cases", "60", "--seed", "1")
            self.assertEqual(res_c.returncode, 1, res_c.stdout + res_c.stderr)
            _, report_c = latest_report(work_c)
            rep_c = run_cli("reproduce", report_c["applications"][0]["findings"][0]["directory"])
            self.assertEqual(rep_c.returncode, 1, rep_c.stdout + rep_c.stderr)
        finally:
            import shutil
            shutil.rmtree(short_base, ignore_errors=True)

        # 2. Unicode path ("café") under macOS Seatbelt sandbox (Finding 6).
        with tempfile.TemporaryDirectory(prefix="ofz_café_") as td:
            proj = Path(td) / "café_app"
            work = Path(td) / "café_work"
            write_files(proj, {
                "data.txt": "CAFE_OK",
                "src/main.odin": '''package app
import "core:os"
main :: proc() {
	data, err := os.read_entire_file("data.txt", context.allocator)
	if err != nil { os.exit(1) }
	defer delete(data)
	if string(data) == "CAFE_OK" {
		assert(false, "unicode path readable inside sandbox")
	}
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "10", "--max-cases", "5", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            rep = run_cli("reproduce", report["applications"][0]["findings"][0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_unsafe_discovered_filenames_and_dir_collision(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
main :: proc() {
	_, _ = os.read_entire_file("/etc/hosts", context.allocator)
	_, _ = os.read_entire_file(".env", context.allocator)
	_, _ = os.read_directory_by_path(".", 0, context.allocator)
	_, _ = os.read_directory_by_path("src", 0, context.allocator)
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "8", "--max-cases", "8", "--seed", "1")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            _, report = latest_report(work)
            self.assertGreater(report["applications"][0]["executions"], 0)

    def test_odin_build_tags_and_ignore_semantics(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            host_arch = "arm64" if os.uname().machine.lower() in {"arm64", "aarch64"} else "amd64"
            other_arch = "amd64" if host_arch == "arm64" else "arm64"
            write_files(proj, {
                "src/base.odin": "package app\nmain :: proc() {}\n",
                "src/t_or_ok.odin": "#+build darwin, linux\npackage app\n",
                "src/t_or_no.odin": "#+build windows, linux\npackage app\n",
                "src/t_and_no.odin": f"#+build windows {host_arch}\npackage app\n",
                "src/t_and_ok.odin": f"#+build darwin {host_arch}\npackage app\n",
                "src/t_arch_no.odin": f"#+build darwin {other_arch}\npackage app\n",
                "src/t_notdarwin.odin": f"#+build !darwin {host_arch}\npackage app\n",
                "src/t_or_arch.odin": f"#+build darwin, {other_arch}\npackage app\n",
                "src/t_ignore.odin": "#+ignore\npackage app\n",
            })
            scan = run_cli("scan", proj, "--work-dir", work)
            self.assertEqual(scan.returncode, 0, scan.stderr)
            by_path = {s["path"]: s["darwin_active"] for s in json.loads(scan.stdout)["sources"]}
            self.assertTrue(by_path["src/t_or_ok.odin"])
            self.assertFalse(by_path["src/t_or_no.odin"])
            self.assertFalse(by_path["src/t_and_no.odin"])
            self.assertTrue(by_path["src/t_and_ok.odin"])
            self.assertFalse(by_path["src/t_arch_no.odin"])
            self.assertFalse(by_path["src/t_notdarwin.odin"])
            self.assertTrue(by_path["src/t_or_arch.odin"])
            self.assertFalse(by_path["src/t_ignore.odin"])

    def test_replay_tree_manifest_and_metadata_validation(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
main :: proc() {
	assert(false, "startup assert")
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "10", "--max-cases", "5")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            fdir = Path(report["applications"][0]["findings"][0]["directory"])

            # 1. Injecting a symlink into initial/ must be rejected even if regular files match.
            injected_link = fdir / "initial" / "evil_link"
            os.symlink("/etc/hosts", injected_link)
            r_link = run_cli("reproduce", fdir)
            self.assertEqual(r_link.returncode, 2, r_link.stdout + r_link.stderr)
            injected_link.unlink()

            # 2. Injecting an extra directory into initial/ must be rejected.
            extra_dir = fdir / "initial" / "extra_dir"
            extra_dir.mkdir()
            r_dir = run_cli("reproduce", fdir)
            self.assertEqual(r_dir.returncode, 2, r_dir.stdout + r_dir.stderr)
            extra_dir.rmdir()

            # 3. Malicious finding.json app_config / env / bool timeout must be rejected BEFORE execution.
            meta_path = fdir / "finding.json"
            orig_meta = meta_path.read_text(encoding="utf-8")
            outside_write = Path(td) / "escaped_events.json"
            for mutator in (
                lambda m: m.update({"app_config": {"ui_events": {"mode": "file", "path": str(outside_write)}}}),
                lambda m: m.update({"app_config": {"ui_events": {"mode": "file", "path": "../../escaped.json"}}}),
                lambda m: m["environment"].update({"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"}),
                lambda m: m.update({"timeout": True}),
            ):
                m = json.loads(orig_meta)
                mutator(m)
                meta_path.write_text(json.dumps(m), encoding="utf-8")
                bad = run_cli("reproduce", fdir)
                self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
                self.assertFalse(outside_write.exists())
            meta_path.write_text(orig_meta, encoding="utf-8")
            self.assertEqual(run_cli("reproduce", fdir).returncode, 1)

            # 4. Non-object finding.json and ODIN_FUZZ_COV_FILE injection must also fail cleanly with exit 2.
            m_cov = json.loads(orig_meta)
            m_cov["environment"]["ODIN_FUZZ_COV_FILE"] = str(Path(td) / "evil.cov")
            meta_path.write_text(json.dumps(m_cov), encoding="utf-8")
            self.assertEqual(run_cli("reproduce", fdir).returncode, 2)
            meta_path.write_text("[]", encoding="utf-8")
            self.assertEqual(run_cli("reproduce", fdir).returncode, 2)
            meta_path.write_text(orig_meta, encoding="utf-8")

    def test_work_dir_inside_project_and_normalized_excludes(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = proj / "work"
            write_files(proj, {
                "src/main.odin": "package app\nmain :: proc() {}\n",
                "generated/main.odin": "package gen\nSYNTAX ERROR IF SCANNED !!!\n",
                "ignored_dir/main.odin": "package ign\nSYNTAX ERROR IF SCANNED !!!\n",
                "odin-fuzz.json": json.dumps({"exclude": ["generated/", "./ignored_dir"]}),
            })
            # Two consecutive runs with non-hidden work dir inside project must not recurse or find phantom apps.
            r1 = run_cli("explore", proj, "--work-dir", work, "--budget", "5", "--max-cases", "3")
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            r2 = run_cli("explore", proj, "--work-dir", work, "--budget", "5", "--max-cases", "3")
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            _, report = latest_report(work)
            self.assertEqual([a["path"] for a in report["applications"]], ["src"])

    def test_asan_spoof_rejection_and_site_normalization_with_initial_ancestor(self):
        # 1. Echoed ASan text with ordinary exit(1) must NOT become a confirmed bug (Finding 9).
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:fmt"
import "core:os"
main :: proc() {
	fmt.eprintln("==999==ERROR: AddressSanitizer: heap-use-after-free on address 0x1")
	fmt.eprintln("SUMMARY: AddressSanitizer: heap-use-after-free src/main.odin:5 in app::main")
	os.exit(1)
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "6", "--max-cases", "5")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            _, report = latest_report(work)
            self.assertEqual(report["applications"][0]["findings"], [])

        # 2. Ancestor directory named 'initial' must not break replay or drop ASan bug class (Finding 9).
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "initial"
            proj = base / "proj"
            work = base / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:fmt"
main :: proc() {
	p := new(int)
	free(p)
	p^ = 99
	fmt.println(p^)
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "10", "--max-cases", "5")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            finding = report["applications"][0]["findings"][0]
            self.assertEqual(finding["kind"], "address_sanitizer")
            self.assertIn("heap-use-after-free", finding["site"])
            rep = run_cli("reproduce", finding["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_evolution_and_trace_cmp_untaken_branch_targeting(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
import "core:strconv"

main :: proc() {
	if len(os.args) < 2 { os.exit(1) }
	x, ok1 := strconv.parse_int(os.args[1])
	if !ok1 { os.exit(1) }
	if x != 31337 { os.exit(1) }
	if len(os.args) < 3 { os.exit(1) }
	y, ok2 := strconv.parse_int(os.args[2])
	if !ok2 { os.exit(1) }
	// 43682 is computed at runtime and never written as a literal in source.
	expected_y := x + 12345
	if y != expected_y { os.exit(1) }
	if len(os.args) < 4 { os.exit(1) }
	if os.args[3] == "DEEP_UNLOCK" {
		assert(false, "deep 3-stage branch bug")
	}
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "25", "--max-cases", "180", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            app_res = report["applications"][0]
            self.assertEqual(app_res["coverage_mode"], "llvm_sancov")
            self.assertGreater(app_res["first_party_edges_hit"], 0)
            self.assertGreaterEqual(app_res["corpus_size"], 2)
            self.assertGreater(app_res["targeted_executions"], 0)
            self.assertEqual(len(app_res["findings"]), 1)
            rep = run_cli("reproduce", app_res["findings"][0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_evolution_guided_multi_button_ui_sequence(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:encoding/json"
import "core:os"

Frame_Event :: struct {
	frame:        int,
	keys_pressed: []string,
	close:        bool,
}

main :: proc() {
	if len(os.args) < 2 { os.exit(1) }
	data, err := os.read_entire_file(os.args[1], context.allocator)
	if err != nil { os.exit(1) }
	defer delete(data)
	events: []Frame_Event
	if json.unmarshal(data, &events) != nil { os.exit(1) }
	stage := 0
	for ev in events {
		for k in ev.keys_pressed {
			if stage == 0 && k == "A" {
				stage = 1
			} else if stage == 1 && k == "B" {
				stage = 2
			} else if stage == 2 && k == "C" {
				stage = 3
			} else if stage == 3 && k == "D" {
				assert(false, "4-button ordered sequence bug")
			} else {
				stage = 0
			}
		}
		if ev.close { break }
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{
                        "path": "src",
                        "name": "combo-ui",
                        "args": ["{events}"],
                        "ui_events": {
                            "mode": "file",
                            "path": "events.json",
                            "keys": ["A", "B", "C", "D", "E", "F", "G", "H"],
                            "max_frames": 12,
                        },
                    }]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "25", "--max-cases", "150", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            app_res = report["applications"][0]
            self.assertEqual(app_res["coverage_mode"], "llvm_sancov")
            self.assertGreaterEqual(app_res["corpus_size"], 3)
            self.assertEqual(len(app_res["findings"]), 1)
            rep = run_cli("reproduce", app_res["findings"][0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_dynamic_string_cmp_and_untaken_frontier_report(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
import "core:strings"

main :: proc() {
	if len(os.args) < 2 { os.exit(1) }
	// Dynamically constructed at runtime; never appears as a single literal in source.
	secret := strings.concatenate({"DYN_", "TOKEN_", "42"})
	defer delete(secret)
	if os.args[1] == "NEVER_MATCHES_FRONTIER_999" && len(os.args) > 10 {
		os.exit(0)
	}
	if os.args[1] == secret {
		assert(false, "dynamic string equality bug")
	}
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "20", "--max-cases", "60", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            run_dir, report = latest_report(work)
            app_res = report["applications"][0]
            self.assertEqual(app_res["coverage_mode"], "llvm_sancov")
            self.assertEqual(len(app_res["findings"]), 1)
            self.assertTrue(app_res.get("untaken_frontier"))
            self.assertTrue(any("NEVER_MATCHES_FRONTIER_999" in (b.get("clues") or []) for b in app_res["untaken_frontier"]))
            report_md = (run_dir / "report.md").read_text()
            self.assertIn("## Untaken frontier branches", report_md)
            self.assertIn("NEVER_MATCHES_FRONTIER_999", report_md)
            rep = run_cli("reproduce", app_res["findings"][0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_ast_schema_guided_json_commands(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:encoding/json"
import "core:os"

Op :: enum {
	Boot,
	Arm,
	Trigger,
}

Cmd :: struct {
	op:   Op,
	slot: int,
}

main :: proc() {
	if len(os.args) < 2 { os.exit(1) }
	data, err := os.read_entire_file(os.args[1], context.allocator)
	if err != nil { os.exit(1) }
	defer delete(data)
	cmds: []Cmd
	if json.unmarshal(data, &cmds) != nil { os.exit(1) }
	armed := false
	for c in cmds {
		if c.op == .Arm {
			armed = true
		} else if c.op == .Trigger && armed {
			assert(false, "schema-guided json command sequence bug")
		}
	}
}
''',
                "odin-fuzz.json": json.dumps({
                    "applications": [{
                        "path": "src",
                        "name": "schema-cmd",
                        "args": ["{file}"],
                        "files": ["commands.json"],
                    }]
                }),
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "25", "--max-cases", "120", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            app_res = report["applications"][0]
            self.assertEqual(len(app_res["findings"]), 1)
            rep = run_cli("reproduce", app_res["findings"][0]["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_confirmed_finding_minimization_and_persistent_corpus(self):
        # 1. Persistent corpus across runs (--corpus-dir).
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work1 = Path(td) / "work1"
            work2 = Path(td) / "work2"
            corpus = Path(td) / "corpus"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"

main :: proc() {
	if len(os.args) < 2 { os.exit(1) }
	if os.args[1] == "STAGE_ALPHA" {
		if len(os.args) >= 3 && os.args[2] == "STAGE_BETA" {
			os.exit(0)
		}
		os.exit(0)
	}
	os.exit(1)
}
''',
            })
            res1 = run_cli("explore", proj, "--work-dir", work1, "--corpus-dir", corpus, "--budget", "15", "--max-cases", "40", "--seed", "1")
            self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)
            _, rep1 = latest_report(work1)
            app1 = rep1["applications"][0]
            self.assertGreater(app1["corpus_saved"], 0)
            self.assertEqual(app1["corpus_loaded"], 0)

            # A corrupt corpus entry with non-string base64 field must be skipped, not abort explore.
            app_corpus_dir = next(corpus.iterdir())
            (app_corpus_dir / "corrupt.json").write_text(json.dumps({"argv": [], "stdin": 123, "files": {}, "environment": {}}), encoding="utf-8")

            res2 = run_cli("explore", proj, "--work-dir", work2, "--corpus-dir", corpus, "--budget", "15", "--max-cases", "15", "--seed", "99")
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            _, rep2 = latest_report(work2)
            app2 = rep2["applications"][0]
            self.assertEqual(app2["corpus_loaded"], app1["corpus_saved"])
            self.assertGreaterEqual(app2["first_party_edges_hit"], app1["first_party_edges_hit"])

        # 2. Input shrinking on confirmed finding removes unused files/args/env and still reproduces.
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"

main :: proc() {
	_ = os.get_env("EXTRA_ENV", context.allocator)
	for a in os.args[1:] {
		if a == "BOOM" {
			assert(false, "shrinkable finding")
		}
	}
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "40", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            finding = report["applications"][0]["findings"][0]
            case_data = json.loads((Path(finding["directory"]) / "case.json").read_text())
            self.assertEqual(len(case_data["steps"]), 1)
            self.assertEqual(case_data["steps"][0]["argv"], ["BOOM"])
            self.assertEqual(case_data["steps"][0]["files"], {})
            self.assertEqual(case_data["steps"][0]["environment"], {})
            self.assertEqual(case_data["steps"][0]["stdin"], "")
            rep = run_cli("reproduce", finding["directory"])
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

    def test_trust_boundary_hardening_replay_symlinks_ipc_cov_and_sandbox(self):
        import shutil
        import signal
        import socket
        import threading
        sys.path.insert(0, str(ROOT / "tool"))
        import odin_fuzz

        # 1. reproduce must reject symlinked replay/, finding.json, or case.json without touching targets.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td).resolve()
            proj = td / "proj"
            work = td / "work"
            victim_dir = td / "victim_dir"
            victim_dir.mkdir()
            victim_file = victim_dir / "keep.txt"
            victim_file.write_text("DO_NOT_DELETE", encoding="utf-8")
            write_files(proj, {"src/main.odin": 'package app\nmain :: proc() { assert(false, "boom") }\n'})
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "10", "--max-cases", "5")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            _, report = latest_report(work)
            fdir = Path(report["applications"][0]["findings"][0]["directory"])

            replay_link = fdir / "replay"
            os.symlink(victim_dir, replay_link)
            r_replay = run_cli("reproduce", fdir)
            self.assertEqual(r_replay.returncode, 2, r_replay.stdout + r_replay.stderr)
            self.assertTrue(victim_file.is_file())
            self.assertEqual(victim_file.read_text(encoding="utf-8"), "DO_NOT_DELETE")
            replay_link.unlink()

            orig_case = (fdir / "case.json").read_bytes()
            ext_case = td / "ext_case.json"
            ext_case.write_bytes(orig_case)
            (fdir / "case.json").unlink()
            os.symlink(ext_case, fdir / "case.json")
            self.assertEqual(run_cli("reproduce", fdir).returncode, 2)
            (fdir / "case.json").unlink()
            (fdir / "case.json").write_bytes(orig_case)

            orig_meta = (fdir / "finding.json").read_bytes()
            ext_meta = td / "ext_finding.json"
            ext_meta.write_bytes(orig_meta)
            (fdir / "finding.json").unlink()
            os.symlink(ext_meta, fdir / "finding.json")
            self.assertEqual(run_cli("reproduce", fdir).returncode, 2)
            (fdir / "finding.json").unlink()
            (fdir / "finding.json").write_bytes(orig_meta)
            self.assertEqual(run_cli("reproduce", fdir).returncode, 1)

        # 2. read_coverage(workspace=...) must refuse symlinked intermediate .tmp directory.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td).resolve()
            ws = td / "ws"
            ws.mkdir()
            ext_dir = td / "ext_cov"
            ext_dir.mkdir()
            # Minimal valid OFC2 header + 1 edge record.
            import struct
            ofc2 = b"OFC2" + struct.pack("<III", 1, 0, 0) + struct.pack("<IQB", 1, 0x1000, 1)
            (ext_dir / "cov-0.bin").write_bytes(ofc2)
            os.symlink(ext_dir, ws / ".tmp")
            cov = odin_fuzz.read_coverage(ws / ".tmp" / "cov-0.bin", [], [], workspace=ws)
            self.assertEqual(cov["edges"], set())

        # 3. local_ipc client role must not connect through a target-created symlink to an external Unix socket,
        #    and must survive a target-created directory at sock_path across steps.
        short_base = Path(tempfile.mkdtemp(prefix="ofz_ipcsym_", dir="/tmp"))
        try:
            ext_sock = short_base / "host.sock"
            received = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(ext_sock))
            srv.listen(2)
            srv.settimeout(0.1)
            stop_srv = threading.Event()

            def accept_loop():
                while not stop_srv.is_set():
                    try:
                        conn, _ = srv.accept()
                    except (TimeoutError, socket.timeout):
                        continue
                    except OSError:
                        break
                    try:
                        received.append(conn.recv(256))
                    finally:
                        conn.close()

            t = threading.Thread(target=accept_loop, daemon=True)
            t.start()
            try:
                proj = short_base / "p"
                work = short_base / "w"
                write_files(proj, {
                    "src/main.odin": f'''package app
import "core:os"
import "core:sys/posix"
main :: proc() {{
	sock_path, ok := os.lookup_env("S", context.allocator)
	if !ok {{ os.exit(1) }}
	if len(os.args) > 1 && os.args[1] == "dir" {{
		_ = posix.mkdir(strings_clone_c(sock_path), {{.IRUSR, .IWUSR, .IXUSR}})
		return
	}}
	_ = posix.symlink({json.dumps(str(ext_sock))}, strings_clone_c(sock_path))
	// Give the host poll thread time to notice the symlink if it were vulnerable.
	ts := posix.timespec{{tv_sec = 0, tv_nsec = 150_000_000}}
	_ = posix.nanosleep(&ts, nil)
}}
strings_clone_c :: proc(s: string) -> cstring {{
	buf := make([]u8, len(s) + 1)
	copy(buf, s)
	return cstring(raw_data(buf))
}}
''',
                })
                chain = odin_fuzz.toolchain()
                initial = work / "initial"
                odin_fuzz.snapshot_tree(proj, initial)
                odin_fuzz.build_application({"path": "src"}, initial, chain, odin_fuzz.project_settings(proj), work)
                env = {**odin_fuzz.BASE_ENV, "ASAN_OPTIONS": odin_fuzz.ASAN_OPTIONS}
                app_cfg = {"local_ipc": {"role": "client", "socket_env": "S"}}
                case = {
                    "steps": [
                        {"argv": ["dir"], "stdin": "", "files": {}, "environment": {}, "ipc_messages": [odin_fuzz.encode(b"SHOULD_NOT_ARRIVE")]},
                        {"argv": ["sym"], "stdin": "", "files": {}, "environment": {}, "ipc_messages": [odin_fuzz.encode(b"SHOULD_NOT_ARRIVE")]},
                    ]
                }
                res = odin_fuzz.execute_case(initial, case, work / "scratch", env, 5.0, app_cfg)
                self.assertEqual(res["returncode"], 0)
                self.assertEqual(received, [])

                # Replacing the entire socket directory must not redirect host cleanup or the next step.
                outside_dir = short_base / "outside"
                outside_dir.mkdir(mode=0o755)
                outside_file = outside_dir / "s"
                outside_file.write_text("KEEP", encoding="utf-8")
                outside_mode = outside_dir.stat().st_mode
                swap_scratch = short_base / "swap"
                with odin_fuzz.local_ipc_fixture({"role": "client"}, swap_scratch, [], 0.2) as (_, sock_dir):
                    sock_dir.rmdir()
                    sock_dir.symlink_to(outside_dir, target_is_directory=True)
                self.assertEqual(outside_file.read_text(encoding="utf-8"), "KEEP")
                self.assertEqual(outside_dir.stat().st_mode, outside_mode)
                with odin_fuzz.local_ipc_fixture({"role": "client"}, swap_scratch, [], 0.2) as (_, sock_dir):
                    self.assertFalse(sock_dir.is_symlink())
                self.assertEqual(outside_file.read_text(encoding="utf-8"), "KEEP")
            finally:
                stop_srv.set()
                srv.close()
                t.join(timeout=1.0)
        finally:
            shutil.rmtree(short_base, ignore_errors=True)

        # 4. Sandbox blocks cross-process signaling and external xattr reads.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td).resolve()
            ws = td / "ws"
            ws.mkdir()
            outside = td / "outside.txt"
            outside.write_text("x", encoding="utf-8")
            subprocess.run(["/usr/bin/xattr", "-w", "user.probe", "SECRET_XATTR", str(outside)], check=True)
            sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
            try:
                profile = odin_fuzz.sandbox_profile(ws)
                probe = (
                    "import ctypes, os, signal, sys\n"
                    f"try:\n os.kill({sleeper.pid}, signal.SIGTERM)\n sys.exit(10)\nexcept PermissionError:\n pass\n"
                    "libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)\n"
                    "buf = ctypes.create_string_buffer(64)\n"
                    f"n = libc.getxattr({str(outside)!r}.encode(), b'user.probe', buf, 64, 0, 0)\n"
                    "sys.exit(11 if n >= 0 else 0)\n"
                )
                r = subprocess.run(["/usr/bin/sandbox-exec", "-p", profile, sys.executable, "-c", probe],
                                   cwd=ws, capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIsNone(sleeper.poll())
            finally:
                if sleeper.poll() is None:
                    sleeper.kill()
                    sleeper.wait()

    def test_summary_json_clean_finding_and_error_runs(self):
        required_app_keys = {
            "name", "path", "status", "finding_count", "executions", "coverage_mode",
            "first_party_edges_hit", "corpus_loaded", "corpus_saved",
            "frontier_branches_remaining", "ordinary_or_unclassified_exits",
            "timeouts", "workspace_errors", "unconfirmed_withheld",
        }
        forbidden_tokens = (
            "SEGV", "_heap_free", "ASAN_OPTIONS", "UBSAN_OPTIONS",
            "AddressSanitizer", "heap-use-after-free", "PAYLOAD_MARKER_999",
            "SECRET_UNTAKEN_CLUE", "#0 0x", "SUMMARY:",
        )

        # 1. Clean run writes summary.json with status "ok" and high-level metrics only.
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            corpus = Path(td) / "corpus"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
main :: proc() {
	if len(os.args) > 10 && os.args[1] == "SECRET_UNTAKEN_CLUE" {
		os.exit(0)
	}
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--corpus-dir", corpus, "--budget", "10", "--max-cases", "12", "--seed", "1")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            run_dir, _ = latest_report(work)
            summary_path = run_dir / "summary.json"
            self.assertTrue(summary_path.is_file())
            self.assertIn(f"Summary: {summary_path}", res.stdout)
            summary_text = summary_path.read_text(encoding="utf-8")
            for token in forbidden_tokens:
                self.assertNotIn(token, summary_text)
                self.assertNotIn(token, res.stdout)
            summary = json.loads(summary_text)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["finding_count"], 0)
            self.assertEqual(summary["finding_dirs"], [])
            self.assertEqual(summary["run_directory"], str(run_dir))
            self.assertEqual(summary["report_md"], str(run_dir / "report.md"))
            self.assertEqual(summary["report_json"], str(run_dir / "report.json"))
            self.assertEqual(len(summary["applications"]), 1)
            app_sum = summary["applications"][0]
            self.assertEqual(set(app_sum.keys()), required_app_keys)
            self.assertEqual(app_sum["status"], "explored")
            self.assertEqual(app_sum["finding_count"], 0)
            self.assertGreater(app_sum["executions"], 0)
            self.assertEqual(app_sum["coverage_mode"], "llvm_sancov")
            self.assertGreater(app_sum["first_party_edges_hit"], 0)
            self.assertEqual(app_sum["corpus_loaded"], 0)
            self.assertGreater(app_sum["corpus_saved"], 0)
            self.assertEqual(app_sum["timeouts"], 0)
            self.assertEqual(app_sum["unconfirmed_withheld"], 0)

        # 2. Confirmed ASan finding writes status "findings" without raw sanitizer sites or payloads,
        #    while keeping full diagnostics intact in report.md, report.json, and finding bundles.
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:fmt"
import "core:os"
main :: proc() {
	if len(os.args) < 2 || os.args[1] != "PAYLOAD_MARKER_999" {
		os.exit(1)
	}
	p := new(int)
	free(p)
	p^ = 42
	fmt.println(p^)
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "15", "--max-cases", "60", "--seed", "1")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            run_dir, report = latest_report(work)
            summary_path = run_dir / "summary.json"
            self.assertTrue(summary_path.is_file())
            self.assertIn(f"Summary: {summary_path}", res.stdout)
            summary_text = summary_path.read_text(encoding="utf-8")
            for token in forbidden_tokens:
                self.assertNotIn(token, summary_text)
                self.assertNotIn(token, res.stdout)
            summary = json.loads(summary_text)
            self.assertEqual(summary["status"], "findings")
            self.assertEqual(summary["finding_count"], 1)
            self.assertEqual(len(summary["finding_dirs"]), 1)
            fdir = Path(summary["finding_dirs"][0])
            self.assertTrue(fdir.is_dir())
            app_sum = summary["applications"][0]
            self.assertEqual(set(app_sum.keys()), required_app_keys)
            self.assertEqual(app_sum["status"], "explored")
            self.assertEqual(app_sum["finding_count"], 1)
            self.assertGreater(app_sum["executions"], 0)
            self.assertEqual(app_sum["coverage_mode"], "llvm_sancov")

            # Full diagnostics remain intact for humans and triage tools.
            finding = report["applications"][0]["findings"][0]
            self.assertEqual(finding["directory"], str(fdir))
            self.assertEqual(finding["kind"], "address_sanitizer")
            self.assertIn("heap-use-after-free", finding["site"])
            self.assertIn("heap-use-after-free", (run_dir / "report.md").read_text(encoding="utf-8"))
            self.assertTrue((fdir / "finding.json").is_file())
            self.assertTrue((fdir / "case.json").is_file())
            self.assertTrue((fdir / "REPLAY.md").is_file())
            self.assertIn("AddressSanitizer", (fdir / "observation-0-step-0.stderr").read_text(encoding="utf-8"))
            rep = run_cli("reproduce", fdir)
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)

        # 3. Unsupported app writes status "error" with safe default counts.
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import rl "vendor:raylib"
main :: proc() {
	_ = rl.WindowShouldClose()
}
''',
            })
            res = run_cli("explore", proj, "--work-dir", work, "--budget", "5", "--max-cases", "5")
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            run_dir, _ = latest_report(work)
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "error")
            self.assertEqual(summary["finding_count"], 0)
            self.assertEqual(summary["finding_dirs"], [])
            app_sum = summary["applications"][0]
            self.assertEqual(set(app_sum.keys()), required_app_keys)
            self.assertEqual(app_sum["status"], "unsupported")
            self.assertEqual(app_sum["executions"], 0)
            self.assertEqual(app_sum["coverage_mode"], "none")
            self.assertEqual(app_sum["ordinary_or_unclassified_exits"], 0)
            self.assertEqual(app_sum["workspace_errors"], 0)

    def test_standalone_toolchain_sandbox_and_scanner_resolution(self):
        from unittest import mock
        sys.path.insert(0, str(ROOT / "tool"))
        import odin_fuzz

        # 1. Offline toolchain lock pin check succeeds without network.
        lock_check = subprocess.run(
            [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(lock_check.returncode, 0, lock_check.stdout + lock_check.stderr)
        self.assertIn("odin: pinned", lock_check.stdout)
        self.assertIn("llvm: Homebrew", lock_check.stdout)

        # 2. Seatbelt profile excludes /nix/store, permits extra_read_paths, and BASE_ENV is minimal OS PATH.
        with tempfile.TemporaryDirectory() as td:
            llvm_root = Path(td) / "llvm-20"
            llvm_root.mkdir()
            profile = odin_fuzz.sandbox_profile(Path(td), extra_read_paths=(llvm_root,))
            self.assertNotIn("/nix/store", profile)
            self.assertIn(f'(subpath "{llvm_root.resolve()}")', profile)
            self.assertNotIn("/opt/homebrew", odin_fuzz.BASE_ENV["PATH"])
            self.assertNotIn("/usr/local", odin_fuzz.BASE_ENV["PATH"])

        # 3. Standalone toolchain & scanner contract with harmless stand-ins.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            odin_bin = root / "odin-20" / "odin"
            llvm20_bin = root / "llvm-20" / "bin"
            llvm22_bin = root / "llvm-22" / "bin"
            apple_bin = root / "apple" / "bin"
            sdk_dir = root / "MacOSX.sdk"
            for d in (odin_bin.parent, llvm20_bin, llvm22_bin, apple_bin, sdk_dir):
                d.mkdir(parents=True)
            odin_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            odin_bin.chmod(0o755)
            for d in (llvm20_bin, llvm22_bin, apple_bin):
                for name in ("clang", "llvm-symbolizer", "dsymutil", "llvm-nm"):
                    p = d / name
                    p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    p.chmod(0o755)
            prebuilt_scan = root / "prebuilt-scan"
            prebuilt_scan.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            prebuilt_scan.chmod(0o755)

            def fake_check_output(cmd, **kwargs):
                exe = str(cmd[0])
                if len(cmd) > 1 and cmd[1] == "report":
                    return "Backend: LLVM 20.1.8\n"
                if exe.startswith(str(llvm20_bin)):
                    return "clang version 20.1.8\n" if exe.endswith("clang") else "LLVM version 20.1.8\n"
                if exe.startswith(str(llvm22_bin)):
                    return "clang version 22.1.8\n" if exe.endswith("clang") else "LLVM version 22.1.8\n"
                return "Apple clang version 21.0.0\n"

            with mock.patch.object(odin_fuzz.subprocess, "check_output", side_effect=fake_check_output):
                # Strict ODIN_FUZZ_LLVM_BIN match succeeds.
                env_ok = {
                    "ODIN": str(odin_bin),
                    "ODIN_FUZZ_LLVM_BIN": str(llvm20_bin),
                    "SDKROOT": str(sdk_dir),
                    "ODIN_FUZZ_SCANNER": str(prebuilt_scan),
                }
                with mock.patch.dict(os.environ, env_ok, clear=False):
                    chain = odin_fuzz.toolchain()
                    self.assertEqual(chain["odin"], str(odin_bin))
                    self.assertEqual(chain["llvm_major"], "20")
                    self.assertEqual(chain["clang"], str(llvm20_bin / "clang"))
                    self.assertEqual(chain["symbolizer"], str(llvm20_bin / "llvm-symbolizer"))
                    self.assertEqual(chain["dsymutil"], str(llvm20_bin / "dsymutil"))
                    self.assertEqual(chain["nm"], str(llvm20_bin / "llvm-nm"))
                    self.assertEqual(chain["sdk"], str(sdk_dir))
                    self.assertEqual(odin_fuzz.scanner(chain, thread_count=1), prebuilt_scan)

                # Mismatched LLVM major in ODIN_FUZZ_LLVM_BIN fails closed.
                with mock.patch.dict(os.environ, {**env_ok, "ODIN_FUZZ_LLVM_BIN": str(llvm22_bin)}, clear=False):
                    with self.assertRaises(odin_fuzz.ToolError):
                        odin_fuzz.toolchain()

                # Apple clang fails closed.
                with mock.patch.dict(os.environ, {**env_ok, "ODIN_FUZZ_LLVM_BIN": str(apple_bin)}, clear=False):
                    with self.assertRaises(odin_fuzz.ToolError):
                        odin_fuzz.toolchain()

                # Non-executable ODIN_FUZZ_SCANNER fails closed.
                bad_scan = root / "missing-scan"
                with mock.patch.dict(os.environ, {**env_ok, "ODIN_FUZZ_SCANNER": str(bad_scan)}, clear=False):
                    with self.assertRaises(odin_fuzz.ToolError):
                        odin_fuzz.scanner(chain, thread_count=1)

    def test_check_deps_offline_staged_and_provider_checks(self):
        import contextlib
        import importlib.machinery
        import importlib.util
        import io

        loader = importlib.machinery.SourceFileLoader("check_deps_mod", str(ROOT / "tool" / "check-deps"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        check_deps = importlib.util.module_from_spec(spec)
        loader.exec_module(check_deps)

        lock_text = (ROOT / "toolchain.lock.json").read_text(encoding="utf-8")
        odin_path_text = (ROOT / "tool" / "odin-path").read_text(encoding="utf-8")
        lock_data = json.loads(lock_text)

        # 1. Offline mode ignores ambient overrides and needs no installed compiler or PATH.
        hostile_env = {
            "PATH": "",
            "ODIN": "/nonexistent/odin",
            "ODIN_ROOT": "/nonexistent/odin-root",
            "ODIN_FUZZ_LLVM_BIN": "/nonexistent/llvm/bin",
            "ODIN_FUZZ_LLD_BIN": "/nonexistent/lld/bin",
            "SDKROOT": "/nonexistent/MacOSX.sdk",
            "DEVELOPER_DIR": "/nonexistent/clt",
        }
        offline = subprocess.run(
            [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline"],
            env=hostile_env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(offline.returncode, 0, offline.stdout + offline.stderr)
        self.assertIn("runtime minimums: LLVM 22 >= 22.1.8, LLVM 23 >= 23.1.7", offline.stdout)
        self.assertIn("homebrew/llvm: pinned 23.1.8 revision 0", offline.stdout)
        self.assertIn("homebrew/lld: pinned 23.1.8 revision 0", offline.stdout)

        # 2. Drift, selector SHA256 & source identity validation against tool/odin-path fails closed.
        bad_cases = [
            (json.dumps({**lock_data, "odin": {**lock_data["odin"], "commit": "0" * 40}}), odin_path_text),
            (json.dumps({**lock_data, "odin": {**lock_data["odin"], "sha256": "1" * 64}}), odin_path_text),
            (json.dumps({**lock_data, "odin": {**lock_data["odin"], "repository": "evil/Odin", "url": f"https://codeload.github.com/evil/Odin/tar.gz/{lock_data['odin']['commit']}"}}), odin_path_text),
            (json.dumps({**lock_data, "llvm": {**lock_data["llvm"], "pins": {**lock_data["llvm"]["pins"], "llvm": {"formula": "llvm", "version": "23.1.7", "revision": 0}}}}), odin_path_text),
            (json.dumps({**lock_data, "llvm": {**lock_data["llvm"], "pins": {**lock_data["llvm"]["pins"], "lld": {"formula": "lld", "version": "23.1.7", "revision": 0}}}}), odin_path_text),
            (json.dumps({**lock_data, "llvm": {**lock_data["llvm"], "pins": {**lock_data["llvm"]["pins"], "llvm": {"formula": "llvm", "version": "23.1.8", "revision": True}}}}), odin_path_text),
            (json.dumps({**lock_data, "llvm": {**lock_data["llvm"], "pins": {**lock_data["llvm"]["pins"], "llvm": {"formula": "llvm", "version": "23.1.6", "revision": 0}}}}), odin_path_text),
            (lock_text, odin_path_text.replace("codeload.github.com/odin-lang/Odin", "codeload.github.com/other/Odin")),
            (lock_text, odin_path_text.replace("Homebrew LLD 23.1.8", "Homebrew LLD 23.1.7")),
            (lock_text, odin_path_text.replace("GIT_DATE=2026-12", "GIT_DATE=2026-11")),
            (lock_text, odin_path_text + "# tampered selector\n"),
        ]
        for bad_lock, bad_script in bad_cases:
            with self.assertRaises(ValueError):
                check_deps.validate_lock(bad_lock, bad_script)

        # 3. --offline --staged uses only Git index blobs, catches partial staging, and enforces GIT_NO_LAZY_FETCH=1.
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            subprocess.run(["/usr/bin/git", "init", "-q", str(repo)], check=True)
            (repo / "tool").mkdir()
            (repo / ".githooks").mkdir()
            (repo / "toolchain.lock.json").write_text(lock_text, encoding="utf-8")
            (repo / "tool" / "odin-path").write_text(odin_path_text, encoding="utf-8")
            (repo / "tool" / "odin-path").chmod(0o755)
            for rel in ("LICENSE", ".gitignore", ".gitattributes", "tool/check-publication", "tool/check-deps", ".githooks/pre-commit"):
                dst = repo / rel
                dst.write_bytes((ROOT / rel).read_bytes())
                if rel.startswith(("tool/", ".githooks/")):
                    dst.chmod(0o755)
            disp_index = Path(td) / "disposable.index"
            git_setup_env = {**os.environ, "GIT_INDEX_FILE": str(disp_index)}
            git_env = {**hostile_env, "GIT_INDEX_FILE": str(disp_index)}
            staged_files = [
                "LICENSE", ".gitignore", ".gitattributes",
                "toolchain.lock.json", "tool/odin-path",
            ]
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", *staged_files], env=git_setup_env, check=True)

            # Corrupt worktree after staging; --staged must still pass using index blobs and modes only.
            (repo / "toolchain.lock.json").write_text("{broken", encoding="utf-8")
            (repo / "tool" / "odin-path").write_text("not python (", encoding="utf-8")
            (repo / "tool" / "odin-path").chmod(0o644)
            ok_staged = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", "--staged", str(repo)],
                env=git_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(ok_staged.returncode, 0, ok_staged.stdout + ok_staged.stderr)
            self.assertEqual(ok_staged.stderr, "")
            self.assertIn("staged index", ok_staged.stdout)

            # Verify GIT_NO_LAZY_FETCH=1 is forced (overriding ambient 0) for direct staged checks and pre-commit hook.
            fake_bin = Path(td) / "bin"
            fake_bin.mkdir()
            git_log = Path(td) / "git-lazy.log"
            git_shim = fake_bin / "git"
            git_shim.write_text(
                "#!/bin/sh\n"
                'printf "%s|%s\\n" "${GIT_NO_LAZY_FETCH-unset}" "$*" >> "$GIT_LAZY_LOG"\n'
                'exec /usr/bin/git "$@"\n',
                encoding="utf-8",
            )
            git_shim.chmod(0o755)
            shim_env = {
                "PATH": f"{fake_bin}:{Path(sys.executable).parent}:/usr/bin:/bin",
                "HOME": os.environ.get("HOME", td),
                "GIT_INDEX_FILE": str(disp_index),
                "GIT_NO_LAZY_FETCH": "0",
                "GIT_LAZY_LOG": str(git_log),
            }
            for label, cmd, cwd in (
                ("check-deps", [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", "--staged", str(repo)], None),
                ("check-publication", [sys.executable, "-I", str(ROOT / "tool" / "check-publication"), "--staged", str(repo)], None),
                ("pre-commit", ["/bin/sh", str(repo / ".githooks" / "pre-commit")], repo),
            ):
                git_log.write_text("", encoding="utf-8")
                res = subprocess.run(cmd, cwd=cwd, env=shim_env, capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 0, f"{label}: {res.stdout}{res.stderr}")
                lines = [line for line in git_log.read_text(encoding="utf-8").splitlines() if line]
                self.assertTrue(lines, f"{label}: expected logged git invocations")
                for line in lines:
                    self.assertTrue(line.startswith("1|"), f"{label}: missing GIT_NO_LAZY_FETCH=1 in {line}")
                self.assertTrue(any("cat-file" in line for line in lines), f"{label}: expected cat-file call")

            # Real Git partial-clone promisor check: missing indexed blob must fail closed without invoking uploadpack.
            promisor_repo = Path(td) / "promisor-repo"
            promisor_repo.mkdir()
            subprocess.run(["/usr/bin/git", "init", "-q", str(promisor_repo)], check=True)
            (promisor_repo / "tool").mkdir()
            for rel in staged_files:
                dst = promisor_repo / rel
                dst.write_bytes((ROOT / rel).read_bytes())
                if rel == "tool/odin-path":
                    dst.chmod(0o755)
            promisor_index = Path(td) / "promisor.index"
            promisor_setup_env = {**os.environ, "GIT_INDEX_FILE": str(promisor_index)}
            subprocess.run(["/usr/bin/git", "-C", str(promisor_repo), "add", *staged_files], env=promisor_setup_env, check=True)
            lock_oid = subprocess.check_output(
                ["/usr/bin/git", "-C", str(promisor_repo), "ls-files", "--stage", "--", "toolchain.lock.json"],
                env=promisor_setup_env, text=True,
            ).split()[1]
            marker = Path(td) / "lazy-fetch-attempted"
            uploadpack = Path(td) / "fake-upload-pack"
            uploadpack.write_text(f"#!/bin/sh\necho fetched > {marker}\nexit 1\n", encoding="utf-8")
            uploadpack.chmod(0o755)
            for cfg in (
                ["config", "core.repositoryformatversion", "1"],
                ["config", "extensions.partialClone", "origin"],
                ["config", "remote.origin.url", str(repo)],
                ["config", "remote.origin.promisor", "true"],
                ["config", "remote.origin.uploadpack", str(uploadpack)],
            ):
                subprocess.run(["/usr/bin/git", "-C", str(promisor_repo), *cfg], check=True)
            obj_path = promisor_repo / ".git" / "objects" / lock_oid[:2] / lock_oid[2:]
            obj_path.chmod(0o644)
            obj_path.unlink()
            promisor_env = {
                "PATH": "/usr/bin:/bin",
                "HOME": os.environ.get("HOME", td),
                "GIT_INDEX_FILE": str(promisor_index),
                "GIT_NO_LAZY_FETCH": "0",
            }
            for cmd in (
                [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", "--staged", str(promisor_repo)],
                [sys.executable, "-I", str(ROOT / "tool" / "check-publication"), "--staged", str(promisor_repo)],
            ):
                missing_res = subprocess.run(cmd, env=promisor_env, capture_output=True, text=True, timeout=15)
                self.assertEqual(missing_res.returncode, 2, missing_res.stdout + missing_res.stderr)
            self.assertFalse(marker.exists(), "lazy Git fetch was attempted despite GIT_NO_LAZY_FETCH=1")

            # Partial staging: stage older tool/odin-path (23.1.7) while lock is 23.1.8 in index, even with valid worktree.
            stale_odin_path = odin_path_text.replace("23.1.8", "23.1.7")
            (repo / "tool" / "odin-path").write_text(stale_odin_path, encoding="utf-8")
            (repo / "tool" / "odin-path").chmod(0o755)
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "tool/odin-path"], env=git_setup_env, check=True)
            (repo / "toolchain.lock.json").write_text(lock_text, encoding="utf-8")
            (repo / "tool" / "odin-path").write_text(odin_path_text, encoding="utf-8")
            bad_partial = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", "--staged", str(repo)],
                env=git_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(bad_partial.returncode, 2, bad_partial.stdout + bad_partial.stderr)
            self.assertIn("drift:", bad_partial.stderr)

            # Non-executable tool/odin-path must fail closed in both staged (100644) and working checks,
            # while toolchain.lock.json remains an ordinary non-executable regular file.
            (repo / "tool" / "odin-path").chmod(0o644)
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "tool/odin-path"], env=git_setup_env, check=True)
            (repo / "tool" / "odin-path").chmod(0o755)
            bad_staged_mode = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", "--staged", str(repo)],
                env=git_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(bad_staged_mode.returncode, 2, bad_staged_mode.stdout + bad_staged_mode.stderr)
            self.assertIn("executable", bad_staged_mode.stderr)
            ok_work_mode = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", str(repo)],
                env=hostile_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(ok_work_mode.returncode, 0, ok_work_mode.stdout + ok_work_mode.stderr)
            (repo / "tool" / "odin-path").chmod(0o644)
            bad_work_mode = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tool" / "check-deps"), "--offline", str(repo)],
                env=hostile_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(bad_work_mode.returncode, 2, bad_work_mode.stdout + bad_work_mode.stderr)
            self.assertIn("executable", bad_work_mode.stderr)

            # Publication guard blocks personal paths, .private/ pointers and agent-workflow leaks
            # while allowing portable examples and self-checking tool/check-publication without false findings.
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "tool/check-publication"], env=git_setup_env, check=True)
            (repo / "portable.txt").write_text("example: /Users/example/work /Users/shared/bin\n", encoding="utf-8")
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "portable.txt"], env=git_setup_env, check=True)
            ok_pub = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tool" / "check-publication"), "--staged", str(repo)],
                env=git_setup_env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(ok_pub.returncode, 0, ok_pub.stdout + ok_pub.stderr)
            for payload, expected_err in (
                ("/Users/" + "alice/repo\n", "personal machine path"),
                (".private/" + "AGENTS.md\n", "private pointer"),
                ("cross-" + "thread\n", "personal agent-workflow leak"),
            ):
                (repo / "leak.txt").write_text(payload, encoding="utf-8")
                subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "leak.txt"], env=git_setup_env, check=True)
                bad_pub = subprocess.run(
                    [sys.executable, "-I", str(ROOT / "tool" / "check-publication"), "--staged", str(repo)],
                    env=git_setup_env, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(bad_pub.returncode, 1, payload)
                self.assertIn(expected_err, bad_pub.stderr)

        # 4. Simulated online provider responses (no network; compares declared pins, not installed tools).
        def run_online(responses):
            seen_urls = []

            def fake_fetcher(url, headers=None):
                seen_urls.append(url)
                item = responses[url]
                if isinstance(item, Exception):
                    raise item
                return item

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = check_deps.main([], fetcher=fake_fetcher)
            return code, out.getvalue(), err.getvalue(), seen_urls

        odin_url = "https://api.github.com/repos/odin-lang/Odin/releases/latest"
        llvm_url = "https://formulae.brew.sh/api/formula/llvm.json"
        lld_url = "https://formulae.brew.sh/api/formula/lld.json"

        # 4a. Exact match across Odin, Homebrew llvm, and Homebrew lld (no GitHub llvm-project call).
        code, out, err, urls = run_online({
            odin_url: {"tag_name": "dev-2026-12"},
            llvm_url: {"name": "llvm", "versions": {"stable": "23.1.8"}, "revision": 0},
            lld_url: {"name": "lld", "versions": {"stable": "23.1.8"}, "revision": 0},
        })
        self.assertEqual(code, 0, out + err)
        self.assertEqual(err, "")
        self.assertEqual(urls, [odin_url, llvm_url, lld_url])
        self.assertIn("odin: current", out)
        self.assertIn("homebrew/llvm: current (23.1.8 revision 0)", out)
        self.assertIn("homebrew/lld: current (23.1.8 revision 0)", out)

        # 4b. Revision-only rebuild on llvm while lld matches -> independent coordinated hold vs match.
        code, out, err, _ = run_online({
            odin_url: {"tag_name": "dev-2026-12"},
            llvm_url: {"name": "llvm", "versions": {"stable": "23.1.8"}, "revision": 1},
            lld_url: {"name": "lld", "versions": {"stable": "23.1.8"}, "revision": 0},
        })
        self.assertEqual(code, 0, out + err)
        self.assertEqual(err, "")
        self.assertIn("homebrew/llvm: hold - revision-only rebuild available (23.1.8 revision 1; pinned 23.1.8 revision 0;", out)
        self.assertIn("homebrew/lld: current (23.1.8 revision 0)", out)

        # 4c. Major version change on llvm and patch change on lld -> distinct holds.
        code, out, err, _ = run_online({
            odin_url: {"tag_name": "dev-2027-01"},
            llvm_url: {"name": "llvm", "versions": {"stable": "24.1.0"}, "revision": 0},
            lld_url: {"name": "lld", "versions": {"stable": "23.1.9"}, "revision": 0},
        })
        self.assertEqual(code, 0, out + err)
        self.assertIn("odin: upstream available dev-2027-01", out)
        self.assertIn("homebrew/llvm: hold - major version 24.1.0 revision 0 available", out)
        self.assertIn("homebrew/lld: hold - version 23.1.9 revision 0 available", out)

        # 4d. Lookup error on lld returns nonzero while llvm still reports independently.
        code, out, err, _ = run_online({
            odin_url: {"tag_name": "dev-2026-12"},
            llvm_url: {"name": "llvm", "versions": {"stable": "23.1.8"}, "revision": 0},
            lld_url: OSError("simulated timeout"),
        })
        self.assertEqual(code, 1)
        self.assertIn("homebrew/llvm: current (23.1.8 revision 0)", out)
        self.assertIn("homebrew/lld: lookup error: simulated timeout", err)

        # 4e. Invalid/boolean revision fails closed with nonzero lookup error.
        code, out, err, _ = run_online({
            odin_url: {"tag_name": "dev-2026-12"},
            llvm_url: {"name": "llvm", "versions": {"stable": "23.1.8"}, "revision": True},
            lld_url: {"name": "lld", "versions": {"stable": "23.1.8"}, "revision": 0},
        })
        self.assertEqual(code, 1)
        self.assertIn("homebrew/llvm: lookup error:", err)
        self.assertIn("homebrew/lld: current (23.1.8 revision 0)", out)

    def test_explore_thread_count_option_validation_and_forwarding(self):
        from unittest import mock
        sys.path.insert(0, str(ROOT / "tool"))
        import odin_fuzz

        # 1. Stand-in proof: build_application forwards -thread-count:1 and -isysroot in LLVM-IR and fallback builds,
        #    retaining all flags, and rejects non-positive thread counts.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            initial = root / "initial"
            (initial / "src").mkdir(parents=True)
            build_dir = root / "build"
            build_dir.mkdir()
            settings = {"collections": {"shared": "shared"}, "odin_flags": ["-define:FOO=1"], "linker_flags": []}
            chain = {"odin": "/opt/fake/bin/odin", "clang": "/opt/fake/bin/clang", "nm": None, "sdk": "/fake/MacOSX.sdk"}

            with self.assertRaises(odin_fuzz.ToolError):
                odin_fuzz.build_application({"path": "src"}, initial, chain, settings, build_dir, thread_count=0)
            with self.assertRaises(odin_fuzz.ToolError):
                odin_fuzz.build_application({"path": "src"}, initial, chain, settings, build_dir, thread_count=-1)

            seen_cmds = []

            def fake_run(cmd, **kwargs):
                seen_cmds.append([str(x) for x in cmd])
                # Force IR build to return nonzero on first call so fallback path is also exercised.
                if "-build-mode:llvm-ir" in cmd:
                    return {"returncode": 1, "stderr_log": str(build_dir / "coverage-ir.stderr")}
                out_flag = next(str(x) for x in cmd if str(x).startswith("-out:"))
                out_path = Path(out_flag.split(":", 1)[1])
                out_path.write_bytes(b"fake")
                return {"returncode": 0, "stderr_log": str(build_dir / "build.stderr")}

            with mock.patch.object(odin_fuzz, "run", side_effect=fake_run):
                info = odin_fuzz.build_application({"path": "src"}, initial, chain, settings, build_dir, thread_count=1)
            self.assertEqual(info["coverage_mode"], "none")
            self.assertEqual(len(seen_cmds), 2)
            for cmd in seen_cmds:
                self.assertIn("-thread-count:1", cmd)
                self.assertNotIn("-thread-count:2", cmd)
                self.assertIn("-debug", cmd)
                self.assertIn("-sanitize:address", cmd)
                self.assertIn("-define:FOO=1", cmd)
            self.assertIn("-build-mode:llvm-ir", seen_cmds[0])
            self.assertIn("-use-single-module", seen_cmds[0])

        # 2. Live CLI validation & real single-thread target compilation with LLVM SanitizerCoverage.
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {
                "src/main.odin": '''package app
import "core:os"
main :: proc() {
	if len(os.args) > 1 && os.args[1] == "ok" {
		os.exit(0)
	}
}
''',
            })
            bad0 = run_cli("explore", proj, "--work-dir", work, "--thread-count", "0")
            self.assertEqual(bad0.returncode, 2, bad0.stdout + bad0.stderr)
            bad_neg = run_cli("explore", proj, "--work-dir", work, "--thread-count", "-1")
            self.assertEqual(bad_neg.returncode, 2, bad_neg.stdout + bad_neg.stderr)
            bad_scan = run_cli("scan", proj, "--work-dir", work, "--thread-count", "0")
            self.assertEqual(bad_scan.returncode, 2, bad_scan.stdout + bad_scan.stderr)

            res = run_cli("explore", proj, "--work-dir", work, "--budget", "8", "--max-cases", "10", "--seed", "1", "--thread-count", "1")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            run_dir, _ = latest_report(work)
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["finding_count"], 0)
            self.assertEqual(summary["applications"][0]["coverage_mode"], "llvm_sancov")
            self.assertGreater(summary["applications"][0]["first_party_edges_hit"], 0)

    def test_scan_schema_tags_string_escapes_and_case_lines(self):
        source = r'''package fixture
import "core:os"

Mode :: enum {Boot, Run = 7}
Config :: struct {
	renamed: string `notjson:"wrong" json:"payload,omitempty"`,
	ordinary: int `notjson:"-"`,
	annotated: string `note:"has json:\"inside\"" json:"actual"`,
	skipped: int `json:"-"`,
	default_key: int `json:",omitempty"`,
	escaped: string "json:\x22hex_name\x22",
	mode: Mode,
}

main :: proc() {
	_, _ = os.lookup_env("APP\x5fMODE", context.allocator)
	_, _ = os.read_entire_file("config\x2ejson", context.allocator)
	if os.args[1] == "cmd\x2drun" {
		_ = "\U0001F680"
		_ = `raw\value`
		_ = "line\nvalue"
	}
	switch os.args[1] {
	case "first":
		_ = 1
	case "second":
		_ = 2
	}
}
'''
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "proj"
            work = Path(td) / "work"
            write_files(proj, {"main.odin": source})
            scan = run_cli("scan", proj, "--work-dir", work)
            self.assertEqual(scan.returncode, 0, scan.stderr)
            src = json.loads(scan.stdout)["sources"][0]
            self.assertEqual(src["error"], "")

            schema = next(s for s in src["structs"] if s["name"] == "Config")
            self.assertEqual(
                {f["name"]: f["type_name"] for f in schema["fields"]},
                {
                    "payload": "string",
                    "ordinary": "int",
                    "actual": "string",
                    "default_key": "int",
                    "hex_name": "string",
                    "mode": "Mode",
                },
            )
            self.assertEqual(src["enums"], [{"name": "Mode", "variants": ["Boot", "Run"]}])
            self.assertEqual(src["env_names"], ["APP_MODE"])
            self.assertEqual(src["filenames"], ["config.json"])
            self.assertTrue({"cmd-run", "🚀", r"raw\value", "line\nvalue"}.issubset(src["literals"]))

            if_branch = next(b for b in src["branches"] if b["kind"] == "if")
            self.assertEqual(if_branch["strings"], ["cmd-run"])

            cases = [b for b in src["branches"] if b["kind"] == "case"]
            expected_lines = [i for i, line in enumerate(source.splitlines(), 1) if line.strip().startswith("case ")]
            self.assertEqual([b["line"] for b in cases], expected_lines)
            self.assertEqual([b["body_start"] for b in cases], [line + 1 for line in expected_lines])
            self.assertEqual([b["strings"] for b in cases], [["first"], ["second"]])

    def test_library_path_rpath_dylib_explore_replay_and_sibling_denial(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            lib_dir = root / "external_libs"
            lib_dir.mkdir()
            sibling_secret = lib_dir / "sibling_secret.txt"
            sibling_secret.write_text("do-not-read\n", encoding="utf-8")
            probe_c = lib_dir / "probe.c"
            probe_c.write_text("int probe_value(void) { return 42; }\n", encoding="utf-8")
            probe_dylib = lib_dir / "libprobe.dylib"
            subprocess.check_call([
                "/usr/bin/clang", "-shared", "-install_name", "@rpath/libprobe.dylib",
                str(probe_c), "-o", str(probe_dylib),
            ])

            proj = root / "proj"
            work = root / "work"
            write_files(proj, {
                "odin-fuzz.json": json.dumps({"linker_flags": ["-lprobe"]}),
                "src/main.odin": f'''package app
import "core:os"

foreign import probe "system:probe"
foreign probe {{
	probe_value :: proc() -> i32 ---
}}

main :: proc() {{
	val := probe_value()
	if val != 42 {{
		os.exit(9)
	}}
	// Sibling file in the @rpath dylib directory must remain denied by Seatbelt.
	if _, err := os.read_entire_file("{sibling_secret}", context.allocator); err == nil {{
		assert(false, "sandbox unexpectedly allowed reading sibling file in rpath dir")
	}}
	if len(os.args) > 1 && os.args[1] == "--boom" {{
		assert(false, "rpath dylib boom")
	}}
}}
''',
            })
            explore_env = {**os.environ, "LIBRARY_PATH": str(lib_dir)}
            res = subprocess.run(
                [*CLI, "explore", str(proj), "--work-dir", str(work),
                 "--budget", "15", "--max-cases", "80", "--seed", "1", "--thread-count", "1"],
                cwd=ROOT, env=explore_env, capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            run_dir, report = latest_report(work)
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["applications"][0]["coverage_mode"], "llvm_sancov")
            self.assertGreater(summary["applications"][0]["first_party_edges_hit"], 0)
            findings = report["applications"][0]["findings"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["kind"], "runtime assertion")

            # Replay must work without LIBRARY_PATH set in the caller environment.
            replay_env = {k: v for k, v in os.environ.items() if k != "LIBRARY_PATH"}
            rep = subprocess.run(
                [*CLI, "reproduce", findings[0]["directory"]],
                cwd=ROOT, env=replay_env, capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(rep.returncode, 1, rep.stdout + rep.stderr)
            self.assertIn("Confirmed failure reproduced.", rep.stdout)


if __name__ == "__main__":
    unittest.main()
