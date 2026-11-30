import json
import os
import subprocess
import sys

import pytest
from click.testing import CliRunner

from ssl_check.cli import cli, main


@pytest.fixture
def runner():
    return CliRunner()


def _env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SSL_CHECK_", "NO_COLOR", "FORCE_COLOR"))}
    env.update(extra)
    return env


def test_help(runner):
    r = runner.invoke(cli, ["--help"])
    assert r.exit_code == 0
    assert "Exit-Codes" in r.output and "--warn" in r.output


def test_jsonl_ok_exit_0(runner, tls_server, pki):
    srv = tls_server(days_valid=100.5)
    r = runner.invoke(cli, [f"127.0.0.1:{srv.port}", "--cafile", str(pki.pem_path), "-f", "jsonl"], env=_env())
    assert r.exit_code == 0, r.output
    data = json.loads(r.stdout.strip())
    assert data["status"] == "ok" and data["days_remaining"] == 100
    assert "OK" in r.stderr  # Statuszeile auf stderr


def test_quiet_suppresses_stderr(runner, tls_server, pki):
    srv = tls_server(days_valid=100.5)
    r = runner.invoke(cli, [f"127.0.0.1:{srv.port}", "--cafile", str(pki.pem_path), "-f", "jsonl", "-q"], env=_env())
    assert r.exit_code == 0 and r.stderr == ""


def test_text_warning_exit_1(runner, tls_server, pki):
    srv = tls_server(days_valid=20.5)
    r = runner.invoke(cli, [f"127.0.0.1:{srv.port}", "--cafile", str(pki.pem_path), "-f", "text", "--no-color"], env=_env())
    assert r.exit_code == 1
    assert "WARNUNG" in r.stdout and "20 Tage" in r.stdout and "\x1b[" not in r.stdout


def test_force_color(runner, tls_server, pki):
    srv = tls_server(days_valid=3.5)
    r = runner.invoke(cli, [f"127.0.0.1:{srv.port}", "--cafile", str(pki.pem_path), "-f", "text"], env=_env(FORCE_COLOR="1"), color=True)
    assert r.exit_code == 2
    assert "\x1b[31m" in r.stdout


def test_env_thresholds(runner, tls_server, pki):
    srv = tls_server(days_valid=20.5)
    r = runner.invoke(
        cli, [f"127.0.0.1:{srv.port}", "-f", "jsonl", "-q"],
        env=_env(SSL_CHECK_WARN_DAYS="10", SSL_CHECK_CRITICAL_DAYS="5", SSL_CHECK_CAFILE=str(pki.pem_path)),
    )
    assert r.exit_code == 0 and json.loads(r.stdout)["status"] == "ok"


def test_stdin_multiple_preserves_order_and_aggregates(runner, tls_server, pki, free_port):
    ok = tls_server(days_valid=100.5, tag="ok")
    crit = tls_server(days_valid=2.5, tag="crit")
    stdin = f"# Kommentar\n127.0.0.1:{ok.port}\n\n127.0.0.1:{free_port}  # aus\n127.0.0.1:{crit.port}\n"
    r = runner.invoke(cli, ["-f", "jsonl", "-q", "--cafile", str(pki.pem_path)], input=stdin, env=_env())
    lines = [json.loads(line) for line in r.stdout.splitlines()]
    assert [d["status"] for d in lines] == ["ok", "error", "critical"]
    assert r.exit_code == 2


def test_only_error_exit_3(runner, free_port):
    r = runner.invoke(cli, [f"127.0.0.1:{free_port}", "-f", "jsonl", "-q", "-t", "2"], env=_env())
    assert r.exit_code == 3


def test_main_usage_errors_exit_64(capsys):
    assert main(["--warn", "5", "--critical", "10", "example.com"]) == 64
    assert main(["--format", "xml", "example.com"]) == 64
    assert main(["-", "example.com"]) == 64
    assert "Error" in capsys.readouterr().err


def test_main_help_and_version_exit_0(capsys):
    assert main(["--help"]) == 0
    assert main(["--version"]) == 0
    assert "1.0.0" in capsys.readouterr().out


def test_subprocess_pipe_mode_defaults_to_jsonl(tls_server, pki):
    """Echter Prozess: stdout ist eine Pipe → auto-Format jsonl."""
    srv = tls_server(days_valid=50.5)
    proc = subprocess.run(
        [sys.executable, "-m", "ssl_check", f"127.0.0.1:{srv.port}", "--cafile", str(pki.pem_path)],
        capture_output=True, text=True, env=_env(), timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["days_remaining"] == 50
    assert "50 Tage" in proc.stderr


def test_subprocess_no_input_tty_less_empty_stdin_is_usage_error():
    proc = subprocess.run(
        [sys.executable, "-m", "ssl_check"], input="", capture_output=True, text=True, env=_env(), timeout=30
    )
    assert proc.returncode == 64 and "keine Domains" in proc.stderr
