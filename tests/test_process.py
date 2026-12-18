import sys

from turboflash.core.process import run_process


def test_run_process_captures_output_and_exit_code():
    res = run_process([sys.executable, "-c", "import sys; print('hello'); print('oops', file=sys.stderr); sys.exit(3)"], timeout=15)
    assert res.ok is False
    assert res.returncode == 3
    assert "hello" in res.stdout
    assert "oops" in res.stderr


def test_run_process_timeout():
    res = run_process([sys.executable, "-c", "import time; time.sleep(3)"], timeout=0.2)
    assert res.timed_out is True
    assert res.ok is False


def test_run_process_missing_executable():
    res = run_process([r"Z:\definitely\not\a\real\program.exe"], timeout=2)
    assert res.error
    assert res.returncode is None
    assert res.ok is False


def test_run_process_handles_large_output_without_pipe_deadlock():
    res = run_process([sys.executable, "-c", "import sys; sys.stdout.write('x' * 300000); sys.stderr.write('e' * 50000)"], timeout=10)
    assert res.ok
    assert len(res.stdout) == 300000
    assert len(res.stderr) == 50000


def test_run_process_arguments_are_not_shell_interpreted(tmp_path):
    target = tmp_path / "a & b.txt"
    res = run_process([sys.executable, "-c", "import sys; print(sys.argv[1])", str(target)], timeout=10)
    assert res.ok
    assert res.stdout.strip() == str(target)
