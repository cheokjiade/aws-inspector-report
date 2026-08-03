import queue
import threading

from inspector_report.gui import redact, state as st, worker

COMPLETE_PASTE = (
    "export AWS_ACCESS_KEY_ID=ASIAEXAMPLE\n"
    "export AWS_SECRET_ACCESS_KEY=SUPERSECRETVALUE\n"
    "export AWS_SESSION_TOKEN=TOKENVALUE123\n"
    "export AWS_DEFAULT_REGION=us-east-1\n"
)


class _Result:
    def __init__(self, paths=(), issues=(), error=None):
        self.paths = list(paths)
        self.issues = list(issues)
        self.error = error

    @property
    def ok(self):
        return self.error is None


class _Event:
    def __init__(self, message, level="info"):
        self.env = ""
        self.phase = "run"
        self.level = level
        self.message = message


def _session(names=("prod",)):
    session = st.SessionState()
    for name in names:
        env = session.add_environment(name)
        env.apply_paste(COMPLETE_PASTE)
        env.mark_verified("111")
    return session


def _drain(q):
    items = []
    while True:
        try:
            items.append(q.get_nowait())
        except queue.Empty:
            return items


# --- redaction ---

def test_redactor_replaces_known_secrets():
    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    assert r.scrub("token=SUPERSECRETVALUE end") == "token=*** end"


def test_redactor_ignores_empty_and_short_values():
    r = redact.Redactor()
    r.add("")
    r.add("ab")
    assert r.scrub("ab cd") == "ab cd"


def test_redactor_clear_forgets_secrets():
    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    r.clear()
    assert r.scrub("SUPERSECRETVALUE") == "SUPERSECRETVALUE"


# --- worker ---

def test_worker_runs_each_environment_and_posts_a_terminal_event():
    session = _session(("dev", "prod"))
    q = queue.Queue()
    seen = []

    def fake_run(config, progress=None, cancel=None):
        seen.append(config.name)
        progress(_Event("working on {}".format(config.name)))
        return _Result(paths=["{}.xlsx".format(config.name)])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert seen == ["dev", "prod"]
    kinds = [kind for kind, _ in _drain(q)]
    assert kinds.count(worker.EVENT_ENV_STARTED) == 2
    assert kinds.count(worker.EVENT_ENV_FINISHED) == 2
    assert kinds[-1] == worker.EVENT_RUN_FINISHED


def test_worker_posts_terminal_event_even_when_the_run_raises():
    session = _session()
    q = queue.Queue()

    def exploding_run(config, progress=None, cancel=None):
        raise RuntimeError("boom")

    w = worker.RunWorker(session, q, run_callable=exploding_run)
    w.start(session.environments)
    w.join(timeout=5)

    kinds = [kind for kind, _ in _drain(q)]
    assert kinds[-1] == worker.EVENT_RUN_FINISHED
    assert w.is_running() is False


def test_unexpected_exception_marks_the_environment_failed():
    session = _session()
    q = queue.Queue()

    def exploding_run(config, progress=None, cancel=None):
        raise RuntimeError("boom")

    w = worker.RunWorker(session, q, run_callable=exploding_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert session.environments[0].status == st.FAILED
    assert "boom" in session.environments[0].status_detail


def test_cancel_while_idle_does_not_poison_the_next_run():
    session = _session()
    q = queue.Queue()
    calls = []

    def fake_run(config, progress=None, cancel=None):
        calls.append(config.name)
        return _Result()

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)
    w.cancel()                      # stray click, nothing running
    w.start(session.environments)
    w.join(timeout=5)
    assert calls == ["prod", "prod"]


def test_cancel_during_a_run_skips_the_remaining_environments():
    session = _session(("first", "second"))
    q = queue.Queue()
    started = []
    entered = threading.Event()
    release = threading.Event()

    def fake_run(config, progress=None, cancel=None):
        started.append(config.name)
        if config.name == "first":
            entered.set()
            release.wait(timeout=5)
        return _Result()

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    assert entered.wait(timeout=5)
    w.cancel()
    release.set()
    w.join(timeout=5)

    assert started == ["first"]
    summary = [p for kind, p in _drain(q) if kind == worker.EVENT_RUN_FINISHED][0]
    assert summary["cancelled"] is True
    assert summary["skipped"] == 1


def test_cancel_flag_is_passed_into_the_run():
    session = _session()
    q = queue.Queue()
    captured = {}

    def fake_run(config, progress=None, cancel=None):
        captured["cancel"] = cancel
        return _Result()

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)
    assert callable(captured["cancel"])
    assert captured["cancel"]() is False


def test_progress_messages_are_redacted():
    session = _session()
    q = queue.Queue()

    def leaky_run(config, progress=None, cancel=None):
        progress(_Event("token is SUPERSECRETVALUE"))
        return _Result()

    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    w = worker.RunWorker(session, q, run_callable=leaky_run, redactor=r)
    w.start(session.environments)
    w.join(timeout=5)

    messages = [payload["message"] for kind, payload in _drain(q) if kind == worker.EVENT_PROGRESS]
    assert any("***" in m for m in messages)
    assert not any("SUPERSECRETVALUE" in m for m in messages)


def test_environment_status_moves_running_then_finished():
    session = _session()
    q = queue.Queue()
    observed = []

    def fake_run(config, progress=None, cancel=None):
        observed.append(session.environments[0].status)
        return _Result(paths=["a.xlsx"])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert observed == [st.RUNNING]
    assert session.environments[0].status == st.DONE


def test_run_finished_payload_summarises_outcomes():
    session = _session(("good", "bad"))
    q = queue.Queue()

    def fake_run(config, progress=None, cancel=None):
        if config.name == "bad":
            return _Result(error="credentials expired")
        return _Result(paths=["good.xlsx"])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    summary = [payload for kind, payload in _drain(q) if kind == worker.EVENT_RUN_FINISHED][0]
    assert summary["succeeded"] == 1
    assert summary["failed"] == 1
    assert summary["with_issues"] == 0


def test_second_start_while_running_is_refused():
    session = _session()
    q = queue.Queue()
    release = threading.Event()

    def slow_run(config, progress=None, cancel=None):
        release.wait(timeout=5)
        return _Result()

    w = worker.RunWorker(session, q, run_callable=slow_run)
    w.start(session.environments)
    try:
        assert w.is_running() is True
        assert w.start(session.environments) is False
    finally:
        release.set()
        w.join(timeout=5)


def test_run_result_error_is_redacted_before_it_reaches_the_queue():
    session = _session()
    q = queue.Queue()

    def leaky_run(config, progress=None, cancel=None):
        return _Result(error="ClientError: bad request, secret=SUPERSECRETVALUE")

    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    w = worker.RunWorker(session, q, run_callable=leaky_run, redactor=r)
    w.start(session.environments)
    w.join(timeout=5)

    details = [p["detail"] for kind, p in _drain(q) if kind == worker.EVENT_ENV_FINISHED]
    assert details and all("SUPERSECRETVALUE" not in d for d in details)
    assert "SUPERSECRETVALUE" not in session.environments[0].status_detail


def test_empty_environment_list_still_posts_a_terminal_event():
    session, q = st.SessionState(), queue.Queue()
    w = worker.RunWorker(session, q)
    w.start([])
    w.join(timeout=5)
    kinds = [kind for kind, _ in _drain(q)]
    assert kinds == [worker.EVENT_RUN_FINISHED]


def test_a_config_error_fails_only_that_environment():
    """SessionState.config_for raises when the ignore file is missing."""
    session = _session(("bad", "good"))
    session.environments[0].override_policy = st.GlobalOptions(ignore_file="no-such-file.txt")
    q = queue.Queue()
    ran = []

    def fake_run(config, progress=None, cancel=None):
        ran.append(config.name)
        return _Result()

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert ran == ["good"]
    assert session.environments[0].status == st.FAILED
    kinds = [kind for kind, _ in _drain(q)]
    assert kinds[-1] == worker.EVENT_RUN_FINISHED
