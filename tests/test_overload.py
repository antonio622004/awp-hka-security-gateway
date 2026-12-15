"""Überlast und Log-Stufe des Gateways (HKA-163)."""
import asyncio
import dataclasses
import io
import sys
import time
from pathlib import Path

import pytest
import yaml
from loguru import logger

from gateway import log_level
from gateway.config import ConfigError, Settings
from gateway.overload import Overload
from test_app import env  # noqa: F401  (Fixture des Gateway-Tests)

HTML = {"Accept": "text/html"}


def run(coro):
    return asyncio.run(coro)


def test_slots_are_limited_and_released():
    async def scenario():
        overload = Overload(2, 0.05)
        async with overload.slot("/a") as one, overload.slot("/b") as two:
            assert one and two
            async with overload.slot("/c") as third:
                assert third is False
        async with overload.slot("/d") as again:
            assert again is True
        return overload.rejected
    assert run(scenario()) == 1


def test_waiting_request_gets_a_slot_when_one_frees_up():
    async def scenario():
        overload = Overload(1, 1.0)

        async def holder():
            async with overload.slot("/a"):
                await asyncio.sleep(0.1)

        task = asyncio.create_task(holder())
        await asyncio.sleep(0.01)
        async with overload.slot("/b") as admitted:
            result = admitted
        await task
        return result
    assert run(scenario()) is True


def test_rejection_comes_after_the_queue_time_not_later():
    async def scenario():
        overload = Overload(1, 0.2)
        async with overload.slot("/a"):
            started = time.perf_counter()
            async with overload.slot("/b") as admitted:
                return admitted, time.perf_counter() - started
    admitted, waited = run(scenario())
    assert admitted is False and 0.15 <= waited < 1.0


def test_healthz_never_needs_a_slot():
    async def scenario():
        overload = Overload(1, 0.01)
        async with overload.slot("/a"):
            async with overload.slot("/healthz") as admitted:
                return admitted
    assert run(scenario()) is True


def test_cancelled_waiter_does_not_leak_a_slot():
    async def scenario():
        overload = Overload(1, 5.0)
        async with overload.slot("/a"):
            waiter = asyncio.create_task(overload.slot("/b").__aenter__())
            await asyncio.sleep(0.01)
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
        async with overload.slot("/c") as admitted:
            return admitted
    assert run(scenario()) is True


def test_app_answers_503_page_when_full(env):  # noqa: F811
    client, app, *_ = env
    app.state.overload = Overload(0, 0.05)  # kein Platz: jede Anfrage außer /healthz wird abgewiesen
    started = time.perf_counter()
    response = client.get("/me", headers=HTML)
    assert response.status_code == 503 and time.perf_counter() - started < 5
    assert response.headers["content-type"].startswith("text/html") and "Fehler 503" in response.text
    assert response.headers["retry-after"] == "2" and response.headers["x-request-id"]
    assert app.state.overload.rejected == 1


def test_json_clients_get_problem_json_when_full(env):  # noqa: F811
    client, app, *_ = env
    app.state.overload = Overload(0, 0.01)
    response = client.get("/me")
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["type"] == "urn:hka:gateway:503"


def test_healthz_stays_ok_when_full(env):  # noqa: F811
    client, app, *_ = env
    app.state.overload = Overload(0, 0.01)
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 503  # nicht ausgenommen: ein volles Gateway ist nicht bereit


def test_normal_requests_are_not_rejected(env):  # noqa: F811
    client, app, *_ = env
    assert client.get("/readyz").status_code == 200
    assert app.state.overload.rejected == 0


@pytest.mark.parametrize("change", [{"queue_seconds": 4.5}, {"queue_seconds": -1}, {"max_inflight": 0}])
def test_settings_reject_values_that_would_break_the_five_second_goal(env, change):  # noqa: F811
    cfg = env[2]
    with pytest.raises(ConfigError):
        dataclasses.replace(cfg, **change)
    assert dataclasses.replace(cfg, queue_seconds=4.0).queue_seconds == 4.0


def test_limits_come_from_the_environment(monkeypatch):
    monkeypatch.setattr(Settings, "__post_init__", lambda self: None)
    for name in ("GW_OIDC_CLIENT_SECRET_FILE", "GW_SIGNING_KEY_FILE"):
        monkeypatch.setenv(name, __file__)
    monkeypatch.setenv("GW_OIDC_ISSUER", "http://localhost:8180/realms/hka")
    monkeypatch.setenv("GW_MAX_INFLIGHT", "77")
    monkeypatch.setenv("GW_QUEUE_SECONDS", "1.5")
    cfg = Settings.from_env()
    assert (cfg.max_inflight, cfg.queue_seconds) == (77, 1.5)
    monkeypatch.delenv("GW_MAX_INFLIGHT")
    monkeypatch.delenv("GW_QUEUE_SECONDS")
    cfg = Settings.from_env()
    assert (cfg.max_inflight, cfg.queue_seconds) == (256, 2.0)


# --- Log-Stufe -------------------------------------------------------------------------------------------------------

@pytest.fixture
def loguru_sink():
    stream = io.StringIO()
    yield stream
    logger.remove()
    logger.add(sys.stderr, level="DEBUG")


def test_default_level_is_info_and_hides_debug_lines(loguru_sink, monkeypatch):
    monkeypatch.delenv("GW_LOG_LEVEL", raising=False)
    assert log_level.configure_logging(sink=loguru_sink) == "INFO"
    logger.debug("eine Zeile je Anfrage")
    logger.info("Start")
    assert "eine Zeile" not in loguru_sink.getvalue() and "Start" in loguru_sink.getvalue()


def test_env_can_switch_debug_on(loguru_sink, monkeypatch):
    monkeypatch.setenv("GW_LOG_LEVEL", "debug")
    assert log_level.configure_logging(sink=loguru_sink) == "DEBUG"
    logger.debug("sichtbar")
    assert "sichtbar" in loguru_sink.getvalue()


def test_unknown_level_falls_back_to_info_and_says_so(loguru_sink):
    assert log_level.configure_logging("lautstark", sink=loguru_sink) == "INFO"
    assert "GW_LOG_LEVEL='lautstark' unbekannt" in loguru_sink.getvalue()


def test_main_configures_logging_at_import():
    assert "configure_logging()" in (Path(log_level.__file__).parent / "main.py").read_text(encoding="utf-8")


# --- Compose ---------------------------------------------------------------------------------------------------------

def test_gateway_container_gets_a_higher_file_limit_than_the_docker_default():
    path = Path(log_level.__file__).parents[2] / "gateway" / "compose.yml"
    compose = yaml.safe_load(path.read_text(encoding="utf-8"))
    nofile = compose["services"]["gateway"]["ulimits"]["nofile"]
    assert nofile["soft"] >= 16384 and nofile["hard"] >= nofile["soft"]
    assert compose["services"]["gateway"]["environment"]["GW_LOG_LEVEL"] == "${GW_LOG_LEVEL:-INFO}"
    gw_env = compose["services"]["gateway"]["environment"]
    assert gw_env["GW_MAX_INFLIGHT"] == "${GW_MAX_INFLIGHT:-256}" and gw_env["GW_QUEUE_SECONDS"] == "${GW_QUEUE_SECONDS:-2}"
