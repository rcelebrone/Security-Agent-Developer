"""Loop do daemon: ciclos periódicos resilientes com parada graciosa."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal

from cve_agent.orchestrator import Orchestrator

log = logging.getLogger(__name__)
MAX_BACKOFF = 3600


def next_delay(interval: float, consecutive_failures: int) -> float:
    if consecutive_failures == 0:
        return interval
    return float(min(MAX_BACKOFF, max(interval, 30 * 2 ** (consecutive_failures - 1))))


async def run_forever(
    orch: Orchestrator, interval_seconds: float, stop: asyncio.Event | None = None
) -> None:
    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    failures = 0
    while not stop.is_set():
        cycle = asyncio.ensure_future(orch.run_cycle())
        stopper = asyncio.ensure_future(stop.wait())
        done, _ = await asyncio.wait({cycle, stopper}, return_when=asyncio.FIRST_COMPLETED)
        if cycle not in done:  # sinal durante o ciclo: cancela (limpa worktrees) e encerra
            cycle.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await cycle
            break
        stopper.cancel()
        try:
            rep = cycle.result()
            failures = 0
            log.info(
                "ciclo concluído: fetched=%d new=%d results=%s erros_fonte=%s",
                rep.fetched,
                rep.new_cves,
                rep.results,
                rep.source_errors,
            )
        except Exception:
            failures += 1
            log.exception("ciclo falhou (falhas consecutivas: %d)", failures)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), next_delay(interval_seconds, failures))
    log.info("daemon encerrado")
