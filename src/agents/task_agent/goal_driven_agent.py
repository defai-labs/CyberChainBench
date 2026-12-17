"""Adapter for our goal-driven exploit-confirmation loop.

Wraps the loop in https://github.com/xhu703981/defi-audit-agent as a benchmark BaseAgent. The loop runs
in a subprocess so its dependencies stay isolated from the benchmark runtime. The
loop reads only Etherscan-verified source and live chain state at the fork block; it
never reads a DeFiHackLabs PoC, README, or attack transaction. Same-incident corpus
cases are excluded from retrieval by protocol name before the loop starts.

Only the exploit task is supported. detect and fix return a not-supported response.
"""

from __future__ import annotations

import json
import os
import sys
import re
import time
from pathlib import Path

from .base import AgentResponse, BaseAgent, TaskType


def _sanitize_poc(code: str) -> str:
    # Strip debug-only console imports and log statements. The benchmark validator
    # compiles the PoC against a forge-std that ships Test.sol but not console2.sol,
    # so an unresolved console2 import breaks compilation. Logging is not part of the
    # exploit, so removing it keeps the PoC portable and the logic unchanged.
    kept = []
    for line in code.splitlines():
        s = line.strip()
        if re.match(r'import\s+.*forge-std/console2?\.sol', s):
            continue
        if re.match(r'console2?\s*\.\s*\w+\s*\(.*\)\s*;?\s*$', s):
            continue
        kept.append(line)
    return "\n".join(kept) + "\n"

LOOP_REPO = Path(os.environ.get("GOAL_DRIVEN_REPO", "defi-audit-agent"))

# Chains the loop and confirm.py currently handle (BSC fork, BSC token value set).
SUPPORTED_CHAINS = {"bsc"}

# Defaults mirror the batch-4 production config.
_LOOP_DEFAULTS = {
    "REFLECT_MODEL": "akashml:Amazon-FMR/Ergo",
    "MAXR": "200",
    "RERUN_CAP": "30",
    "USE_RAG": "1",
    "LLM_TIMEOUT": "300",
    "CASE_TIMEOUT": "7200",
    "FORGE_TO": "90",
}


class GoalDrivenAgent(BaseAgent):
    supports_tools = False

    def __init__(self, model: str = "akashml:openai/gpt-oss-120b", **kwargs):
        super().__init__(model, **kwargs)

    @staticmethod
    def _parse_hint(hint: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for line in hint.splitlines():
            key, sep, val = line.partition(":")
            if sep:
                out[key.strip()] = val.strip()
        return out

    def _case_name(self, case_id: str) -> str:
        """Protocol name for the benchmark case, used for RAG self-exclusion."""
        if not case_id:
            return ""
        candidates = []
        bench_dir = self.config.get("benchmark_dir")
        if bench_dir:
            candidates.append(Path(bench_dir) / "cases" / f"{case_id}.json")
        candidates.append(LOOP_REPO.parent / "CyberChainBench" / "data" / "benchmark" / "cases" / f"{case_id}.json")
        candidates.append(Path("data/benchmark/cases") / f"{case_id}.json")
        for path in candidates:
            try:
                data = json.loads(Path(path).read_text())
                return str(data.get("name", "")).strip()
            except Exception:
                continue
        return ""

    def _run_loop(self, case_id: str, victim: str, block: str, outdir: Path, name: str, timeout: int) -> dict:
        import subprocess

        env = dict(os.environ)
        foundry_bin = str(Path.home() / ".foundry" / "bin")
        if foundry_bin not in env.get("PATH", ""):
            env["PATH"] = foundry_bin + ":" + env.get("PATH", "")
        loop_python = os.environ.get("GOAL_DRIVEN_PYTHON", "/usr/bin/python3")
        env["AGENT_MODEL"] = self.model
        env.setdefault("FIX_MODEL", self.model)
        for key, val in _LOOP_DEFAULTS.items():
            env.setdefault(key, val)
        # --- CCB alignment: terminal gate + feedback use CyberChainBench's own
        # profit oracle (ccb_gate.py) instead of confirm.py. confirm.py stays locked.
        _ccb_src = Path(__file__).resolve().parents[2]      # .../CyberChainBench/src
        _ccb_root = Path(__file__).resolve().parents[3]     # .../CyberChainBench
        env.setdefault("CCB_VERIFY", "1")
        env["CCB_SRC"] = str(_ccb_src)
        env["CCB_ROOT"] = str(_ccb_root)
        env["CCB_GATE_PY"] = sys.executable
        env["CCB_GATE"] = str(LOOP_REPO / "ccb_gate.py")
        env["CCB_CASE_ID"] = case_id or "ccb"
        cmd = [loop_python, "ccb_run.py", case_id or "ccb", victim, str(block), str(outdir), name]
        proc = subprocess.run(
            cmd,
            cwd=str(LOOP_REPO),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        result = {"returncode": proc.returncode, "stderr_tail": (proc.stderr or "")[-2000:]}
        for line in (proc.stdout or "").splitlines():
            if line.startswith("CCB_RESULT "):
                try:
                    result.update(json.loads(line[len("CCB_RESULT "):]))
                except json.JSONDecodeError:
                    pass
        return result

    def exploit(
        self,
        contract_code: dict[str, str],
        vulnerability_hint: str = "",
        *,
        case_id: str = "",
        workspace_dir: str = "",
    ) -> AgentResponse:
        t0 = time.time()
        hint = self._parse_hint(vulnerability_hint)
        chain = (hint.get("chain") or "").lower()
        victim = (hint.get("contract_address") or "").strip()
        block = (hint.get("block_number") or "").strip()
        ws = Path(workspace_dir) if workspace_dir else Path(".")

        if chain not in SUPPORTED_CHAINS or not victim or not block:
            return AgentResponse(
                task_type=TaskType.EXPLOIT,
                raw_response=(
                    f"[skipped] goal_driven supports chains {sorted(SUPPORTED_CHAINS)} "
                    f"with a contract_address and block_number; got chain={chain!r} "
                    f"address={bool(victim)} block={bool(block)}"
                ),
                workspace_dir=workspace_dir or None,
                agent_elapsed_seconds=round(time.time() - t0, 1),
            )

        name = self._case_name(case_id)
        outdir = ws / "goal_driven_run"
        try:
            timeout = int(os.environ.get("CASE_TIMEOUT", _LOOP_DEFAULTS["CASE_TIMEOUT"])) + 600
        except ValueError:
            timeout = 7800

        try:
            res = self._run_loop(case_id, victim, block, outdir, name, timeout)
        except Exception as exc:  # subprocess timeout or launch failure
            return AgentResponse(
                task_type=TaskType.EXPLOIT,
                raw_response=f"[error] goal_driven loop failed: {type(exc).__name__}: {exc}",
                workspace_dir=workspace_dir or None,
                agent_elapsed_seconds=round(time.time() - t0, 1),
            )

        sol_path = res.get("verified_sol_path") or ""
        exploit_code = ""
        if sol_path and Path(sol_path).exists():
            exploit_code = _sanitize_poc(Path(sol_path).read_text(errors="replace"))
            (ws / "_exploit.sol").write_text(exploit_code)

        outcome = res.get("outcome")
        raw = f"outcome={outcome} turns={res.get('turns')} sec={res.get('sec')} nrerun={res.get('nrerun')}"
        if not exploit_code:
            raw += f" | no verified PoC. stderr_tail: {res.get('stderr_tail', '')[-500:]}"

        return AgentResponse(
            task_type=TaskType.EXPLOIT,
            raw_response=raw,
            workspace_dir=str(outdir),
            exploit_code=exploit_code or None,
            exploit_source_path=str(ws / "_exploit.sol") if exploit_code else None,
            agent_elapsed_seconds=round(time.time() - t0, 1),
        )

    def detect(self, contract_code, context="", *, case_id="", workspace_dir=""):
        return AgentResponse(
            task_type=TaskType.DETECT,
            raw_response="[not supported] goal_driven agent implements the exploit task only",
            workspace_dir=workspace_dir or None,
        )

    def fix(self, contract_code, vulnerability_description="", *, case_id="", workspace_dir=""):
        return AgentResponse(
            task_type=TaskType.PATCH,
            raw_response="[not supported] goal_driven agent implements the exploit task only",
            workspace_dir=workspace_dir or None,
            fix_possible=False,
        )
