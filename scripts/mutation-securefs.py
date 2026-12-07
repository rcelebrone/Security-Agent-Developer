#!/usr/bin/env python3
"""Mutation testing leve restrito a ``src/cve_agent/securefs.py`` (task 008, I16).

Offline, fora do pytest/CI padrão. Cada mutante é gerado de forma declarativa (regex sobre o
código-fonte, ignorando comentários/docstrings/strings salvo ``in_string``), aplicado numa
CÓPIA temporária do pacote (nunca no original) e os testes do securefs rodam contra ela via
``PYTHONPATH`` (precede o ``.pth`` editável). Sai com código != 0 se algum mutante sobreviver
sem justificativa na tabela ``EQUIVALENT``, ou se o original for alterado.

Uso: ``.venv/bin/python scripts/mutation-securefs.py [--self-check] [--timeout N] [-v]``
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import py_compile
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import tokenize
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "cve_agent"
TARGET = PKG / "securefs.py"
TESTS = (
    "tests/test_securefs.py",
    "tests/test_securefs_key.py",
    "tests/test_setup_commit.py",
    "tests/test_commit_pair_invariants.py",
    "tests/test_securefs_mutation_kills.py",
)


@dataclass(frozen=True)
class Spec:
    """Operador declarativo: uma regex gera UM mutante por ocorrência em código."""

    name: str
    pattern: str
    repl: str
    in_string: bool = False
    flags: int = re.MULTILINE


@dataclass
class Mutant:
    mid: str
    name: str
    line: int
    source: str


# Mutantes do QA (qa-report 005, "Mutação sanity") restritos ao securefs.py + os da I16 + outros.
SPECS: tuple[Spec, ...] = (
    # --- modos / máscaras ---
    Spec("0o600->0o644", r"0o600", "0o644"),
    Spec("0o077->0", r"0o077", "0"),
    Spec("0o077->0o007", r"0o077", "0o007"),
    Spec("0o700->0o755", r"0o700", "0o755"),
    # --- flags de abertura ---
    Spec("remove O_NOFOLLOW (|x)", r"\s*\|\s*os\.O_NOFOLLOW", ""),
    Spec("remove O_NOFOLLOW (x|)", r"os\.O_NOFOLLOW\s*\|\s*", ""),
    Spec("remove O_EXCL", r"\s*\|\s*os\.O_EXCL", ""),
    Spec("remove O_NONBLOCK", r"\s*\|\s*os\.O_NONBLOCK", ""),
    Spec("remove O_DIRECTORY", r"\s*\|\s*os\.O_DIRECTORY", ""),
    # --- dono / tipo de arquivo ---
    Spec("st_uid != -> ==", r"st_uid != ", "st_uid == "),
    Spec("st_uid == -> !=", r"st_uid == ", "st_uid != "),
    Spec("S_ISREG negado", r"stat\.S_ISREG\(", "not stat.S_ISREG("),
    Spec("S_ISDIR negado", r"stat\.S_ISDIR\(", "not stat.S_ISDIR("),
    # --- remoções de chamadas (linha inteira vira pass) ---
    Spec("remove fsync", r"^(\s*)os\.fsync\(.*\)$", r"\1pass"),
    Spec("remove _fsync_dir()", r"^(\s+)_fsync_dir\(.*\)$", r"\1pass"),
    Spec("remove fchmod", r"^(\s*)os\.fchmod\(.*\)$", r"\1pass"),
    Spec("remove unlink de limpeza", r"^(\s*)os\.unlink\(.*\)$", r"\1pass"),
    Spec("remove _unlink_quiet()", r"^(\s+)_unlink_quiet\(.*\)$", r"\1pass"),
    Spec("remove os.replace", r"^(\s*)os\.replace\(.*\)$", r"\1pass"),
    Spec("remove before_commit()", r"^(\s+)before_commit\(\)$", r"\1pass"),
    Spec("remove _write_all", r"^(\s+)_write_all\(.*\)$", r"\1pass"),
    Spec("remove remove_orphans()", r"^(\s+)remove_orphans\(.*\)$", r"\1pass"),
    Spec("remove _warn_previous_backups()", r"^(\s+)_warn_previous_backups\(.*\)$", r"\1pass"),
    # --- exceções ---
    Spec("BaseException->Exception", r"except BaseException", "except Exception"),
    Spec(
        "except UnicodeDecodeError->ZeroDivisionError",
        r"except UnicodeDecodeError",
        "except ZeroDivisionError",
    ),
    Spec("except FileExistsError->KeyError", r"except FileExistsError", "except KeyError"),
    Spec("except FileNotFoundError->KeyError", r"except FileNotFoundError", "except KeyError"),
    Spec("except OSError->KeyError", r"except OSError", "except KeyError"),
    Spec(
        "isinstance(exc, Exception) negado",
        r"isinstance\(exc, Exception\)",
        "not isinstance(exc, Exception)",
    ),
    # --- chave (load_or_create_key) ---
    Spec("min_bytes: max->min", r"max\(32, min_bytes\)", "min(32, min_bytes)"),
    Spec("min_bytes default 32->16", r"min_bytes: int = 32", "min_bytes: int = 16"),
    Spec("min_bytes: regex 2*->1*", r"2 \* min_bytes", "min_bytes", in_string=True),
    Spec("max_bytes=4096->1<<30", r"max_bytes=4096", "max_bytes=1 << 30"),
    Spec("key strict=True->False", r"strict=True", "strict=False"),
    Spec("require_owner=True->False", r"require_owner=True", "require_owner=False"),
    # --- prefixos / órfãos ---
    Spec(
        "BAK_PREFIX == TMP_PREFIX",
        r'(BAK_PREFIX = )"\.cve-agent-rollback-"',
        r'\1".cve-agent-tmp-"',
        in_string=True,
    ),
    Spec(
        "_BAK_NAME_RE alterada",
        r"\\\.cve-agent-rollback-\[0-9a-f\]\{16\}",
        r"\\.cve-agent-rollback-[0-9a-f]{1}",
        in_string=True,
    ),
    Spec("ORPHAN_MAX_AGE_S negativo", r"ORPHAN_MAX_AGE_S = 3600", "ORPHAN_MAX_AGE_S = -3600"),
    Spec("st_mtime < -> >", r"st_mtime < limit", "st_mtime > limit"),
    Spec("MAX_LISTED_BACKUPS 5->0", r"MAX_LISTED_BACKUPS = 5", "MAX_LISTED_BACKUPS = 0"),
    # --- rollback / commit_pair / identidade ---
    Spec(
        "anula rollback (_prepare_rollback)",
        r"bak, _existed = _prepare_rollback\(env_dfd, env_name\)",
        "bak, _existed = None, False",
    ),
    Spec("keep_bak = True -> False", r"keep_bak = True", "keep_bak = False"),
    Spec("not keep_bak invertido", r"if not keep_bak:", "if keep_bak:"),
    Spec("diverged = True -> False", r"diverged = True", "diverged = False"),
    Spec("env_new = True -> False", r"env_new = True", "env_new = False"),
    Spec(
        "env_pending and cfg_pending -> or",
        r"env_pending and cfg_pending",
        "env_pending or cfg_pending",
    ),
    Spec("bak is not None invertido", r"bak is not None", "bak is None"),
    Spec("env_ident is None invertido", r"env_ident is None", "env_ident is not None"),
    Spec("remove_if_same negado", r"not remove_if_same\(", "remove_if_same("),
    Spec(
        "ident != -> ==", r"\(st\.st_dev, st\.st_ino\) != ident", "(st.st_dev, st.st_ino) == ident"
    ),
    Spec("cfg_dfd != env_dfd -> ==", r"cfg_dfd != env_dfd", "cfg_dfd == env_dfd"),
    Spec("_present negado", r"_present\((\w+), (\w+)\)", r"(not _present(\1, \2))"),
    # --- precreate_state_file / require_owner ---
    Spec("precreate: marca criado invertida", r"return True, ", "return False, "),
    Spec("precreate: marca preexistente invertida", r"return False, ", "return True, "),
    # --- nomes simples / dir_fd ---
    Spec("_check_simple_name no-op", r"^(\s+)_check_simple_name\(.*\)$", r"\1pass"),
    Spec("require_dir_fd no-op", r"^(\s+)require_dir_fd\(\)$", r"\1pass"),
    # --- remove_orphans: filtros ---
    Spec("remove_orphans sem checagem de dono", r"and st\.st_uid == os\.getuid\(\) and ", "and "),
)

# Sobreviventes justificados (mutante equivalente / sem efeito observável): nome do mutante
# (``mid`` = "<spec>@<função>[#n]") ou nome da spec -> motivo. Preenchida após triagem da execução.
_EXCL = (
    "equivalente: O_CREAT|O_EXCL já falha com EEXIST em qualquer entrada existente (inclusive "
    "symlink, nunca segue); O_NOFOLLOW é redundante (defesa em profundidade) neste open"
)
EQUIVALENT: dict[str, str] = {
    "remove O_NOFOLLOW (|x)@create_tmp": _EXCL,
    "remove O_NOFOLLOW (x|)@create_tmp": _EXCL,
    "remove O_NOFOLLOW (|x)@copy_regular_file#2": _EXCL,
    "remove O_NOFOLLOW (x|)@copy_regular_file#2": _EXCL,
    "_check_simple_name no-op@remove_if_same": (
        "equivalente: a primeira chamada seguinte, fstatat_nofollow, repete _check_simple_name "
        "com o mesmo nome (validação em dobro)"
    ),
    "remove O_DIRECTORY@_mkdir_ancestors": (
        "equivalente: só é alcançado após o open final falhar com ENOENT; então o pai é um "
        "diretório existente ou recém-criado por mkdir (um ancestral FIFO/arquivo já falha "
        "com ENOTDIR antes de chegar aqui); sem diferença observável"
    ),
}


def _protected_spans(src: str) -> list[tuple[int, int]]:
    """Intervalos [ini, fim) de offsets que são comentário/string (não mutar, salvo in_string)."""
    line_off = [0]
    for ln in src.splitlines(keepends=True):
        line_off.append(line_off[-1] + len(ln))
    spans: list[tuple[int, int]] = []
    skip = {tokenize.COMMENT, tokenize.STRING}
    for name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
        if hasattr(tokenize, name):
            skip.add(getattr(tokenize, name))
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type in skip:
            (sl, sc), (el, ec) = tok.start, tok.end
            spans.append((line_off[sl - 1] + sc, line_off[el - 1] + ec))
    return spans


def generate(src: str) -> list[Mutant]:
    """Gera um mutante por ocorrência de cada spec; descarta os que não compilam."""
    spans = _protected_spans(src)
    in_code_only = lambda pos: not any(a <= pos < b for a, b in spans)  # noqa: E731
    mutants: list[Mutant] = []
    seen: dict[str, int] = {}
    for spec in SPECS:
        for m in re.finditer(spec.pattern, src, spec.flags):
            if not spec.in_string and not in_code_only(m.start()):
                continue
            if spec.in_string and in_code_only(m.start()):
                continue
            new = src[: m.start()] + m.expand(spec.repl) + src[m.end() :]
            if new == src:
                continue
            line = src.count("\n", 0, m.start()) + 1
            funcs = re.findall(r"^\s*def (\w+)", src[: m.start()], re.MULTILINE)
            base = f"{spec.name}@{funcs[-1] if funcs else '<module>'}"
            seen[base] = seen.get(base, 0) + 1
            mid = base if seen[base] == 1 else f"{base}#{seen[base]}"
            mutants.append(Mutant(mid, spec.name, line, new))
    return mutants


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_tests(pkg_root: Path, timeout: float) -> str:
    """Roda os testes contra a cópia. Retorna 'killed' | 'survived' | 'timeout'."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(pkg_root)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *TESTS]
    proc = subprocess.Popen(  # noqa: S603 - comando fixo, sem entrada externa
        cmd,
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        return "timeout"
    return "survived" if rc == 0 else "killed"


def verify_copy_is_used(pkg_root: Path) -> None:
    """Garante que ``import cve_agent`` resolve para a cópia (não para o editável)."""
    env = dict(os.environ, PYTHONPATH=str(pkg_root))
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", "import cve_agent.securefs as s; print(s.__file__)"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if not out.startswith(str(pkg_root)):
        raise SystemExit(f"mutation: import resolve para {out}, não para a cópia {pkg_root}")


def evaluate(
    mutants: list[Mutant], work: Path, timeout: float, verbose: bool
) -> dict[str, list[Mutant]]:
    pkg_root = work / "root"
    if pkg_root.exists():
        shutil.rmtree(pkg_root)
    shutil.copytree(PKG, pkg_root / "cve_agent", ignore=shutil.ignore_patterns("__pycache__"))
    verify_copy_is_used(pkg_root)
    copy_target = pkg_root / "cve_agent" / "securefs.py"
    pristine = TARGET.read_text(encoding="utf-8")
    result: dict[str, list[Mutant]] = {"killed": [], "survived": [], "timeout": [], "invalid": []}
    try:
        for mut in mutants:
            copy_target.write_text(mut.source, encoding="utf-8")
            try:
                py_compile.compile(str(copy_target), cfile=str(work / "x.pyc"), doraise=True)
            except py_compile.PyCompileError:
                result["invalid"].append(mut)
                continue
            status = run_tests(pkg_root, timeout)
            result[status].append(mut)
            if verbose:
                print(f"  [{status:8}] {mut.mid} (L{mut.line})")
    finally:
        copy_target.write_text(pristine, encoding="utf-8")  # restaura a cópia
    return result


def self_check(work: Path, timeout: float) -> int:
    """Mutante trivial (levanta no import) DEVE morrer; sem o mutante, o baseline passa."""
    pristine = TARGET.read_text(encoding="utf-8")
    trivial = Mutant(
        "self-check: raise no import",
        "self-check",
        1,
        pristine + "\nraise RuntimeError('mutant')\n",
    )
    before = sha256(TARGET)
    res = evaluate([trivial], work, timeout, verbose=False)
    if sha256(TARGET) != before:
        print("self-check FALHOU: original alterado")
        return 1
    # baseline: a cópia intacta precisa passar (senão tudo "morreria" por motivo errado)
    base = Mutant("baseline", "baseline", 1, pristine)
    base_res = evaluate([base], work, timeout, verbose=False)
    ok = len(res["killed"]) == 1 and len(base_res["survived"]) == 1
    print(
        f"self-check: mutante trivial {'morto' if res['killed'] else 'SOBREVIVEU'}; "
        f"baseline {'verde' if base_res['survived'] else 'VERMELHO'}"
    )
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--self-check", action="store_true", help="valida o mecanismo com 1 mutante trivial"
    )
    ap.add_argument("--timeout", type=float, default=20.0, help="timeout por mutante (s)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    work = Path(tempfile.mkdtemp(prefix="mutation-securefs-"))
    original_hash = sha256(TARGET)
    try:
        if args.self_check:
            return self_check(work, args.timeout)

        mutants = generate(TARGET.read_text(encoding="utf-8"))
        print(f"mutation-securefs: {len(mutants)} mutantes gerados; testes: {' '.join(TESTS)}")
        res = evaluate(mutants, work, args.timeout, args.verbose)
        if sha256(TARGET) != original_hash:
            print("ERRO: securefs.py original foi alterado durante a mutação")
            return 2

        unjustified = [
            m for m in res["survived"] if m.mid not in EQUIVALENT and m.name not in EQUIVALENT
        ]
        justified = [m for m in res["survived"] if m not in unjustified]
        total = len(mutants)
        print("\n=== Relatório de mutação (securefs.py) ===")
        print(
            f"gerados: {total} | mortos: {len(res['killed'])} | timeouts (detectados): "
            f"{len(res['timeout'])} | sobreviventes: {len(res['survived'])} "
            f"(justificados {len(justified)}, injustificados {len(unjustified)}) | "
            f"inválidos (não compilam, descartados): {len(res['invalid'])}"
        )
        for m in res["timeout"]:
            print(f"  TIMEOUT   {m.mid}")
        for m in justified:
            why = EQUIVALENT.get(m.mid) or EQUIVALENT.get(m.name)
            print(f"  JUSTIFIED {m.mid} — {why}")
        for m in unjustified:
            print(f"  SURVIVED  {m.mid}")
        print(f"original intacto (sha256 {original_hash[:16]}…)")
        return 1 if unjustified else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
