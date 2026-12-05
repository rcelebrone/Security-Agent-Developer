"""Guardrail determinístico D11 (CA-12): E/S do home só via `securefs`.

Teste AST sem rede. Módulos que tocam o home (`HOME_MODULES`) não podem fazer E/S por caminho
(`read_text`/`write_text`/`chmod`/`os.replace`/`mkstemp`/`open()`...). `securefs.py` é isento
(é o implementador). Exceções só pela `ALLOWLIST` curta, por (módulo, função, tipo, motivo).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "cve_agent"

# Módulos cobertos (enforced): consumidores migrados para `securefs`.
HOME_MODULES = ("setup_wizard.py",)

# Dívida CONHECIDA (D11 "fora do escopo"): tocam o home mas ainda fazem E/S por caminho.
# Não cobertos pelo guardrail; ao migrar, mover para HOME_MODULES. Evita que um módulo novo
# que toque o home escape silenciosamente (ver test_modulos_que_tocam_o_home_estao_classificados).
KNOWN_DEBT = (
    "config.py",  # load_raw: path.read_text()
    "main.py",  # init: write_text (config.yaml inicial / config)
    "runtime.py",  # chama load_or_create_secret(home_dir())
    "database.py",  # Database/state.db: mkdir/chmod por caminho
    "approvals/tokens.py",  # approval.key no home: read_text/os.open/chmod por caminho
)
EXEMPT = ("securefs.py",)

# (módulo, função, tipo, motivo) — somente leituras de arquivos que NÃO estão no home.
ALLOWLIST = {
    (
        "setup_wizard.py",
        "detect_test_command",
        "read_text",
        "package.json do repo alvo clonado (fora do home; só leitura, falha tolerada)",
    ),
    (
        "setup_wizard.py",
        "_read_base",
        "read_text",
        "config.example.yaml empacotado com o código (fora do home; só leitura)",
    ),
}

_ATTR_ALWAYS = {"read_text", "write_text", "read_bytes", "write_bytes", "chmod"}
_OS_FUNCS = {"replace", "rename", "open"}
_FROM_FORBIDDEN = {
    "os": _OS_FUNCS | {"chmod"},
    "tempfile": {"mkstemp", "NamedTemporaryFile"},
    "io": {"open"},
}


def _is_copy(name: str) -> bool:
    return name.startswith("copy") or name in {"move"}


def find_violations(source: str) -> list[tuple[int, str, str]]:
    """Retorna (linha, função, tipo) de cada E/S proibida por caminho."""
    tree = ast.parse(source)
    found: list[tuple[int, str, str]] = []

    def visit(node: ast.AST, func: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            func = node.name
        if isinstance(node, ast.ImportFrom) and node.module in (*_FROM_FORBIDDEN, "shutil"):
            for alias in node.names:
                bad = (
                    _is_copy(alias.name)
                    if node.module == "shutil"
                    else alias.name in _FROM_FORBIDDEN[node.module]
                )
                if bad:
                    found.append((node.lineno, func, alias.name))
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute):
                owner = fn.value.id if isinstance(fn.value, ast.Name) else None
                if fn.attr in _ATTR_ALWAYS:
                    found.append((node.lineno, func, fn.attr))
                elif owner in ("os", "io") and fn.attr in _OS_FUNCS:
                    found.append((node.lineno, func, fn.attr))
                elif owner == "tempfile" and fn.attr in _FROM_FORBIDDEN["tempfile"]:
                    found.append((node.lineno, func, fn.attr))
                elif owner == "shutil" and _is_copy(fn.attr):
                    found.append((node.lineno, func, fn.attr))
            elif isinstance(fn, ast.Name) and fn.id in {"open", "mkstemp", "NamedTemporaryFile"}:
                found.append((node.lineno, func, fn.id))
        for child in ast.iter_child_nodes(node):
            visit(child, func)

    visit(tree, "<module>")
    return found


def _scan(module: str) -> list[tuple[int, str, str]]:
    return find_violations((SRC / module).read_text(encoding="utf-8"))


@pytest.mark.parametrize("module", HOME_MODULES)
def test_modulos_do_home_sem_io_por_caminho(module: str) -> None:
    allowed = {(f, k) for m, f, k, _ in ALLOWLIST if m == module}
    bad = [(ln, f, k) for ln, f, k in _scan(module) if (f, k) not in allowed]
    assert not bad, f"{module}: E/S por caminho proibida (use securefs): {bad}"


def test_allowlist_curta_sem_entradas_obsoletas() -> None:
    assert len(ALLOWLIST) <= 2
    assert all(motivo for *_, motivo in ALLOWLIST)
    for module, func, kind, _ in ALLOWLIST:
        assert module in HOME_MODULES
        assert (func, kind) in {(f, k) for _, f, k in _scan(module)}, f"obsoleta: {func}/{kind}"


def test_modulos_que_tocam_o_home_estao_classificados() -> None:
    """Módulo novo que importa securefs ou referencia home_dir/.cve-agent precisa ser classificado."""
    classified = {*HOME_MODULES, *KNOWN_DEBT, *EXEMPT}
    touching: set[str] = set()
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            hit = (
                (isinstance(n, ast.ImportFrom) and any(a.name == "securefs" for a in n.names))
                or (isinstance(n, ast.Import) and any(a.name.endswith("securefs") for a in n.names))
                or (isinstance(n, ast.Name) and n.id == "home_dir")
                or (
                    isinstance(n, ast.Constant)
                    and isinstance(n.value, str)
                    and ".cve-agent" in n.value
                )
            )
            if hit:
                touching.add(path.relative_to(SRC).as_posix())
    assert touching - classified == set(), (
        f"classifique em HOME_MODULES/KNOWN_DEBT: {touching - classified}"
    )
    assert not set(HOME_MODULES) & set(KNOWN_DEBT)
    for m in (*HOME_MODULES, *KNOWN_DEBT, *EXEMPT):
        assert (SRC / m).is_file(), m


# --- teste do detector: fonte sintética violadora (prova que o guardrail falha) ---
_BAD = {
    "read_text": "def f(p):\n    return p.read_text()\n",
    "write_text": "def f(p):\n    p.write_text('x')\n",
    "read_bytes": "def f(p):\n    return p.read_bytes()\n",
    "write_bytes": "def f(p):\n    p.write_bytes(b'x')\n",
    "chmod": "import os\ndef f(p):\n    os.chmod(p, 0o600)\n",
    "chmod_path": "def f(p):\n    p.chmod(0o600)\n",
    "replace": "import os\ndef f(a, b):\n    os.replace(a, b)\n",
    "rename": "import os\ndef f(a, b):\n    os.rename(a, b)\n",
    "mkstemp": "import tempfile\ndef f():\n    tempfile.mkstemp()\n",
    "named_tmp": "import tempfile\ndef f():\n    tempfile.NamedTemporaryFile()\n",
    "open": "def f(p):\n    open(p)\n",
    "os_open": "import os\ndef f(p):\n    os.open(p, 0)\n",
    "shutil_copy": "import shutil\ndef f(a, b):\n    shutil.copy2(a, b)\n",
    "from_import": "from os import replace\n",
    "from_shutil": "from shutil import copyfile\n",
}


@pytest.mark.parametrize("case", sorted(_BAD))
def test_detector_pega_violacao_sintetica(case: str) -> None:
    assert find_violations(_BAD[case]), case


def test_detector_ignora_codigo_limpo() -> None:
    clean = (
        "import json\n"
        "def f(dirs, text):\n"
        "    dirs.open('x')\n"
        "    return json.loads(text).replace('a', 'b')\n"
    )
    assert find_violations(clean) == []


def test_detector_informa_linha_e_funcao() -> None:
    src = "def a():\n    pass\n\ndef detect(p):\n    return p.read_text()\n"
    assert find_violations(src) == [(5, "detect", "read_text")]


def test_guardrail_falha_com_violacao_e_passa_sem_ela() -> None:
    """Fonte do módulo real + violação injetada falha; sem a violação passa."""
    real = (SRC / "setup_wizard.py").read_text(encoding="utf-8")
    allowed = {(f, k) for m, f, k, _ in ALLOWLIST if m == "setup_wizard.py"}

    def bad(source: str) -> list[tuple[int, str, str]]:
        return [v for v in find_violations(source) if v[1:] not in allowed]

    assert bad(real) == []
    for case in sorted(_BAD):
        injected = real + "\n\n" + _BAD[case].replace("def f(", "def _injetada(")
        assert bad(injected), case
