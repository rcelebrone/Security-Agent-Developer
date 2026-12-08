"""Guardrail determinístico D11 (CA-12): E/S do home só via `securefs`.

DEFESA EM PROFUNDIDADE, NÃO CONTROLE DE SEGURANÇA (SEC-035): o detector é uma heurística AST
com evidência de receptor e é CONTORNÁVEL (ex.: `Path` vindo de outro módulo, atributo
armazenado em estrutura, `importlib`, `eval`). Falsos negativos são aceitos e documentados; o
controle real é `securefs` + revisão. O teste existe para pegar regressões acidentais.

Cobertura: atributos de `Path(...)` (`replace/rename/open` só com receptor Path: `Path(...)`,
`a / b`, nome atribuído de expressão-Path, parâmetro anotado `Path`/`PathLike`; nomes
inequívocos como `read_text/write_text/chmod/mkdir/unlink/touch/...` em qualquer receptor),
`open` builtin, `io.open`, `os.*` por caminho, `shutil.*`, `tempfile.*`, `sqlite3.connect`,
aliases de import (`import os as o`, `from os import open as x`, `Path as P`) e
`getattr(x, "write_text")`.

Módulos que tocam o home (`HOME_MODULES`) não podem fazer E/S por caminho. `securefs.py` é
isento (é o implementador). Exceções só pela `ALLOWLIST` (teto 6): entrada =
(módulo, função, tipo, trecho `ast.unparse` da chamada, contagem, motivo); trecho divergente =
violação; entrada obsoleta falha.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "cve_agent"

# Módulos cobertos (enforced): todos os que tocam o home usam `securefs` (D11).
HOME_MODULES = (
    "setup_wizard.py",
    "config.py",
    "main.py",
    "runtime.py",
    "database.py",
    "approvals/tokens.py",
    "sandbox.py",
)

# Dívida CONHECIDA: encerrada (T032). Módulo novo que toque o home vai para HOME_MODULES.
KNOWN_DEBT: tuple[str, ...] = ()
# `sqlite3.connect` só é aceito onde o protocolo D16 (validação por fd + reconferência de inode)
# vive; em qualquer outro módulo de `src` é violação.
CONNECT_ALLOWED = ("database.py",)
EXEMPT = ("securefs.py",)

ALLOWLIST_MAX = 6
Entry = tuple[str, str, str, str, int, str]
# (módulo, função, tipo, trecho ast.unparse, contagem, motivo) — leituras fora do home.
ALLOWLIST: tuple[Entry, ...] = (
    (
        "setup_wizard.py",
        "detect_test_command",
        "read_text",
        "pkg.read_text()",
        1,
        "package.json do repo alvo clonado (fora do home; só leitura, falha tolerada)",
    ),
    (
        "setup_wizard.py",
        "_read_base",
        "read_text",
        "example.read_text()",
        1,
        "config.example.yaml empacotado com o código (fora do home; só leitura)",
    ),
    (
        "main.py",
        "init",
        "read_text",
        "_EXAMPLE.read_text()",
        1,
        "config.example.yaml empacotado com o código (fora do home; só leitura)",
    ),
    (
        "sandbox.py",
        "cli_profile",
        "TemporaryDirectory",
        "tempfile.TemporaryDirectory(prefix='cve-agent-cli-')",
        1,
        "diretório temporário descartável do perfil do CLI (fora do home; 0700 por construção)",
    ),
    (
        "sandbox.py",
        "cli_profile",
        "open",
        "os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)",
        1,
        "abre o fd do tempdir recém-criado (fora do home); as cópias usam securefs por dir_fd",
    ),
    (
        "database.py",
        "_harden_satellites",
        "open",
        "os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)",
        1,
        "protocolo D16: relativo ao dir_fd já validado, O_NOFOLLOW + fstat + fchmod por fd "
        "(não é E/S por caminho)",
    ),
)

Violation = tuple[int, str, str, str]  # (linha, função, tipo, trecho)

# Inequívocos: proibidos em QUALQUER receptor.
_ATTR_ALWAYS = {
    "read_text", "write_text", "read_bytes", "write_bytes", "chmod", "touch", "unlink",
    "mkdir", "rmdir", "symlink_to", "hardlink_to",
}  # fmt: skip
# Ambíguos (existem em str/dict/etc.): só com receptor Path.
_ATTR_PATH_ONLY = {"open", "replace", "rename"}
_OS_FUNCS = {
    "open", "replace", "rename", "unlink", "remove", "mkdir", "makedirs", "rmdir", "link",
    "symlink", "chmod", "chown", "truncate", "utime", "fdopen",
}  # fmt: skip
_PATH_CTORS = {"pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath"}
_PATH_EXPR_CALLS = {"home_dir", "home_path"}
_PATH_EXPR_METHODS = {"resolve", "expanduser", "absolute"}


def _is_shutil(name: str) -> bool:
    return name.startswith("copy") or name in {"move", "rmtree"}


def _module_kind(dotted: str) -> str | None:
    """Tipo da violação se `dotted` (nome resolvido por aliases) é uma API proibida."""
    mod, _, name = dotted.rpartition(".")
    if dotted == "open":
        return "open"
    if mod == "os" and name in _OS_FUNCS:
        return name
    if mod == "io" and name == "open":
        return "open"
    if mod == "shutil" and _is_shutil(name):
        return name
    if mod == "tempfile":
        return name
    if mod == "sqlite3" and name == "connect":
        return "connect"
    return None


class _Detector:
    def __init__(self, tree: ast.Module) -> None:
        self.aliases: dict[str, str] = {}
        self.found: list[Violation] = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0]
                    )
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                for a in n.names:
                    self.aliases[a.asname or a.name] = f"{n.module}.{a.name}"
        self.visit(tree, "<module>", set())

    def dotted(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def is_path_expr(self, node: ast.AST, tainted: set[str]) -> bool:
        if isinstance(node, ast.Name):
            return node.id in tainted
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, ast.Div)
        if isinstance(node, ast.Attribute):
            return node.attr == "parent"
        if isinstance(node, ast.Call):
            fn = node.func
            name = self.dotted(fn)
            if name in _PATH_CTORS or (name or "").rpartition(".")[2] in _PATH_EXPR_CALLS:
                return True
            if isinstance(fn, ast.Attribute):
                if fn.attr in _PATH_EXPR_METHODS:
                    return True
                base = self.dotted(fn.value)
                return base in _PATH_CTORS and fn.attr in {"home", "cwd"}
        return False

    def taint(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, inherited: set[str]) -> set[str]:
        tainted = set(inherited)
        args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        for a in args:
            if a.annotation is not None and any(
                t in ast.unparse(a.annotation) for t in ("Path", "PathLike")
            ):
                tainted.add(a.arg)
        for _ in range(3):  # ponto fixo curto (a = Path(); b = a / "x")
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and self.is_path_expr(n.value, tainted):
                    tainted.update(t.id for t in n.targets if isinstance(t, ast.Name))
                elif (
                    isinstance(n, ast.AnnAssign)
                    and isinstance(n.target, ast.Name)
                    and n.value is not None
                    and self.is_path_expr(n.value, tainted)
                ):
                    tainted.add(n.target.id)
        return tainted

    def add(self, node: ast.AST, func: str, kind: str) -> None:
        self.found.append((node.lineno, func, kind, ast.unparse(node)))  # type: ignore[attr-defined]

    def check_call(self, node: ast.Call, func: str, tainted: set[str]) -> None:
        fn = node.func
        name = self.dotted(fn)
        kind = _module_kind(name) if name else None
        if kind:
            self.add(node, func, kind)
            return
        if isinstance(fn, ast.Attribute):
            if fn.attr in _ATTR_ALWAYS:
                self.add(node, func, fn.attr)
            elif fn.attr in _ATTR_PATH_ONLY and self.is_path_expr(fn.value, tainted):
                self.add(node, func, fn.attr)
        elif (
            isinstance(fn, ast.Name)
            and fn.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            attr = node.args[1].value
            target = self.dotted(node.args[0])
            via_module = _module_kind(f"{target}.{attr}") if target else None
            if via_module:
                self.add(node, func, via_module)
            elif attr in _ATTR_ALWAYS or (
                attr in _ATTR_PATH_ONLY and self.is_path_expr(node.args[0], tainted)
            ):
                self.add(node, func, attr)

    def check_import(self, node: ast.ImportFrom, func: str) -> None:
        for alias in node.names:
            kind = _module_kind(f"{node.module}.{alias.name}") if node.module else None
            if kind:
                self.add(node, func, alias.name)
                break

    def visit(self, node: ast.AST, func: str, tainted: set[str]) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            func = node.name
            tainted = self.taint(node, tainted)
        elif isinstance(node, ast.Module):
            tainted = set(tainted)
            for n in node.body:
                if isinstance(n, ast.Assign) and self.is_path_expr(n.value, tainted):
                    tainted.update(t.id for t in n.targets if isinstance(t, ast.Name))
        if isinstance(node, ast.ImportFrom):
            self.check_import(node, func)
        if isinstance(node, ast.Call):
            self.check_call(node, func, tainted)
        for child in ast.iter_child_nodes(node):
            self.visit(child, func, tainted)


def find_violations(source: str) -> list[Violation]:
    """Retorna (linha, função, tipo, trecho) de cada E/S proibida por caminho."""
    return sorted(_Detector(ast.parse(source)).found)


def apply_allowlist(
    module: str, found: Iterable[Violation], allowlist: Iterable[Entry]
) -> tuple[list[Violation], list[str]]:
    """(violações não cobertas, entradas obsoletas/inconsistentes). Casa por trecho + contagem."""
    entries = [e for e in allowlist if e[0] == module]
    budget = Counter({(f, k, s): c for _, f, k, s, c, _ in entries})
    bad: list[Violation] = []
    for v in found:
        key = (v[1], v[2], v[3])
        if budget[key] > 0:
            budget[key] -= 1
        else:
            bad.append(v)
    stale = [f"{k} (sobra {n})" for k, n in budget.items() if n > 0]
    return bad, stale


def validate_allowlist(allowlist: tuple[Entry, ...]) -> list[str]:
    problems: list[str] = []
    if len(allowlist) > ALLOWLIST_MAX:
        problems.append(f"allowlist acima do teto {ALLOWLIST_MAX}: {len(allowlist)}")
    for e in allowlist:
        if not e[5].strip():
            problems.append(f"sem motivo: {e[:4]}")
        if e[4] < 1:
            problems.append(f"contagem inválida: {e[:4]}")
    return problems


def _scan(module: str) -> list[Violation]:
    found = find_violations((SRC / module).read_text(encoding="utf-8"))
    if module in CONNECT_ALLOWED:
        found = [v for v in found if v[2] != "connect"]
    return found


@pytest.mark.parametrize("module", HOME_MODULES)
def test_modulos_do_home_sem_io_por_caminho(module: str) -> None:
    bad, _ = apply_allowlist(module, _scan(module), ALLOWLIST)
    assert not bad, f"{module}: E/S por caminho proibida (use securefs): {bad}"


def test_allowlist_curta_sem_entradas_obsoletas() -> None:
    assert validate_allowlist(ALLOWLIST) == []
    for module in {e[0] for e in ALLOWLIST}:
        assert module in HOME_MODULES
        _, stale = apply_allowlist(module, _scan(module), ALLOWLIST)
        assert stale == [], f"obsoletas em {module}: {stale}"


def test_divida_conhecida_esta_vazia() -> None:
    assert KNOWN_DEBT == ()


def test_sqlite_connect_so_em_database() -> None:
    """Varredura de TODO `src/`: `sqlite3.connect` fora de `database.py` é violação."""
    offenders = [
        f"{path.relative_to(SRC).as_posix()}:{v[0]}"
        for path in SRC.rglob("*.py")
        if path.relative_to(SRC).as_posix() not in CONNECT_ALLOWED
        for v in find_violations(path.read_text(encoding="utf-8"))
        if v[2] == "connect"
    ]
    assert offenders == []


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
    assert not set(HOME_MODULES) & set(EXEMPT)
    for m in (*HOME_MODULES, *KNOWN_DEBT, *EXEMPT):
        assert (SRC / m).is_file(), m


# --- teste do detector: fonte sintética violadora (prova que o guardrail falha) ---
# caso -> (fonte, tipo esperado)
_BAD: dict[str, tuple[str, str]] = {
    # atributos inequívocos (qualquer receptor)
    "read_text": ("def f(p):\n    return p.read_text()\n", "read_text"),
    "write_text": ("def f(p):\n    p.write_text('x')\n", "write_text"),
    "read_bytes": ("def f(p):\n    return p.read_bytes()\n", "read_bytes"),
    "write_bytes": ("def f(p):\n    p.write_bytes(b'x')\n", "write_bytes"),
    "chmod_path": ("def f(p):\n    p.chmod(0o600)\n", "chmod"),
    "touch": ("def f(p):\n    p.touch()\n", "touch"),
    "unlink": ("def f(p):\n    p.unlink()\n", "unlink"),
    "mkdir": ("def f(p):\n    p.mkdir()\n", "mkdir"),
    "rmdir": ("def f(p):\n    p.rmdir()\n", "rmdir"),
    "symlink_to": ("def f(p, q):\n    p.symlink_to(q)\n", "symlink_to"),
    "hardlink_to": ("def f(p, q):\n    p.hardlink_to(q)\n", "hardlink_to"),
    # atributos de Path(...) com evidência de receptor
    "path_open": ("from pathlib import Path\ndef f(x):\n    Path(x).open()\n", "open"),
    "path_replace": ("from pathlib import Path\ndef f(x, y):\n    Path(x).replace(y)\n", "replace"),
    "path_rename": ("from pathlib import Path\ndef f(x, y):\n    Path(x).rename(y)\n", "rename"),
    "div_open": ("def f(a, b):\n    (a / b).open()\n", "open"),
    "tainted_name": (
        "from pathlib import Path\ndef f(x, y):\n    p = Path(x)\n    p.replace(y)\n",
        "replace",
    ),
    "tainted_parent": ("def f(p, y):\n    d = p.parent\n    d.rename(y)\n", "rename"),
    "tainted_resolve": ("def f(p, y):\n    d = p.resolve()\n    d.open()\n", "open"),
    "tainted_expanduser": ("def f(p):\n    d = p.expanduser()\n    d.open()\n", "open"),
    "tainted_home_dir": ("def f(y):\n    h = home_dir()\n    h.replace(y)\n", "replace"),
    "tainted_chain": (
        "from pathlib import Path\ndef f(x):\n    a = Path(x)\n    b = a / 'k'\n    b.open()\n",
        "open",
    ),
    "annotated_param": (
        "from pathlib import Path\ndef f(p: Path, y):\n    p.replace(y)\n",
        "replace",
    ),
    "annotated_pathlike": (
        "import os\ndef f(p: os.PathLike, y):\n    p.rename(y)\n",
        "rename",
    ),
    "path_home": ("from pathlib import Path\ndef f():\n    Path.home().open()\n", "open"),
    # os.*
    **{
        f"os_{n}": (f"import os\ndef f(a, b):\n    os.{n}(a, b)\n", n)
        for n in (
            "open replace rename unlink remove mkdir makedirs rmdir link symlink chmod chown "
            "truncate utime fdopen"
        ).split()
    },
    # builtin / io / shutil / tempfile / sqlite3
    "builtin_open": ("def f(p):\n    open(p)\n", "open"),
    "io_open": ("import io\ndef f(p):\n    io.open(p)\n", "open"),
    "shutil_copy2": ("import shutil\ndef f(a, b):\n    shutil.copy2(a, b)\n", "copy2"),
    "shutil_copyfile": ("import shutil\ndef f(a, b):\n    shutil.copyfile(a, b)\n", "copyfile"),
    "shutil_move": ("import shutil\ndef f(a, b):\n    shutil.move(a, b)\n", "move"),
    "shutil_rmtree": ("import shutil\ndef f(a):\n    shutil.rmtree(a)\n", "rmtree"),
    "mkstemp": ("import tempfile\ndef f():\n    tempfile.mkstemp()\n", "mkstemp"),
    "named_tmp": (
        "import tempfile\ndef f():\n    tempfile.NamedTemporaryFile()\n",
        "NamedTemporaryFile",
    ),
    "mkdtemp": ("import tempfile\ndef f():\n    tempfile.mkdtemp()\n", "mkdtemp"),
    "sqlite_connect": ("import sqlite3\ndef f(p):\n    sqlite3.connect(p)\n", "connect"),
    # aliases (contornos)
    "alias_os": ("import os as o\ndef f(p):\n    o.chmod(p, 0)\n", "chmod"),
    "alias_os_open": ("import os as o\ndef f(p):\n    o.open(p, 0)\n", "open"),
    "alias_from_os": ("from os import open as x\ndef f(p):\n    x(p, 0)\n", "open"),
    "alias_path": ("from pathlib import Path as P\ndef f(x):\n    P(x).open()\n", "open"),
    "alias_pathlib_mod": (
        "import pathlib\ndef f(x):\n    pathlib.Path(x).replace('y')\n",
        "replace",
    ),
    "alias_shutil": ("import shutil as sh\ndef f(a, b):\n    sh.move(a, b)\n", "move"),
    "alias_sqlite": ("import sqlite3 as sq\ndef f(p):\n    sq.connect(p)\n", "connect"),
    "alias_tempfile_from": (
        "from tempfile import mkstemp as mk\ndef f():\n    mk()\n",
        "mkstemp",
    ),
    "alias_io_from": ("from io import open as iopen\ndef f(p):\n    iopen(p)\n", "open"),
    # getattr
    "getattr_write_text": ("def f(p):\n    getattr(p, 'write_text')('x')\n", "write_text"),
    "getattr_os": ("import os\ndef f(a, b):\n    getattr(os, 'replace')(a, b)\n", "replace"),
    "getattr_os_alias": ("import os as o\ndef f(a):\n    getattr(o, 'unlink')(a)\n", "unlink"),
    "getattr_path_open": (
        "from pathlib import Path\ndef f(x):\n    getattr(Path(x), 'open')()\n",
        "open",
    ),
    # from-imports proibidos
    "from_os": ("from os import replace\n", "replace"),
    "from_shutil": ("from shutil import copyfile\n", "copyfile"),
    "from_sqlite": ("from sqlite3 import connect\n", "connect"),
}


@pytest.mark.parametrize("case", sorted(_BAD))
def test_detector_pega_violacao_sintetica(case: str) -> None:
    source, kind = _BAD[case]
    found = find_violations(source)
    assert found, case
    assert kind in {v[2] for v in found}, (case, found)


_CLEAN = {
    "str_replace": "def f(s):\n    return s.replace('a', 'b')\n",
    "dict_open_like": "def f(dirs):\n    dirs.open('x')\n    dirs.rename('y')\n",
    "json_replace": "import json\ndef f(t):\n    return json.loads(t).replace('a', 'b')\n",
    "param_str_replace": "def f(name: str):\n    return name.replace('a', 'b')\n",
    "securefs": ("from cve_agent import securefs\ndef f(h):\n    securefs.secure_write(h, b'x')\n"),
    "getattr_inocuo": "def f(o):\n    return getattr(o, 'name')\n",
    "os_path_join": "import os\ndef f(a):\n    return os.path.join(a, 'b')\n",
    "local_open_name": "def f(app):\n    return app.open_dialog()\n",
}


@pytest.mark.parametrize("case", sorted(_CLEAN))
def test_detector_ignora_codigo_limpo(case: str) -> None:
    assert find_violations(_CLEAN[case]) == []


def test_detector_informa_linha_funcao_tipo_e_trecho() -> None:
    src = "def a():\n    pass\n\ndef detect(p):\n    return p.read_text()\n"
    assert find_violations(src) == [(5, "detect", "read_text", "p.read_text()")]


def test_detector_trecho_usa_unparse_nao_linha_crua() -> None:
    src = "def f(p):\n    p.read_text(  encoding = 'utf-8' )  # comentario\n"
    assert find_violations(src)[0][3] == "p.read_text(encoding='utf-8')"


# --- allowlist: por (módulo, função, tipo, trecho, contagem, motivo) ---
_SRC_ONE = "def f(p):\n    return p.read_text()\n"
_ENTRY: Entry = ("m.py", "f", "read_text", "p.read_text()", 1, "fora do home")


def test_allowlist_casa_por_trecho_e_passa() -> None:
    bad, stale = apply_allowlist("m.py", find_violations(_SRC_ONE), (_ENTRY,))
    assert bad == [] and stale == []


def test_allowlist_trecho_divergente_vira_violacao_e_entrada_obsoleta() -> None:
    src = "def f(p):\n    return p.read_text(encoding='utf-8')\n"
    bad, stale = apply_allowlist("m.py", find_violations(src), (_ENTRY,))
    assert len(bad) == 1 and stale


def test_allowlist_contagem_excedida_vira_violacao() -> None:
    src = "def f(p):\n    p.read_text()\n    return p.read_text()\n"
    bad, stale = apply_allowlist("m.py", find_violations(src), (_ENTRY,))
    assert len(bad) == 1 and stale == []


def test_allowlist_entrada_obsoleta_falha() -> None:
    bad, stale = apply_allowlist("m.py", [], (_ENTRY,))
    assert bad == [] and stale


def test_allowlist_exige_motivo_contagem_e_teto() -> None:
    assert validate_allowlist((_ENTRY,)) == []
    assert validate_allowlist((("m.py", "f", "read_text", "p.read_text()", 1, "  "),))
    assert validate_allowlist((("m.py", "f", "read_text", "p.read_text()", 0, "x"),))
    many = tuple(("m.py", f"f{i}", "read_text", "p.read_text()", 1, "x") for i in range(7))
    assert validate_allowlist(many)
    assert validate_allowlist(many[:ALLOWLIST_MAX]) == []


def test_guardrail_falha_com_violacao_e_passa_sem_ela() -> None:
    """Fonte do módulo real + violação injetada falha; sem a violação passa."""
    real = (SRC / "setup_wizard.py").read_text(encoding="utf-8")

    def bad(source: str) -> list[Violation]:
        return apply_allowlist("setup_wizard.py", find_violations(source), ALLOWLIST)[0]

    assert bad(real) == []
    for case in sorted(_BAD):
        injected = real + "\n\n" + _BAD[case][0].replace("def f(", "def _injetada(")
        assert bad(injected), case


# ---------------------------------------------------------------- P5: sem `in str(exc)` em src/
def _str_exc_membership(source: str) -> list[int]:
    """Linhas com ``"x" in str(exc)`` / ``not in str(e)`` (decisão por texto de mensagem)."""
    hits: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Compare):
            continue
        for op, comp in zip(node.ops, node.comparators, strict=True):
            if (
                isinstance(op, ast.In | ast.NotIn)
                and isinstance(comp, ast.Call)
                and isinstance(comp.func, ast.Name)
                and comp.func.id == "str"
            ):
                hits.append(node.lineno)
    return hits


def test_src_never_decides_on_exception_message_text() -> None:
    found = {
        f"{p.relative_to(SRC).as_posix()}:{ln}": None
        for p in SRC.rglob("*.py")
        for ln in _str_exc_membership(p.read_text(encoding="utf-8"))
    }
    assert not found, f"use exceções tipadas em vez de `in str(exc)`: {sorted(found)}"


def test_str_exc_detector_flags_known_patterns() -> None:
    assert _str_exc_membership("if 'x' in str(exc):\n    pass\n") == [1]
    assert _str_exc_membership("ok = 'x' not in str(e)\n") == [1]
    assert _str_exc_membership("if 'x' in names:\n    pass\n") == []
    assert _str_exc_membership("m = str(exc)\n") == []
