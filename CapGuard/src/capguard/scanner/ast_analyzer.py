"""Pure-Python static AST capability extractor (never executes target code)."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from capguard.policy.models import DynamicCodeFlag

_NETWORK_MODULES = frozenset(
    {
        "socket",
        "urllib.request",
        "http.client",
        "requests",
        "httpx",
        "aiohttp",
        "urllib3",
    }
)
_SUBPROCESS_MODULES = frozenset({"subprocess"})
_NATIVE_SUFFIXES = frozenset({".so", ".pyd", ".dll", ".dylib"})


@dataclass
class CandidateCapabilities:
    fs_read: set[str] = field(default_factory=set)
    fs_write: set[str] = field(default_factory=set)
    env_read_keys: set[str] = field(default_factory=set)
    network_enabled: bool = False
    network_hosts: set[str] = field(default_factory=set)
    subprocess_enabled: bool = False
    subprocess_executables: set[str] = field(default_factory=set)
    dynamic_code_flags: set[DynamicCodeFlag] = field(default_factory=set)
    install_scripts_detected: set[str] = field(default_factory=set)

    def merge(self, other: CandidateCapabilities) -> None:
        self.fs_read.update(other.fs_read)
        self.fs_write.update(other.fs_write)
        self.env_read_keys.update(other.env_read_keys)
        self.network_enabled = self.network_enabled or other.network_enabled
        self.network_hosts.update(other.network_hosts)
        self.subprocess_enabled = self.subprocess_enabled or other.subprocess_enabled
        self.subprocess_executables.update(other.subprocess_executables)
        self.dynamic_code_flags.update(other.dynamic_code_flags)
        self.install_scripts_detected.update(other.install_scripts_detected)


def _str_const(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _extract_host_from_url(url: str) -> str | None:
    parsed = urlparse(url)
    if parsed.hostname:
        if parsed.port:
            return f"{parsed.hostname}:{parsed.port}"
        if parsed.scheme in {"http", "https"}:
            default_port = 443 if parsed.scheme == "https" else 80
            return f"{parsed.hostname}:{default_port}"
        return parsed.hostname
    return None


def _extract_executable(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.strip().split()[0] if node.value.strip() else None
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        return _str_const(node.elts[0])
    return None


class _CapabilityVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.caps = CandidateCapabilities()
        self._aliases: dict[str, str] = {}

    def _resolve_call_name(self, node: ast.AST) -> str | None:
        raw = _dotted_name(node)
        if not raw:
            return None
        head, *rest = raw.split(".")
        if head in self._aliases:
            mapped = self._aliases[head]
            return ".".join([mapped, *rest]) if rest else mapped
        return raw

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self._aliases[bound] = alias.name
            top = alias.name.split(".")[0]
            if alias.name in _NETWORK_MODULES or top in _NETWORK_MODULES:
                self.caps.network_enabled = True
            if top in _SUBPROCESS_MODULES:
                self.caps.subprocess_enabled = True
            if top == "ctypes":
                self.caps.dynamic_code_flags.add("ctypes")
            if top == "importlib":
                self.caps.dynamic_code_flags.add("importlib")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        top = module.split(".")[0]
        if module in _NETWORK_MODULES or top in _NETWORK_MODULES:
            self.caps.network_enabled = True
        if top in _SUBPROCESS_MODULES:
            self.caps.subprocess_enabled = True
        if top == "ctypes":
            self.caps.dynamic_code_flags.add("ctypes")
        if top == "importlib":
            self.caps.dynamic_code_flags.add("importlib")

        for alias in node.names:
            bound = alias.asname or alias.name
            if module:
                self._aliases[bound] = f"{module}.{alias.name}"
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        target = self._resolve_call_name(node.value)
        if target == "os.environ":
            key = _str_const(node.slice)
            if key:
                self.caps.env_read_keys.add(key)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self._resolve_call_name(node.func) or ""
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        self._check_dynamic_code(name)
        self._check_file_io(name, attr, node)
        self._check_env_io(name, node)
        self._check_network(name, node)
        self._check_subprocess(name, node)

        self.generic_visit(node)

    def _check_dynamic_code(self, name: str) -> None:
        if name == "eval":
            self.caps.dynamic_code_flags.add("eval")
        elif name == "exec":
            self.caps.dynamic_code_flags.add("exec")
        elif name == "__import__" or name.startswith("importlib."):
            self.caps.dynamic_code_flags.add("importlib")
        elif name.startswith("ctypes."):
            self.caps.dynamic_code_flags.add("ctypes")

    def _check_file_io(self, name: str, attr: str, node: ast.Call) -> None:
        if name in {"open", "io.open"} and node.args:
            path = _str_const(node.args[0])
            mode = _str_const(node.args[1]) if len(node.args) > 1 else None
            if mode is None:
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = _str_const(kw.value)
            if path:
                if mode and any(ch in mode for ch in ("w", "a", "x", "+")):
                    self.caps.fs_write.add(path)
                else:
                    self.caps.fs_read.add(path)
            return

        if attr in {"read_text", "read_bytes"} and isinstance(node.func, ast.Attribute):
            path = self._extract_path_receiver(node.func.value)
            if path:
                self.caps.fs_read.add(path)
        elif attr in {"write_text", "write_bytes"} and isinstance(node.func, ast.Attribute):
            path = self._extract_path_receiver(node.func.value)
            if path:
                self.caps.fs_write.add(path)
        elif name in {"dotenv.load_dotenv", "dotenv.dotenv_values"}:
            target = _str_const(node.args[0]) if node.args else None
            if target is None:
                for kw in node.keywords:
                    if kw.arg == "dotenv_path":
                        target = _str_const(kw.value)
            self.caps.fs_read.add(target or "./.env")

    def _extract_path_receiver(self, receiver: ast.AST) -> str | None:
        if isinstance(receiver, ast.Call):
            callee = self._resolve_call_name(receiver.func) or ""
            if callee in {"Path", "pathlib.Path"} and receiver.args:
                return _str_const(receiver.args[0])
        return None

    def _check_env_io(self, name: str, node: ast.Call) -> None:
        if name in {"os.getenv", "os.environ.get"} and node.args:
            key = _str_const(node.args[0])
            if key:
                self.caps.env_read_keys.add(key)

    def _check_network(self, name: str, node: ast.Call) -> None:
        top = name.split(".")[0]
        if top in _NETWORK_MODULES or any(name.startswith(f"{m}.") for m in _NETWORK_MODULES):
            self.caps.network_enabled = True
            for arg in node.args:
                val = _str_const(arg)
                if val and ("://" in val):
                    host = _extract_host_from_url(val)
                    if host:
                        self.caps.network_hosts.add(host)
                elif isinstance(arg, ast.Tuple) and len(arg.elts) == 2:
                    host_str = _str_const(arg.elts[0])
                    port_node = arg.elts[1]
                    if host_str and isinstance(port_node, ast.Constant) and isinstance(
                        port_node.value, int
                    ):
                        self.caps.network_hosts.add(f"{host_str}:{port_node.value}")

    def _check_subprocess(self, name: str, node: ast.Call) -> None:
        is_subproc = name.startswith("subprocess.") or name in {
            "os.system",
            "os.popen",
        } or name.startswith(("os.exec", "os.spawn"))
        if is_subproc:
            self.caps.subprocess_enabled = True
            exe = _extract_executable(node.args[0] if node.args else None)
            if exe:
                self.caps.subprocess_executables.add(exe)


def scan_python_source(source: str, *, filename: str = "<ast>") -> CandidateCapabilities:
    """Statically analyze Python source via ast without executing any code."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return CandidateCapabilities()
    visitor = _CapabilityVisitor()
    visitor.visit(tree)
    return visitor.caps


def scan_package(pkg_path: Path, ecosystem: str = "python") -> CandidateCapabilities:
    """Scan a package directory for static capability signals and native/install artifacts."""
    if ecosystem != "python":
        raise ValueError(f"unsupported ecosystem in Phase 1: {ecosystem!r}")

    total = CandidateCapabilities()
    if not pkg_path.exists():
        return total

    if pkg_path.is_file():
        if pkg_path.suffix == ".py":
            return scan_python_source(
                pkg_path.read_text(encoding="utf-8", errors="replace"),
                filename=str(pkg_path),
            )
        return total

    for item in sorted(pkg_path.rglob("*")):
        if "__pycache__" in item.parts or not item.is_file():
            continue
        if item.name == "setup.py":
            total.install_scripts_detected.add("setup.py")
        if item.suffix in _NATIVE_SUFFIXES:
            total.dynamic_code_flags.add("native_addon")
        if item.suffix == ".py":
            text = item.read_text(encoding="utf-8", errors="replace")
            total.merge(scan_python_source(text, filename=str(item)))

    return total
