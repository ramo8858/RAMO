"""Bounded literal attribution for the cipher and TLS configuration rules."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from pathlib import Path

from ramo.core.layout import path_source_type
from ramo.models import Evidence
from ramo.search.text import read_text_lines_cached


CIPHER = "javax.crypto.Cipher"
SSL_CONTEXT = "javax.net.ssl.SSLContext"
_CONNECTION_SPEC = "okhttp3.ConnectionSpec"
_TLS_VERSION = "okhttp3.TlsVersion"
_OBSOLETE_CIPHERS = frozenset({"DES", "DESEDE", "RC2", "RC4", "ARCFOUR", "BLOWFISH"})
_ECB_CIPHERS = frozenset({"AES", "AES_128", "AES_192", "AES_256"})
_LEGACY_PROTOCOLS = frozenset({"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"})
_LEGACY_OKHTTP = frozenset({"SSL_3_0", "TLS_1_0", "TLS_1_1"})
_TRANSFORMATION_MODE = re.compile(r"(?:ECB|CBC|CTR|CTS|PCBC|CFB[0-9]{0,3}|OFB[0-9]{0,3})")
_PADDINGS = frozenset({"NOPADDING", "PKCS5PADDING", "PKCS7PADDING", "ISO10126PADDING"})

_MAX_JVM_BYTES = 1 << 20
_MAX_SMALI_BYTES = 4 << 20
_MAX_JVM_TOKENS = 128_000
_MAX_ARGUMENT_TOKENS = 64
_PHYSICAL_LINE_END = re.compile(r"\r\n?|\n")
_TOKEN = re.compile(r'//[^\n]*|/\*|"""|["\'`]|\n|(?:[^\W\d]|\$)[\w$]*|\S')
_BLOCK_MARKER = re.compile(r"/\*|\*/")
_JAVA_TEXT_BLOCK_END = re.compile(r'\\[\s\S]|"""')
_QUOTED_TAIL = {quote: re.compile(rf"(?:\\[^\n]|[^{quote}\\\n])*{quote}") for quote in ('"', "'")}
_LITERAL = re.compile(r'"([A-Za-z0-9_./ \t-]{1,80})"')
_QUALIFIED = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_DECLARATION_PREFIX = frozenset({"class", "interface", "enum", "record", "object", "val", "var", "as", "typealias"})
_BINDING_SUFFIX = frozenset({"=", "[", ",", ";", ")", ":", "-", ">", "in"})

_REGISTER = r"[vp][0-9]{1,5}"
_CONST_STRING = re.compile(rf'const-string(?:/jumbo)?\s+({_REGISTER}),\s*("[^"\\]{{1,80}}")')
_INVOKE = re.compile(
    r"invoke-static(?P<range>/range)?\s+\{(?P<registers>[^{}]{1,32})\},\s*"
    r"(?P<owner>Ljavax/(?:crypto/Cipher|net/ssl/SSLContext);)->getInstance"
    r"\(Ljava/lang/String;(?P<provider>Ljava/(?:lang/String|security/Provider);)?\)(?P=owner)"
)
_LINE_DIRECTIVE = re.compile(r"\.line\s+[0-9]+")


def _weak_operand(owner: str, operand: str) -> bool:
    if owner == SSL_CONTEXT:
        return operand.upper() in _LEGACY_PROTOCOLS
    parts = tuple(part.strip().upper() for part in operand.split("/"))
    if len(parts) == 1:
        return parts[0] in _OBSOLETE_CIPHERS
    if len(parts) != 3:
        return False
    algorithm, mode, padding = parts
    if not _TRANSFORMATION_MODE.fullmatch(mode) or padding not in _PADDINGS:
        return False
    return algorithm in _OBSOLETE_CIPHERS or (algorithm in _ECB_CIPHERS and mode == "ECB")


def _jvm_tokens(lines: Sequence[str], *, kotlin: bool) -> list[tuple[str, int]]:
    text = "\n".join(lines)
    # Java processes Unicode escapes before comments and tokens. Leave that source unresolved.
    if not kotlin and "\\u" in text:
        return []
    cursor, line_no = 0, 1
    tokens: list[tuple[str, int]] = []
    while match := _TOKEN.search(text, cursor):
        token = match[0]
        cursor = match.end()
        if token == "\n":
            line_no += 1
        elif token.startswith("//"):
            continue
        elif token == "/*":
            depth = 1
            for marker in _BLOCK_MARKER.finditer(text, cursor):
                depth += -1 if marker[0] == "*/" else int(kotlin)
                if depth == 0:
                    cursor = marker.end()
                    break
            if depth:
                return []
            line_no += text.count("\n", match.end(), cursor)
        elif token == '"""':
            if kotlin:
                end = text.find(token, cursor)
            else:
                end = next((m.start() for m in _JAVA_TEXT_BLOCK_END.finditer(text, cursor) if m[0] == token), -1)
            if end < 0:
                return []
            if kotlin and "${" in text[cursor:end]:
                return []
            cursor = end + 3
            tokens.append((token, line_no))
            line_no += text.count("\n", match.end(), cursor)
        elif token in _QUOTED_TAIL or token == "`":
            if token == "`":
                end = text.find("`", cursor)
                if not kotlin or end < 0 or "\n" in text[cursor:end]:
                    return []
                cursor = end + 1
            else:
                tail = _QUOTED_TAIL[token].match(text, cursor)
                if tail is None:
                    return []
                cursor = tail.end()
            literal = text[match.start():cursor]
            if kotlin and token == '"' and "${" in literal:
                return []
            tokens.append((literal[1:-1] if token == "`" and literal[1:-1].isidentifier() else literal, line_no))
        else:
            tokens.append((token, line_no))
        if len(tokens) > _MAX_JVM_TOKENS:
            return []
    return tokens


def _qualified_name(parts: list[str]) -> str | None:
    name = "".join(parts)
    if _QUALIFIED.fullmatch(name) and parts == re.split(r"(\.)", name):
        return name
    return None


def _jvm_names(
    tokens: list[tuple[str, int]], names: set[str], *, kotlin: bool,
) -> tuple[dict[str, set[str]], set[str]]:
    imports: dict[str, set[str]] = {}
    ambiguous: set[str] = set()
    index = 0
    while index < len(tokens):
        word, line = tokens[index]
        index += 1
        if word == "import":
            parts = []
            while index < len(tokens) and tokens[index][0] != ";" and (not kotlin or tokens[index][1] == line):
                parts.append(tokens[index][0])
                index += 1
            if not parts:
                continue
            if "as" in parts or parts[0] == "static":
                ambiguous.update(names if parts[-1] == "*" else names & {parts[-1]})
            elif (qualified := _qualified_name(parts)) is not None:
                imports.setdefault(parts[-1], set()).add(qualified)
            continue
        if word in names:
            previous = tokens[index - 2][0] if index >= 2 else ""
            following = tokens[index][0] if index < len(tokens) else ""
            if previous in _DECLARATION_PREFIX or (previous != "." and following in _BINDING_SUFFIX):
                ambiguous.add(word)
    return imports, ambiguous


def _names_for(owner: str, imports: dict[str, set[str]], ambiguous: set[str]) -> tuple[tuple[str, ...], ...]:
    root, simple = owner.partition(".")[0], owner.rpartition(".")[2]
    qualified = (tuple(re.split(r"(\.)", owner)),) if root not in ambiguous and root not in imports else ()
    if simple not in ambiguous and imports.get(simple) == {owner}:
        return (*qualified, (simple,))
    return qualified


def _matches_owner(words: list[str], end: int, owners: tuple[tuple[str, ...], ...], *, constructor: bool = False) -> bool:
    for owner in owners:
        start = end - len(owner)
        if start < 0 or tuple(words[start:end]) != owner or (start and words[start - 1] in {".", ":"}):
            continue
        if not constructor or (start and words[start - 1] == "new"):
            return True
    return False


def _flat_args(words: list[str], opening: int) -> tuple[list[list[str]], int]:
    """Return direct arguments and the closing token, or an unsupported sentinel."""
    if words[opening:opening + 1] != ["("]:
        return [], -1
    args: list[list[str]] = [[]]
    for index in range(opening + 1, min(len(words), opening + 1 + _MAX_ARGUMENT_TOKENS)):
        word = words[index]
        if word == ")" and args[-1]:
            return args, index
        if word == "," and args[-1]:
            args.append([])
        elif word in {"(", ")", ",", ";", "{", "}"}:
            break
        else:
            args[-1].append(word)
    return [], -1


def _literal(arg: list[str]) -> str | None:
    match = _LITERAL.fullmatch(arg[0]) if len(arg) == 1 else None
    return match[1] if match else None


def _jvm_hits(lines: Sequence[str], owner: str, *, kotlin: bool) -> Iterator[tuple[int, str]]:
    tokens = _jvm_tokens(lines, kotlin=kotlin)
    target_types = (owner, _CONNECTION_SPEC, _TLS_VERSION) if owner == SSL_CONTEXT else (owner,)
    names = {part for name in target_types for part in (name.split(".")[0], name.rpartition(".")[2])}
    imports, ambiguous = _jvm_names(tokens, names, kotlin=kotlin)
    owners = _names_for(owner, imports, ambiguous)
    builders = _names_for(_CONNECTION_SPEC, imports, ambiguous)
    enums = _names_for(_TLS_VERSION, imports, ambiguous)
    words = [word for word, _ in tokens]
    for index, (word, line_no) in enumerate(tokens):
        if word == "getInstance" and index and words[index - 1] == "." and _matches_owner(words, index - 1, owners):
            args, _ = _flat_args(words, index + 1)
            if len(args) == 2 and not (_qualified_name(args[1]) or _literal(args[1]) is not None):
                continue
            if 1 <= len(args) <= 2 and (value := _literal(args[0])) is not None and _weak_operand(owner, value):
                yield line_no, f'{owner}.getInstance("{value}")'
        elif owner == SSL_CONTEXT and word == "Builder" and words[index - 1:index] == ["."]:
            if not _matches_owner(words, index - 1, builders, constructor=not kotlin):
                continue
            base, closer = _flat_args(words, index + 1)
            if len(base) != 1 or not _qualified_name(base[0]):
                continue
            if words[closer + 1:closer + 3] != [".", "tlsVersions"]:
                continue
            versions, _ = _flat_args(words, closer + 3)
            for arg in versions:
                if len(arg) >= 3 and arg[-2] == "." and arg[-1] in _LEGACY_OKHTTP and tuple(arg[:-2]) in enums:
                    yield tokens[closer + 2][1], f"okhttp3.ConnectionSpec.Builder.tlsVersions(TlsVersion.{arg[-1]})"
                    break


def _first_invoke_register(call: re.Match[str]) -> str | None:
    registers = call["registers"]
    count = 2 if call["provider"] else 1
    if call["range"]:
        first, delimiter, last = registers.partition("..")
        first, last = first.strip(), last.strip()
        if (not delimiter or not re.fullmatch(_REGISTER, first) or not re.fullmatch(_REGISTER, last)
                or first[0] != last[0] or int(last[1:]) - int(first[1:]) != count - 1):
            return None
        return first
    args = [part.strip() for part in registers.split(",")]
    return args[0] if len(args) == count and all(re.fullmatch(_REGISTER, arg) for arg in args) else None


def _smali_hits(lines: Sequence[str], owner: str) -> Iterator[tuple[int, str]]:
    descriptor = f"L{owner.replace('.', '/')};"
    in_method = False
    previous = None
    for line_no, line in enumerate(lines, start=1):
        instruction = line.partition("#")[0].strip()
        if not instruction or _LINE_DIRECTIVE.fullmatch(instruction):
            continue
        if instruction.startswith(".method "):
            in_method = True
        elif instruction == ".end method":
            in_method = False
        elif in_method and previous and (call := _INVOKE.fullmatch(instruction)):
            register, value = previous
            if call["owner"] == descriptor and _first_invoke_register(call) == register and _weak_operand(owner, value):
                yield line_no, f'{descriptor}->getInstance("{value}")'
        literal = _CONST_STRING.fullmatch(instruction) if in_method else None
        value = _LITERAL.fullmatch(literal[2]) if literal else None
        previous = (literal[1], value[1]) if value else None


def _read_candidate_lines(path: str, *, max_bytes: int) -> list[str]:
    """Preserve physical newlines and encoding when attributing actual code."""
    try:
        with Path(path).open("rb") as handle:
            data = handle.read(max_bytes + 1)
        if len(data) <= max_bytes and b"\x00" not in data:
            return _PHYSICAL_LINE_END.split(data.decode("utf-8"))
    except (OSError, UnicodeError):
        pass
    return []


def find_weak_configuration_hits(paths: Sequence[str], owner: str, *, max_total: int) -> list[Evidence]:
    results: list[Evidence] = []
    for path in paths:
        source = path_source_type(path)
        if source not in {"java", "kotlin", "smali"}:
            continue
        if not any("getInstance" in line or (owner == SSL_CONTEXT and "tlsVersions" in line)
                   for line in read_text_lines_cached(path)):
            continue
        if source == "smali":
            hits = _smali_hits(_read_candidate_lines(path, max_bytes=_MAX_SMALI_BYTES), owner)
        else:
            hits = _jvm_hits(_read_candidate_lines(path, max_bytes=_MAX_JVM_BYTES), owner, kotlin=source == "kotlin")
        for per_file, (line_no, snippet) in enumerate(hits, start=1):
            results.append(Evidence(path, line_no, snippet, source))
            if len(results) >= max_total:
                return results
            if per_file >= 20:
                break
    return results
