#!/usr/bin/env python3
"""
Patch do binario do cliente CipSoft (Real Tibia) para uso com o TibiaTrace
apontando para o SEU servidor OpenTibia / proxy local.

AVISO: modificar o cliente oficial viola os termos de servico da CipSoft e pode
resultar em banimento da conta. Use apenas com o seu proprio servidor, nunca
para entrar em servidores oficiais. Este script nao esconde o patch nem tenta
contornar nenhum anti-cheat: ele so troca a URL de login e o modulo RSA.

Substitui in-place (preservando o tamanho do arquivo):
  1. URL do loginWebService -> --url (padrao http://127.0.0.1:8888/login.php)
  2. Modulo RSA publico embutido: CipSoft -> OpenTibiaServer (Canary/OTServ)
     ou um modulo proprio (--rsa custom --rsa-hex <256 hex>)

A chave publica RSA fica no binario como string ASCII hex uppercase de 256
chars (128 bytes). A URL e uma string terminada em nulo; a nova URL precisa
caber no espaco da original e o resto e preenchido com bytes nulos.

Uso:
    python3 scripts/patch_cipsoft_client.py [opcoes] [<caminho-do-client>]

    --url URL          URL de login a gravar
    --rsa {opentibia,custom}
    --rsa-hex HEX      modulo RSA (256 hex) quando --rsa custom
    --check            so informa: original / patched / unknown (nao grava)
    --restore          devolve o backup <client>.preTrace

Sem caminho, procura o cliente no lugar padrao do sistema:
    Linux:   ~/.local/share/CipSoft GmbH/Tibia/packages/Tibia/bin/client
    Windows: %LOCALAPPDATA%\\Tibia\\packages\\Tibia\\bin\\client.exe
    macOS:   busca em ~/Library/Application Support/CipSoft GmbH/Tibia,
             /Applications e ~/Applications (precisa achar exatamente um)

Cria backup em <client>.preTrace antes do primeiro patch. Idempotente: o patch
e sempre aplicado sobre o binario original (o proprio arquivo ou o backup), entao
rodar de novo com os mesmos argumentos nao muda nada e rodar com outra URL troca
a URL sem acumular alteracoes.

Atencao: o launcher CipSoft sobrescreve o binario quando atualiza o cliente.
Reaplique este patch apos cada atualizacao.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

# Strings constantes - devem bater com src/utils/Constants.hpp
CIPSOFT_HEX = (
    "BC27F992A96B8E2A43F4DFBE1CEF8FD51CF43D2803EE34FBBD8634D8B4FA32F7"
    "D9D9E159978DD29156D62F4153E9C5914263FC4986797E12245C1A6C4531EFE4"
    "8A6F7C2EFFFFF18F2C9E1C504031F3E4A2C788EE96618FFFCEC2C3E5BFAFAF74"
    "3B3FC7A872EE60A52C29AA688BDAF8692305312882F1F66EE9D8AEB7F84B1949"
)
OPENTIBIA_HEX = (
    "9B646903B45B07AC956568D87353BD7165139DD7940703B03E6DD079399661B4"
    "A837AA60561D7CCB9452FA0080594909882AB5BCA58A1A1B35F8B1059B72B1212"
    "611C6152AD3DBB3CFBEE7ADC142A75D3D75971509C321C5C24A5BD51FD460F01B"
    "4E15BEB0DE1930528A5D3F15C1E3CBF5C401D6777E10ACAAB33DBE8D5B7FF5"
)

URL_OLD = b"https://www.tibia.com/clientservices/loginservice.php"
DEFAULT_URL = "http://127.0.0.1:8888/login.php"

BACKUP_SUFFIX = ".preTrace"

# Codigos de saida
EXIT_OK = 0
EXIT_USAGE = 1
EXIT_NOT_FOUND = 2
EXIT_UNKNOWN_BINARY = 3
EXIT_SIZE = 4


class PatchError(Exception):
    def __init__(self, message: str, code: int = EXIT_USAGE):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Localizacao do cliente
# ---------------------------------------------------------------------------

def default_client_candidates() -> list:
    """Lista de caminhos plausiveis para o cliente neste sistema (so os que existem)."""
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            return []
        path = Path(base) / "Tibia" / "packages" / "Tibia" / "bin" / "client.exe"
        return [path] if path.is_file() else []

    if sys.platform == "darwin":
        return find_macos_clients()

    path = Path.home() / ".local/share/CipSoft GmbH/Tibia/packages/Tibia/bin/client"
    return [path] if path.is_file() else []


def find_macos_clients() -> list:
    """Procura executaveis do cliente dentro de bundles .app nos lugares usuais.

    Nao assume um caminho fixo: percorre as raizes conhecidas e aceita apenas
    arquivos em <algo>.app/Contents/MacOS/ cujo nome seja 'client' ou 'Tibia'.
    """
    home = Path.home()
    roots = [
        home / "Library/Application Support/CipSoft GmbH/Tibia",
        Path("/Applications"),
        home / "Applications",
    ]
    names = {"client", "Tibia"}
    found = []
    for root in roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            depth = len(Path(dirpath).relative_to(root).parts)
            # /Applications tem muita coisa: so desce em bundles com "Tibia" no nome
            if root.name in ("Applications",) and depth == 0:
                dirnames[:] = [d for d in dirnames if "tibia" in d.lower()]
            if depth > 8:
                dirnames[:] = []
                continue
            parts = Path(dirpath).parts
            if len(parts) >= 3 and parts[-1] == "MacOS" and parts[-2] == "Contents" and parts[-3].endswith(".app"):
                for name in filenames:
                    if name in names:
                        found.append(Path(dirpath) / name)
    # Remove duplicatas mantendo a ordem
    unique = []
    for path in found:
        if path not in unique:
            unique.append(path)
    return unique


def resolve_client(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise PatchError(f"nao encontrado: {path}", EXIT_NOT_FOUND)
        return path

    candidates = default_client_candidates()
    if not candidates:
        raise PatchError(
            "cliente nao encontrado no caminho padrao deste sistema; informe o caminho do binario",
            EXIT_NOT_FOUND,
        )
    if len(candidates) > 1:
        listing = "\n  ".join(str(c) for c in candidates)
        raise PatchError(
            f"mais de um cliente encontrado; informe qual usar:\n  {listing}",
            EXIT_NOT_FOUND,
        )
    return candidates[0]


# ---------------------------------------------------------------------------
# Logica do patch (funcoes puras sobre bytes)
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_rsa_hex(value: str) -> bytes:
    cleaned = re.sub(r"\s+", "", value).upper()
    if len(cleaned) != 256 or not re.fullmatch(r"[0-9A-F]+", cleaned):
        raise PatchError("modulo RSA precisa ter exatamente 256 caracteres hex (1024 bits)")
    return cleaned.encode("ascii")


def build_url_slot(url: str) -> bytes:
    """Nova URL preenchida com nulos ate o tamanho exato da URL original."""
    try:
        encoded = url.encode("ascii")
    except UnicodeEncodeError:
        raise PatchError("a URL precisa ser ASCII") from None
    if not re.match(rb"^https?://", encoded):
        raise PatchError("a URL precisa comecar com http:// ou https://")
    if b"\x00" in encoded:
        raise PatchError("a URL nao pode conter byte nulo")
    if len(encoded) > len(URL_OLD):
        raise PatchError(
            f"a URL tem {len(encoded)} bytes e nao cabe no espaco original de {len(URL_OLD)} bytes "
            f"({URL_OLD.decode()}); use uma URL mais curta (ex.: IP em vez de dominio)"
        )
    return encoded + b"\x00" * (len(URL_OLD) - len(encoded))


def is_original(data: bytes) -> bool:
    return URL_OLD in data and CIPSOFT_HEX.encode() in data


def apply_patch(original: bytes, url_slot: bytes, rsa_new: bytes) -> tuple:
    """Aplica o patch sobre um binario ORIGINAL. Retorna (dados, qtd_url, qtd_rsa)."""
    cip = CIPSOFT_HEX.encode()
    rsa_count = original.count(cip)
    url_count = original.count(URL_OLD)
    if rsa_count == 0:
        raise PatchError("modulo RSA da CipSoft nao encontrado no binario base", EXIT_UNKNOWN_BINARY)
    if url_count == 0:
        raise PatchError("URL do loginWebService nao encontrada no binario base", EXIT_UNKNOWN_BINARY)
    patched = original.replace(cip, rsa_new).replace(URL_OLD, url_slot)
    if len(patched) != len(original):
        raise PatchError("o tamanho do binario mudaria; abortado", EXIT_SIZE)
    return patched, url_count, rsa_count


def classify(current: bytes, expected: bytes | None) -> str:
    """original / patched / unknown."""
    if is_original(current):
        return "original"
    if expected is not None and current == expected:
        return "patched"
    return "unknown"


# ---------------------------------------------------------------------------
# Operacoes
# ---------------------------------------------------------------------------

def read_bytes(path: Path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    shutil.copymode(path, tmp)
    os.replace(tmp, path)


def pick_base(client: Path, current: bytes) -> tuple:
    """Escolhe o binario original sobre o qual aplicar o patch e garante o backup.

    Retorna (base, origem).
    """
    backup = client.with_name(client.name + BACKUP_SUFFIX)
    if is_original(current):
        if backup.exists():
            old = read_bytes(backup)
            if old != current:
                # Cliente foi atualizado pelo launcher: o backup antigo e de outra versao
                stale = client.with_name(client.name + BACKUP_SUFFIX + ".old")
                os.replace(backup, stale)
                print(f"backup antigo era de outra versao do cliente; movido para {stale}")
        if not backup.exists():
            shutil.copy2(client, backup)
            print(f"backup: {backup}")
        return current, "arquivo atual"

    if backup.exists():
        old = read_bytes(backup)
        if is_original(old):
            return old, f"backup {backup.name}"

    raise PatchError(
        "o binario nao e o original da CipSoft e nao ha backup original para partir; "
        "reinstale/atualize o cliente pelo launcher e rode de novo",
        EXIT_UNKNOWN_BINARY,
    )


def expected_from(client: Path, current: bytes, url_slot: bytes, rsa_new: bytes) -> bytes | None:
    """Resultado esperado do patch, sem gravar nada (para --check)."""
    if is_original(current):
        base = current
    else:
        backup = client.with_name(client.name + BACKUP_SUFFIX)
        if not backup.exists():
            return None
        base = read_bytes(backup)
        if not is_original(base):
            return None
    try:
        return apply_patch(base, url_slot, rsa_new)[0]
    except PatchError:
        return None


def differs_only_in_slots(original: bytes, current: bytes) -> bool:
    """True se current so difere do original dentro dos trechos da URL e do modulo RSA."""
    if len(original) != len(current):
        return False
    slots = []
    for needle in (URL_OLD, CIPSOFT_HEX.encode()):
        start = original.find(needle)
        while start != -1:
            slots.append((start, start + len(needle)))
            start = original.find(needle, start + 1)
    slots.sort()
    pos = 0
    for start, end in slots:
        if original[pos:start] != current[pos:start]:
            return False
        pos = end
    return original[pos:] == current[pos:]


def cmd_check(client: Path, url_slot: bytes, rsa_new: bytes) -> int:
    current = read_bytes(client)
    status = classify(current, expected_from(client, current, url_slot, rsa_new))
    print(f"cliente: {client}")
    print(f"sha256:  {sha256(current)}")
    if status == "unknown":
        backup = client.with_name(client.name + BACKUP_SUFFIX)
        original = read_bytes(backup) if backup.exists() else None
        if original is not None and is_original(original) and differs_only_in_slots(original, current):
            print("estado:  patched (com outra URL ou outro modulo RSA)")
        elif original is None:
            print("estado:  unknown (nao reconhecido e sem backup .preTrace para comparar)")
        else:
            print("estado:  unknown (difere do backup fora dos trechos de URL/RSA)")
    else:
        print(f"estado:  {status}")
    return EXIT_OK


def cmd_restore(client: Path) -> int:
    backup = client.with_name(client.name + BACKUP_SUFFIX)
    if not backup.exists():
        raise PatchError(f"backup nao encontrado: {backup}", EXIT_NOT_FOUND)
    before = read_bytes(client)
    original = read_bytes(backup)
    if before == original:
        print(f"ja esta igual ao backup; nada a fazer\nsha256: {sha256(before)}")
        return EXIT_OK
    write_bytes(client, original)
    print(f"restaurado a partir de {backup}")
    print(f"sha256 antes:  {sha256(before)}")
    print(f"sha256 depois: {sha256(original)}")
    return EXIT_OK


def cmd_patch(client: Path, url_slot: bytes, rsa_new: bytes) -> int:
    current = read_bytes(client)
    base, origin = pick_base(client, current)
    patched, url_count, rsa_count = apply_patch(base, url_slot, rsa_new)

    print(f"cliente: {client} (base: {origin})")
    print(f"sha256 antes:  {sha256(current)}")
    if patched == current:
        print("ja patchado com estes argumentos; nada a fazer")
        return EXIT_OK

    write_bytes(client, patched)
    print(f"sha256 depois: {sha256(patched)}")
    print(f"OK: url={url_count} rsa={rsa_count}")
    return EXIT_OK


def parse_args(argv: list) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Aponta o cliente CipSoft para o seu servidor/proxy (URL de login e modulo RSA). "
            "Modificar o cliente oficial viola os termos da CipSoft e pode banir a conta."
        )
    )
    parser.add_argument("client", nargs="?", help="caminho do binario do cliente (padrao: procura no sistema)")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"URL de login a gravar (padrao: {DEFAULT_URL})")
    parser.add_argument(
        "--rsa",
        choices=("opentibia", "custom"),
        default="opentibia",
        help="modulo RSA a gravar: chave padrao do OpenTibia/Canary ou um modulo proprio",
    )
    parser.add_argument("--rsa-hex", help="modulo RSA em hex (256 caracteres) quando --rsa custom")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="so informa o estado do binario, sem gravar")
    mode.add_argument("--restore", action="store_true", help="devolve o backup .preTrace")
    args = parser.parse_args(argv)

    if args.rsa == "custom" and not args.rsa_hex:
        parser.error("--rsa custom exige --rsa-hex")
    if args.rsa != "custom" and args.rsa_hex:
        parser.error("--rsa-hex so vale com --rsa custom")
    return args


def main(argv: list | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        client = resolve_client(args.client)
        if args.restore:
            return cmd_restore(client)

        rsa_new = normalize_rsa_hex(args.rsa_hex if args.rsa == "custom" else OPENTIBIA_HEX)
        url_slot = build_url_slot(args.url)
        if args.check:
            return cmd_check(client, url_slot, rsa_new)
        return cmd_patch(client, url_slot, rsa_new)
    except PatchError as e:
        print(f"erro: {e}", file=sys.stderr)
        return e.code
    except OSError as e:
        print(f"erro de arquivo: {e}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
