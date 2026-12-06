# TibiaTrace 1.0.8

Ferramenta de análise de protocolo do Tibia escrita em C++23. Funciona como proxy transparente entre o cliente Tibia (CipSoft Real Tibia ou OTClient) e o servidor, interceptando e descriptografando toda a comunicação em tempo real.

> **Documentação completa do projeto:**
> - [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - Arquitetura técnica com diagramas
> - [docs/LOGIN_SEQUENCE.md](docs/LOGIN_SEQUENCE.md) - Sequência de pacotes de login

---

## Download

Baixe a versão pronta na [página de Releases](https://github.com/luanluciano93/TibiaTrace/releases/latest):

- **Windows x64**: `TibiaTrace-vX.Y.Z-windows-x64.zip` - extraia e execute `TibiaTrace.exe`. Requer o WebView2 Runtime (já vem no Windows 11).
- **Linux x64**: `TibiaTrace-vX.Y.Z-linux-x64.tar.gz` - compilado no Ubuntu 24.04 (requer glibc 2.39 ou mais nova). Extraia, execute `./TibiaTrace` e abra `http://127.0.0.1:8090` no navegador.

Para compilar a partir do código, veja [Compilação](#compilação).

## Como Funciona

```
Cliente Tibia ──HTTP──> TibiaTrace:8888 ──HTTP──> Servidor Real
                        │
                   RSA decrypt → extrai chave XTEA → RSA re-encrypt
                        │
Cliente Tibia ──TCP──> TibiaTrace:proxy ──TCP──> Servidor de Jogo
                        │
                   XTEA decrypt ↔ zlib decompress ↔ parse opcodes
                        │
                   ┌────┴────────────────┐
                   │                     │
              Dashboard (SSE)      Gravação .oxr
              Tempo real           Análise offline
```

1. **Login**: `HttpLoginProxy` intercepta o login HTTP, descriptografa RSA para extrair a chave XTEA, re-criptografa e encaminha ao servidor real
2. **Jogo**: `TcpProxy` estabelece túnel TCP bidirecional com descriptografia XTEA em tempo real
3. **Dashboard**: Pacotes parseados são enviados via SSE para o navegador
4. **Gravação**: Sessão salva automaticamente em `.oxr` para análise posterior

## Funcionalidades

| Categoria | Descrição |
|-----------|-----------|
| **Proxy** | Login HTTP + TCP bidirecional, RSA 1024-bit, XTEA 32 rounds, zlib |
| **Parsing** | ~195 opcodes servidor, ~177 opcodes cliente, parseamento binário completo |
| **Dashboard** | GUI nativa (WebView2), streaming SSE, filtros, hex dump, log do sistema |
| **Packet Sender** | Injeção de pacotes customizados com construtor visual de campos |
| **Gravação** | Formato binário `.oxr` com replay de sessão |
| **Extração** | Items, monstros, NPCs, mapa OTBM, quests, sons, definições protobuf |
| **Assets** | Parse de `appearances.dat`, `staticdata.dat`, `sounds.dat`, `map.dat` |
| **Compatibilidade** | Parsers auditados para Canary/TFS; chaves RSA da CipSoft (Real Tibia) e custom suportadas para descriptografia |

## Ferramentas

### 1. Sniffer (Ferramenta Principal)

Captura e analisa pacotes em tempo real via dashboard web:

- Configuração: Login URL, pasta packages do cliente, tipo de chave RSA
- Streaming de pacotes com filtros (direção, opcode, busca hex)
- Painel de detalhes com hex dump e campos parseados
- Log do sistema com contadores de warnings/errors
- Gravação automática: `YYYYMMDD_HHMMSS_characterName_worldName.oxr`

### 2. Packet Sender

Envia pacotes customizados durante sessão ativa:

- Direção: Client → Server ou Server → Client
- Seletor de opcode com todos os tipos do protocolo
- Construtor de campos: U8, U16, U32, U64, STRING, DOUBLE, RAW BYTES
- Loops FOR para estruturas repetitivas
- Preview hex com cálculo de tamanho
- XTEA e sequência aplicados automaticamente

### 3. Extractor

Processa `.oxr` e exporta dados para formatos de servidor OpenTibia:

| Dado | Formato de Saída |
|------|-------------------|
| Items | XML (nomes, IDs, propriedades) |
| Monstros | Lua (posição, loot, sons) |
| NPCs | Lua (posição, trades, diálogos) |
| Mapa | OTBM (compatível com RME) |
| Quests | XML (definições, objetivos) |

### 4. Assets Info

Extrai informações dos arquivos do cliente Tibia:

- `appearances.dat` - Definições visuais (Protobuf)
- `staticdata.dat` - Dados de criaturas/NPCs
- `sounds.dat` - Efeitos sonoros
- `map.dat` - Áreas do mapa, NPCs, recursos
- `package.json` - Versão do cliente

### 5. Proto Extractor

Analisa o executável do cliente Tibia para extrair definições `.proto` embutidas.

## API REST

| Endpoint | Método | Descrição |
|----------|--------|-----------|
| `/` | GET | Dashboard (SPA) |
| `/api/status` | GET | Status do sniffer (JSON) |
| `/api/packets?limit=N&offset=M` | GET | Histórico de pacotes |
| `/api/events` | GET | Stream SSE tempo real |
| `/api/start` | POST | Iniciar sniffer (loginUrl, packagesDir, rsaKeyType) |
| `/api/send_packet` | POST | Injetar pacote (direction + hexPayload) |
| `/api/tool/{name}/run` | POST | Executar ferramenta de extração |
| `/api/tool/status` | GET | Status da ferramenta |
| `/api/shutdown` | POST | Encerra o TibiaTrace (dispara SIGTERM) |

## Compilação

### Requisitos

- **Compilador**: C++23 (MSVC 2022+, GCC 13+, Clang 16+)
- **Build**: CMake 3.28+
- **Pacotes**: vcpkg

### Dependências

| Biblioteca | Finalidade |
|------------|-----------|
| asio | I/O assíncrono (proxy, servidor web) |
| spdlog | Logging estruturado |
| curl | Cliente HTTP (login proxy) |
| openssl | Criptografia RSA/EVP |
| zlib | Descompressão de pacotes |
| nlohmann-json | Serialização JSON |
| protobuf | Protocol Buffers |
| tinyxml2 | Parsing XML |
| catch2 | Testes unitários |
| abseil | Utilitários Google |
| webview2 | GUI embutida (apenas Windows) |
| wil | Windows Implementation Library (apenas Windows) |

> No Linux, `webview2` e `wil` não são instalados (declarados como `"platform": "windows"` em `vcpkg.json`). O dashboard é acessado via navegador local em `http://127.0.0.1:8090`.

### Build Rápido

#### Windows
```bash
# 1. Configurar vcpkg
git clone https://github.com/microsoft/vcpkg.git
cd vcpkg && bootstrap-vcpkg.bat
cd ..
set VCPKG_ROOT=%cd%\vcpkg

# 2. Compilar
cmake --preset x64-release
cmake --build --preset x64-release

# Executável: out/build/x64-release/TibiaTrace.exe
```

#### Linux (Ubuntu 24.04+ / Debian)
```bash
# 1. Dependências de sistema
sudo apt update
sudo apt install -y cmake ninja-build build-essential pkg-config \
    curl zip unzip tar autoconf automake libtool python3 linux-libc-dev

# 2. vcpkg
git clone https://github.com/microsoft/vcpkg.git ~/vcpkg
~/vcpkg/bootstrap-vcpkg.sh
export VCPKG_ROOT=~/vcpkg

# 3. Compilar
cmake --preset linux-release
cmake --build --preset linux-release

# Executável: build/linux-release/TibiaTrace
```

#### macOS (Apple Silicon)
```bash
# 1. Dependências de sistema (Xcode Command Line Tools + Homebrew)
xcode-select --install
brew install cmake ninja pkg-config autoconf automake libtool

# 2. vcpkg
git clone https://github.com/microsoft/vcpkg.git ~/vcpkg
~/vcpkg/bootstrap-vcpkg.sh
export VCPKG_ROOT=~/vcpkg

# 3. Compilar
cmake --preset macos-release
cmake --build --preset macos-release

# Executável: build/macos-release/TibiaTrace
# Dashboard: http://127.0.0.1:8090 no navegador (WebView2 só existe no Windows)
```

O build de macOS roda no CI (`macos-15`, triplet `arm64-osx`) com o mesmo caminho do Linux.

### Presets Disponíveis

| Preset | Plataforma | Config |
|--------|-----------|--------|
| `x64-debug` | Windows (Ninja) | Debug |
| `x64-release` | Windows (Ninja) | Release |
| `vs2026-x64-release` | Windows (VS 2026) | Release |
| `vs2026-x64-debug` | Windows (VS 2026) | Debug |
| `vs2026-x64-relwithdebinfo` | Windows (VS 2026) | RelWithDebInfo |
| `vs2026-arm64-release` | Windows ARM64 (VS 2026) | Release |
| `vs2026-arm64-debug` | Windows ARM64 (VS 2026) | Debug |
| `windows-release` | Windows (Ninja) | Release |
| `windows-debug` | Windows (Ninja) | Debug |
| `linux-release` | Linux (Ninja) | Release |
| `linux-debug` | Linux (Ninja) | Debug |
| `macos-release` | macOS arm64 (Ninja) | Release |
| `macos-debug` | macOS arm64 (Ninja) | Debug |

### Testes

Os testes unitários usam Catch2 e são compilados junto com o projeto. Depois do build, rode:

```bash
ctest --preset linux-release      # Linux
ctest --preset macos-release      # macOS
ctest --preset x64-release        # Windows
```

Hoje cobrem `crypto/` (XTEA, RSA, compressão) e o leitor binário `NetworkMessage`.
Para compilar sem os testes, configure com `-DTIBIATRACE_BUILD_TESTS=OFF`.

### Formatação

O código segue o `.clang-format` da raiz, e o CI recusa código fora do padrão.
Use o clang-format 19.1.7 (a mesma versão do CI) antes de enviar um PR:

```bash
git ls-files 'src/*.cpp' 'src/*.hpp' 'tests/*.cpp' | xargs clang-format -i
```

## Uso

### 1. Configurar Cliente

O cliente precisa enviar o login HTTP para `127.0.0.1:8888` (porta do `HttpLoginProxy`).

Por padrão o proxy de login escuta só em `127.0.0.1`: ele recebe e-mail e senha da conta,
então não fica aberto para a rede. Para usar um cliente em outra máquina da rede, marque
**Aceitar login de outras maquinas da rede** no painel (ou rode com
`TIBIATRACE_LOGIN_LISTEN_ALL=1`); aí ele escuta em `0.0.0.0:8888` e o log avisa.

**Cliente CipSoft (Real Tibia)** — usado por padrão. O cliente conecta a um endpoint
fixo em `tibia.com`. Para redirecionar ao proxy local, use um dos métodos:
- Entrada em `/etc/hosts` apontando o domínio do login para `127.0.0.1`
- Regra de iptables / MITM proxy
- **Patch do binário do cliente (recomendado)** — ver abaixo

#### Patch do binário do cliente CipSoft

O cliente embute (1) a URL do `loginWebService` e (2) o módulo da chave pública RSA
da CipSoft. Para usá-lo com o TibiaTrace + OT, ambos precisam ser substituídos no
binário:

| Item | Original (CipSoft) | Novo (OT/TibiaTrace) |
|------|--------------------|----------------------|
| URL  | `https://www.tibia.com/clientservices/loginservice.php` | `http://127.0.0.1:8888/login.php` |
| RSA pub modulus | `BC27F992A96B8E2A43F4DFBE1CEF8FD5...` (256 chars hex ASCII uppercase) | `9B646903B45B07AC956568D87353BD71...` |

A chave RSA é armazenada como string ASCII hex uppercase de 256 chars (128 bytes /
1024 bits). A URL é null-terminated; URL nova menor pode ser pad com `\x00` até
o tamanho original (preserva o tamanho do binário, sem realocar relocações).

> **Aviso:** modificar o cliente oficial da CipSoft viola os termos de serviço do Tibia
> e pode resultar em **banimento da conta**. Use o patch apenas para conectar no seu
> próprio servidor OpenTibia, nunca em servidores oficiais. O script não esconde a
> alteração nem tenta contornar o anti-cheat (BattlEye); ele só troca a URL de login e
> o módulo RSA. Para servidores próprios, o OTClient (abaixo) dispensa qualquer patch.

Use o script auxiliar (idempotente, com backup automático e sha256 antes/depois):

```bash
# Estado atual do binário, sem gravar nada: original / patched / unknown
python3 scripts/patch_cipsoft_client.py --check

# Patch padrão (URL http://127.0.0.1:8888/login.php + chave RSA do OpenTibia/Canary)
python3 scripts/patch_cipsoft_client.py

# Outro endereço (ex.: TibiaTrace em outra máquina da rede, com o login liberado para a rede) e cliente em outro caminho
python3 scripts/patch_cipsoft_client.py --url http://192.168.0.10:8888/login.php /caminho/para/client

# Módulo RSA próprio (256 caracteres hex)
python3 scripts/patch_cipsoft_client.py --rsa custom --rsa-hex <MODULO_HEX>

# Desfazer: devolve o backup .preTrace
python3 scripts/patch_cipsoft_client.py --restore
```

Sem caminho, o script procura o cliente no lugar padrão do sistema:

| Sistema | Caminho |
|---------|---------|
| Linux | `~/.local/share/CipSoft GmbH/Tibia/packages/Tibia/bin/client` |
| Windows | `%LOCALAPPDATA%\Tibia\packages\Tibia\bin\client.exe` |
| macOS | busca em `~/Library/Application Support/CipSoft GmbH/Tibia`, `/Applications` e `~/Applications` (executável `client` ou `Tibia` dentro de um `.app`); se achar mais de um, pede o caminho |

O script cria `client.preTrace` antes da primeira aplicação e sempre aplica o patch
sobre o binário original (o próprio arquivo ou o backup), então rodar de novo com os
mesmos argumentos não muda nada e trocar a `--url` não acumula alterações. A nova URL
precisa caber no espaço da original (53 bytes); se não couber, o script para com erro.

**Importante:** o launcher CipSoft sobrescreve o binário após atualização do cliente
— reaplique o patch após cada update (o script detecta o binário novo e renova o
backup). **Não abra pelo launcher** durante o uso do TibiaTrace; execute o binário
`client` diretamente.

**OTClient** (alternativa) — basta editar `config.lua` ou `init.lua`, sem patch:
```lua
loginServerUrl = "http://127.0.0.1:8888/login.php"
```

### 2. Executar

```bash
./TibiaTrace
```

- **Windows**: dashboard abre automaticamente em uma janela WebView2 embutida.
- **Linux**: abra `http://127.0.0.1:8090` no navegador (WebView2 não existe no Linux).

### 3. Configurar no Dashboard

1. **Login URL**: selecionar preset (`OTServ local`, `CipSoft Real Tibia`) ou `Outro...` para digitar manualmente
2. **Packages Directory**: selecionar preset do cliente CipSoft ou `Outro...` para apontar para outro caminho
3. **Server Type**: `TFS` ou `CANARY` (afeta o parsing dos pacotes)
4. **RSA Public Key**: `OpenTibiaServer (Canary/OTServ)`, `CipSoft (Real Tibia)` ou `Custom` (módulo hex)
5. Clicar **Start Sniffer**
6. Logar no client - pacotes aparecem em tempo real

## Formato OXR

Formato binário para gravação de sessões.

### Cabeçalho (v2)

| Campo | Tamanho | Descrição |
|-------|---------|-----------|
| Assinatura | 4 bytes | `OXR1` |
| Layout | 2 bytes | `0x0002` (v2: pacotes descriptografados) |
| Reservado | 2 bytes | Uso futuro |
| Porta Proxy | 2 bytes | uint16 |
| Versão Cliente | 2+N bytes | uint16 tamanho + string UTF-8 |
| URL Login | 2+N bytes | uint16 tamanho + string UTF-8 |

### Frames

| Campo | Tamanho | Descrição |
|-------|---------|-----------|
| Direção | 1 byte | 0 = cliente→servidor, 1 = servidor→cliente |
| Timestamp | 8 bytes | Milissegundos relativos (uint64) |
| Tamanho | 4 bytes | Tamanho do payload (uint32) |
| Dados | N bytes | Payload descriptografado |

## Estrutura do Projeto

```
src/
├── main.cpp                    # Ponto de entrada, orquestração
├── pch.hpp/cpp                 # Precompiled headers
├── client/                     # Reservado (planejado para futuras features)
├── crypto/                     # RSA 1024-bit, XTEA 32-round, zlib
├── network/
│   ├── proxy/                  # HttpLoginProxy (porta 8888), TcpProxy (túnel TCP)
│   └── store/                  # GameEndpointStore (IP:porta do servidor)
├── protocol/
│   ├── codec/                  # SessionState (XTEA, sequência, compressão)
│   ├── enums/                  # ServerOpcodes, ClientOpcodes, ProtocolDefinitions
│   ├── items/                  # ItemDatabase, AppearancesLoader (Protobuf)
│   └── parsers/                # NetworkMessage, Client/ServerPacketParser
├── recorder/                   # Gravador de sessão (.oxr)
├── extractor/                  # Extração de dados
│   ├── assets/                 # AssetDataProvider (appearances, staticdata, map, sounds)
│   ├── combat/                 # CombatTypes, CombatUtils, SpellBuilder
│   ├── creatures/              # Creature, CreatureStorage
│   ├── extractors/             # Items, Monsters, NPCs, Quests, CreatureSound
│   ├── filters/                # ItemFilters (ignore/replace XML)
│   ├── otbm/                   # OTBMWriter (formato OTBM v4)
│   ├── proto/                  # ProtoExtractor (engenharia reversa de .proto)
│   └── worldmap/               # Field, WorldMapStorage (tiles do mapa)
├── web/                        # WebServer, WebView2, SSE, TrackerData
├── utils/                      # Constants, Common, StringUtils
└── protobuf/                   # 6 arquivos .proto (appearances, staticdata, map, sounds, shared)
frontend/                       # Dashboard web (SPA - index.html)
data/
├── filters/                    # ItemsIgnore.xml, ItemsReplace.xml
└── items/                      # items.xml (~86K linhas)
docs/                           # ARCHITECTURE.md, LOGIN_SEQUENCE.md
external/magic_enum/            # Reflexão de enums (header-only)
scripts/                        # patch_cipsoft_client.py
tests/                          # Testes unitários (Catch2)
```

## Configuração

### Constantes (src/utils/Constants.hpp)

| Constante | Valor | Descrição |
|-----------|-------|-----------|
| `LOGIN_PROXY_LISTEN_PORT` | 8888 | Porta do proxy de login (escuta em 127.0.0.1; 0.0.0.0 só com `TIBIATRACE_LOGIN_LISTEN_ALL=1` ou a opção do painel) |
| `RSA_BLOCK_SIZE` | 128 | Tamanho do bloco RSA (bytes) |
| `MAP_WIDTH` / `MAP_HEIGHT` | 18 / 14 | Dimensões do mapa (tiles) |
| `MAP_MAX_LAYERS` | 16 | Andares (0-15) |
| `MAP_INIT_SURFACE_LAYER` | 7 | Nível da superfície |

### Filtros de Extração

- `data/filters/ItemsIgnore.xml` - IDs de items a ignorar na extração
- `data/filters/ItemsReplace.xml` - Mapeamento de substituição de IDs

## Aviso Legal

Esta ferramenta é destinada **exclusivamente para fins educacionais e de pesquisa**.

- **NÃO** use para trapacear em servidores oficiais
- **NÃO** use para ataques, exploits ou atividades maliciosas
- **NÃO** distribua dados extraídos de servidores oficiais
- Use apenas em seus próprios servidores ou OpenTibia com autorização

O uso indevido pode resultar em banimentos permanentes ou consequências legais.

O TibiaTrace é um projeto independente, sem qualquer afiliação, patrocínio ou aprovação da CipSoft GmbH. Tibia é marca registrada da CipSoft GmbH; o nome é usado aqui apenas para identificar o jogo com o qual a ferramenta é compatível.

## Licença

Distribuído sob a licença [GNU GPL v3.0](LICENSE).

**Versão:** 1.0.8
